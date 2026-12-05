package com.cyberwarp.client.service

import com.cyberwarp.client.data.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

/**
 * ===================== NATIVE MASQUE BRIDGE CONTRACT =====================
 * Implement this in a Rust (or Go/C++) shared library named `libusque_bridge.so` and place it in
 * app/src/main/jniLibs/<abi>/ (arm64-v8a, armeabi-v7a, x86_64). No Gradle change is needed.
 *
 * JNI symbols (package com.cyberwarp.client.service, class NativeMasque, Kotlin `object` => instance methods):
 *   jlong       Java_com_cyberwarp_client_service_NativeMasque_nativeStart(env, thiz, jint tunFd, jstring configJson)
 *   void        Java_com_cyberwarp_client_service_NativeMasque_nativeStop(env, thiz, jlong handle)
 *   jlongArray  Java_com_cyberwarp_client_service_NativeMasque_nativeStats(env, thiz, jlong handle)
 *   jstring     Java_com_cyberwarp_client_service_NativeMasque_nativeLastError(env, thiz, jlong handle)
 *
 * Rules for the native side:
 *  - nativeStart returns 0 on failure (message via nativeLastError(0)), otherwise an opaque non-zero handle.
 *  - tunFd stays owned by WarpVpnService: dup() it, never close the original.
 *  - Every socket the engine opens (QUIC/UDP/TCP, DNS) must be exempted from the VPN before connect, by
 *    calling static boolean NativeMasque.protectFd(int fd) via JNI. Otherwise packets loop into the TUN.
 *  - nativeStats returns {rxBytes, txBytes} cumulative, or null once the engine has stopped/died
 *    (that is how the app detects a dropped tunnel and engages the kill switch).
 *  - The config JSON holds the WARP account (deviceId, token, licenseKey, clientId) and interface settings.
 *    MASQUE enrolment (its own device key) is the native side's job.
 */
object NativeMasque {
    const val LIBRARY = "usque_bridge"
    const val MISSING =
        "MASQUE needs the native engine library (lib$LIBRARY.so in app/src/main/jniLibs/<abi>/), which is not in this build. " +
            "Switch the profile to WireGuard, or turn Device Traffic off to use the local proxies only."

    @Volatile private var loaded: Boolean? = null

    fun isAvailable(): Boolean {
        loaded?.let { return it }
        synchronized(this) {
            loaded?.let { return it }
            val ok = try { System.loadLibrary(LIBRARY); true } catch (e: UnsatisfiedLinkError) { false }
            loaded = ok
            return ok
        }
    }

    external fun nativeStart(tunFd: Int, configJson: String): Long
    external fun nativeStop(handle: Long)
    external fun nativeStats(handle: Long): LongArray?
    external fun nativeLastError(handle: Long): String?

    /** Called from native code: exempts a socket fd from the VPN. */
    @JvmStatic
    fun protectFd(fd: Int): Boolean = WarpVpnService.protectFd(fd)
}

class NativeMasqueEngine : TunnelEngine {
    override val capturesAllTraffic = true
    override val routesOwnTraffic = true

    @Volatile private var handle = 0L
    @Volatile private var lastChain: ChainProxyConfig? = null

    /** Cold flow polled by TunnelService: emits once if the native engine dies after a successful start. */
    override val failures: Flow<String> = flow {
        while (true) {
            delay(1000)
            val h = handle
            if (h != 0L && NativeMasque.nativeStats(h) == null) {
                emit(NativeMasque.nativeLastError(h) ?: "The MASQUE engine stopped unexpectedly")
                return@flow
            }
        }
    }

    override suspend fun start(config: TunnelConfig): ConnectionDetails {
        check(NativeMasque.isAvailable()) { NativeMasque.MISSING }
        val tun = requireNotNull(config.tun) { "MASQUE needs the VPN interface (enable Device Traffic)." }
        stop()
        lastChain = config.chain

        val json = configJson(config)
        val h = withContext(Dispatchers.IO) { NativeMasque.nativeStart(tun.fd, json) }
        if (h == 0L) {
            throw IOException(NativeMasque.nativeLastError(0L) ?: "The native MASQUE engine failed to start")
        }
        handle = h
        val c = config.chain
        return ConnectionDetails(
            exitIpv4 = "Checking…",
            exitIpv6 = "Checking…",
            endpoint = config.profile.endpoint,
            protocol = if (c != null) "MASQUE / HTTP3 · WARP → ${c.type.label} chain" else "MASQUE / HTTP3 · WARP"
        )
    }

    override suspend fun stop() {
        val h = handle
        handle = 0L
        if (h != 0L) withContext(Dispatchers.IO) { runCatching { NativeMasque.nativeStop(h) } }
    }

    override fun trafficFlow(): Flow<TrafficSample> = flow {
        var rx = 0L
        var tx = 0L
        var primed = false
        while (true) {
            delay(1000)
            val h = handle
            val st = if (h != 0L) NativeMasque.nativeStats(h) else null
            if (st == null || st.size < 2) continue
            if (!primed) { rx = st[0]; tx = st[1]; primed = true; continue }
            emit(TrafficSample(down = (st[0] - rx).coerceAtLeast(0), up = (st[1] - tx).coerceAtLeast(0)))
            rx = st[0]; tx = st[1]
        }
    }

    override suspend fun probeExit(ipPreference: IpPreference) = ExitProbe.run(lastChain, ipPreference)

    private fun configJson(c: TunnelConfig): String {
        val w = c.warp
        return JSONObject()
            .put("tunnel", "masque")
            .put("profileEndpoint", c.profile.endpoint)
            .put("endpointHost", w.endpointHost).put("endpointPort", w.endpointPort)
            .put("endpointIpV4", w.endpointIpV4)
            .put("addressV4", w.addressV4).put("addressV6", w.addressV6)
            .put("dns", JSONArray(w.dns)).put("mtu", w.mtu)
            .put("deviceId", w.deviceId).put("token", w.token)
            .put("licenseKey", w.licenseKey).put("clientId", w.clientId)
            .put("registered", w.registered)
            .toString()
    }
}
