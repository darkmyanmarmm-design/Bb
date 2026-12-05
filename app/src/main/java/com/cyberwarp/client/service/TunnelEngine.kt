package com.cyberwarp.client.service

import android.os.ParcelFileDescriptor
import android.util.Log
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.data.model.*
import com.cyberwarp.client.net.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import java.io.InputStream

/** Everything the engine needs to bring a tunnel up. [warp] is validated by TunnelService before this is built. */
data class TunnelConfig(
    val profile: Profile,
    val ipPreference: IpPreference,
    val socks: LocalProxyConfig?,   // null = disabled
    val http: LocalProxyConfig?,    // null = disabled
    val chain: ChainProxyConfig?,   // null = disabled
    val warp: WarpConfig,           // WireGuard keys, interface addresses, DNS, MTU, peer, endpoint
    val tun: ParcelFileDescriptor?  // TUN from WarpVpnService; null when Device Traffic is off
)

/**
 * ===================== ENGINE HOOK POINT =====================
 * [ForwardingTunnelEngine] is a real packet forwarder, but its egress is direct/chain.
 * To bring in a WARP core (WireGuard via wireguard-go/JNI, MASQUE via gomobile/UniFFI), either:
 *   a) keep TunForwarder and make [Outbound.connect]/[Outbound.openUdp] open streams inside the
 *      core's netstack (simplest, also covers the local proxies), or
 *   b) implement this interface and hand `config.tun` to the core (detachFd() if it takes ownership).
 * `config.warp` has everything the core needs; `config.warp.toWgQuick()` renders it as a wg-quick profile.
 * Sockets the core opens itself must be protect()-ed (SocketProtector) or they loop back into the TUN.
 */
interface TunnelEngine {
    val capturesAllTraffic: Boolean
    /** Emits a message when the engine dies after a successful start. */
    val failures: Flow<String>
    suspend fun start(config: TunnelConfig): ConnectionDetails
    suspend fun stop()
    /** Real per-second deltas in bytes/s. */
    fun trafficFlow(): Flow<TrafficSample>
    /** Looks up the exit IPs as seen through the egress path. */
    suspend fun probeExit(ipPreference: IpPreference): Pair<String, String>
}

interface LocalProxyRunner {
    suspend fun start(socks: LocalProxyConfig?, http: LocalProxyConfig?, chain: ChainProxyConfig?, ipPreference: IpPreference)
    suspend fun stop()
}

object Engines {
    val tunnel: TunnelEngine = ForwardingTunnelEngine()
    val proxies: LocalProxyRunner = ForwardingProxyRunner()
}

class ForwardingTunnelEngine : TunnelEngine {
    override val capturesAllTraffic = true

    private val _failures = MutableSharedFlow<String>(replay = 1, extraBufferCapacity = 4)
    override val failures: Flow<String> = _failures

    private var forwarder: TunForwarder? = null
    @Volatile private var lastChain: ChainProxyConfig? = null

    override suspend fun start(config: TunnelConfig): ConnectionDetails {
        require(config.warp.hasKeys) { "WARP keys are missing." }
        stop()
        _failures.resetReplayCache()
        Traffic.reset()
        lastChain = config.chain
        val outbound = Outbound(config.chain, config.ipPreference)
        config.tun?.let { tun ->
            forwarder = TunForwarder(tun, outbound, config.warp.mtu) { msg ->
                Log.e("Engine", msg)
                _failures.tryEmit(msg)
            }.also { it.start() }
        }
        val c = config.chain
        return ConnectionDetails(
            exitIpv4 = "Checking…",
            exitIpv6 = "Checking…",
            // The WireGuard peer is configured but not dialed until a WG core is plugged into Outbound.
            endpoint = if (c != null) "${c.type.label} ${c.host}:${c.port}"
                       else "Direct (peer ${config.warp.endpoint} not used yet)",
            protocol = if (c != null) "Chain · ${c.type.label}" else "Direct · no WARP core"
        )
    }

    override suspend fun stop() {
        forwarder?.stop()
        forwarder = null
    }

    override fun trafficFlow(): Flow<TrafficSample> = flow {
        var d = Traffic.down.get()
        var u = Traffic.up.get()
        while (true) {
            delay(1000)
            val nd = Traffic.down.get()
            val nu = Traffic.up.get()
            emit(TrafficSample(nd - d, nu - u))
            d = nd; u = nu
        }
    }

    override suspend fun probeExit(ipPreference: IpPreference): Pair<String, String> =
        withContext(Dispatchers.IO) {
            val chain = lastChain
            val v4 = async {
                if (ipPreference == IpPreference.IPV6) "Disabled"
                else fetchIp(Outbound(chain, IpPreference.IPV4), "api.ipify.org", false) ?: "Unavailable"
            }
            val v6 = async {
                if (ipPreference == IpPreference.IPV4) "Disabled"
                else fetchIp(Outbound(chain, IpPreference.IPV6), "api6.ipify.org", true) ?: "Unavailable"
            }
            v4.await() to v6.await()
        }

    private fun fetchIp(outbound: Outbound, host: String, v6: Boolean): String? = try {
        outbound.connect(host, 80).use { s ->
            s.soTimeout = 6_000
            s.getOutputStream().apply {
                write("GET / HTTP/1.1\r\nHost: $host\r\nUser-Agent: CyberWarp\r\nConnection: close\r\n\r\n".toByteArray())
                flush()
            }
            val text = readUpTo(s.getInputStream(), 4096)
            val body = text.substringAfter("\r\n\r\n", "")
            (if (v6) Regex("""[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}""")
             else Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")).find(body)?.value
        }
    } catch (e: Exception) { null }

    private fun readUpTo(ins: InputStream, max: Int): String {
        val buf = ByteArray(max)
        var n = 0
        while (n < max) {
            val r = ins.read(buf, n, max - n)
            if (r < 0) break
            n += r
        }
        return String(buf, 0, n, Charsets.ISO_8859_1)
    }
}

class ForwardingProxyRunner : LocalProxyRunner {
    private var socksServer: SocksListener? = null
    private var httpServer: HttpListener? = null

    override suspend fun start(
        socks: LocalProxyConfig?, http: LocalProxyConfig?, chain: ChainProxyConfig?, ipPreference: IpPreference
    ) {
        withContext(Dispatchers.IO) {
            stopInternal()
            val outbound = Outbound(chain, ipPreference)
            val status = linkedMapOf<String, String>()
            try {
                if (socks != null) {
                    val s = SocksListener(socks, outbound)
                    socksServer = s
                    status["SOCKS5"] = s.start()
                }
                if (http != null) {
                    val h = HttpListener(http, outbound)
                    httpServer = h
                    status["HTTP"] = h.start()
                }
            } catch (e: Exception) {
                stopInternal()
                throw e
            }
            TunnelRuntime.proxyStatus.value = status
        }
    }

    override suspend fun stop() = stopInternal()

    private fun stopInternal() {
        socksServer?.stop(); socksServer = null
        httpServer?.stop(); httpServer = null
        TunnelRuntime.proxyStatus.value = emptyMap()
    }
}
