package com.cyberwarp.client.service

import android.os.ParcelFileDescriptor
import android.util.Log
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.data.model.*
import com.cyberwarp.client.net.*
import com.cyberwarp.client.net.wg.WgSelfTest
import com.cyberwarp.client.net.wg.WireGuardTunnel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.net.InetSocketAddress

/** Everything the engine needs to bring a tunnel up. */
data class TunnelConfig(
    val profile: Profile,
    val ipPreference: IpPreference,
    val socks: LocalProxyConfig?,       // null = disabled
    val http: LocalProxyConfig?,        // null = disabled
    val chain: ChainProxyConfig?,       // null = disabled
    val warp: WarpConfig,               // keys, addresses, DNS, MTU, peer, reserved bytes
    val endpoint: InetSocketAddress?,   // WARP endpoint resolved BEFORE the TUN exists (WireGuard only)
    val tun: ParcelFileDescriptor?      // TUN from WarpVpnService; null when Device Traffic is off
)

interface TunnelEngine {
    val capturesAllTraffic: Boolean
    /** True when the app's own sockets (local proxies, chain, probes) should enter the TUN too. */
    val routesOwnTraffic: Boolean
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

/**
 * Engine selection:
 *  - Device Traffic on + WireGuard profile -> [WireGuardTunnelEngine] (real WARP tunnel)
 *  - Device Traffic on + MASQUE profile    -> error (needs a native QUIC core that is not bundled)
 *  - Device Traffic off                    -> [ForwardingTunnelEngine] (local proxies only, direct/chain egress)
 */
object Engines {
    val forwarding = ForwardingTunnelEngine()
    val wireguard = WireGuardTunnelEngine()
    val proxies: LocalProxyRunner = ForwardingProxyRunner()

    /** The engine chosen by the last [select]. */
    @Volatile var tunnel: TunnelEngine = forwarding
        private set

    fun select(profile: Profile, deviceTraffic: Boolean): TunnelEngine {
        val e: TunnelEngine = when {
            !deviceTraffic -> forwarding
            profile.protocol == Protocol.WIREGUARD -> wireguard
            else -> throw IllegalStateException(
                "MASQUE / HTTP3 needs a native QUIC core that is not bundled in this build. " +
                    "Switch the profile to WireGuard (Profiles, then the pencil), or turn Device Traffic off to use the local proxies only."
            )
        }
        tunnel = e
        return e
    }

    suspend fun stopAll() {
        forwarding.stop(); wireguard.stop(); proxies.stop()
    }
}

/** Shared "what is my exit IP" probe. Goes through whatever path the app's sockets take. */
internal object ExitProbe {
    suspend fun run(chain: ChainProxyConfig?, ipPreference: IpPreference): Pair<String, String> =
        withContext(Dispatchers.IO) {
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

// ===================================================================================
// WireGuard (WARP) engine
// ===================================================================================
class WireGuardTunnelEngine : TunnelEngine {
    override val capturesAllTraffic = true
    override val routesOwnTraffic = true

    private val _failures = MutableSharedFlow<String>(replay = 1, extraBufferCapacity = 4)
    override val failures: Flow<String> = _failures

    @Volatile private var tunnel: WireGuardTunnel? = null
    @Volatile private var lastChain: ChainProxyConfig? = null

    override suspend fun start(config: TunnelConfig): ConnectionDetails {
        val tun = requireNotNull(config.tun) { "WireGuard needs the VPN interface (enable Device Traffic)." }
        val ep = requireNotNull(config.endpoint) { "The WARP endpoint was not resolved." }
        require(config.warp.hasKeys) { "WARP keys are missing for this profile." }
        stop()
        _failures.resetReplayCache()
        lastChain = config.chain

        withContext(Dispatchers.Default) { WgSelfTest.run() }

        val t = WireGuardTunnel(
            tun = tun, cfg = config.warp, endpoint = ep,
            protectSocket = { WarpVpnService.protectSocket(it) },
            onFatal = { msg -> Log.e("WgEngine", msg); _failures.tryEmit(msg) }
        )
        tunnel = t
        try {
            withContext(Dispatchers.IO) { t.start() }   // blocks until the first handshake completes
        } catch (e: Exception) {
            t.stop()
            tunnel = null
            throw e
        }
        val c = config.chain
        return ConnectionDetails(
            exitIpv4 = "Checking…",
            exitIpv6 = "Checking…",
            endpoint = "${config.warp.endpoint} (${ep.address.hostAddress})",
            protocol = if (c != null) "WireGuard · WARP → ${c.type.label} chain" else "WireGuard · WARP"
        )
    }

    override suspend fun stop() {
        tunnel?.stop()
        tunnel = null
    }

    override fun trafficFlow(): Flow<TrafficSample> = flow {
        var rx = tunnel?.rxBytes?.get() ?: 0L
        var tx = tunnel?.txBytes?.get() ?: 0L
        while (true) {
            delay(1000)
            val t = tunnel
            val nrx = t?.rxBytes?.get() ?: rx
            val ntx = t?.txBytes?.get() ?: tx
            emit(TrafficSample(down = (nrx - rx).coerceAtLeast(0), up = (ntx - tx).coerceAtLeast(0)))
            rx = nrx; tx = ntx
        }
    }

    override suspend fun probeExit(ipPreference: IpPreference) = ExitProbe.run(lastChain, ipPreference)
}

// ===================================================================================
// Forwarding engine: local proxies only (no TUN). Egress is direct or the chain proxy.
// ===================================================================================
class ForwardingTunnelEngine : TunnelEngine {
    override val capturesAllTraffic = true
    override val routesOwnTraffic = false

    private val _failures = MutableSharedFlow<String>(replay = 1, extraBufferCapacity = 4)
    override val failures: Flow<String> = _failures

    private var forwarder: TunForwarder? = null
    @Volatile private var lastChain: ChainProxyConfig? = null

    override suspend fun start(config: TunnelConfig): ConnectionDetails {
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
            endpoint = if (c != null) "${c.type.label} ${c.host}:${c.port}" else "Direct (underlying network)",
            protocol = if (c != null) "Chain · ${c.type.label}" else "Direct · local proxies only (WARP needs Device Traffic)"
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

    override suspend fun probeExit(ipPreference: IpPreference) = ExitProbe.run(lastChain, ipPreference)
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
