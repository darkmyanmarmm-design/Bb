package com.cyberwarp.client.service

import android.util.Log
import com.cyberwarp.client.data.model.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlin.random.Random

/** Everything the engine needs to bring a tunnel up. */
data class TunnelConfig(
    val profile: Profile,
    val ipPreference: IpPreference,
    val socks: LocalProxyConfig?,   // null = disabled
    val http: LocalProxyConfig?,    // null = disabled
    val chain: ChainProxyConfig?,   // null = disabled
    val tunFd: Int?                 // TUN fd from WarpVpnService, null if VPN capture is off
)

/**
 * ===================== NATIVE ENGINE HOOK POINT =====================
 * Implement this interface with your Go/Rust/C++ core (MASQUE over HTTP/3,
 * WireGuard/BoringTun, usque, wireguard-go ...) via JNI / gomobile / UniFFI, then
 * set [Engines.tunnel] to it. Typical mapping:
 *   - start(): register the device, perform the handshake, hand `config.tunFd` to
 *              the core (use ParcelFileDescriptor.detachFd() if the core takes ownership),
 *              call VpnService.protect(socketFd) on the core's UDP/QUIC sockets
 *              (or rely on addDisallowedApplication, which WarpVpnService already does).
 *   - trafficFlow(): poll the core's rx/tx byte counters each second, emit deltas.
 * Set capturesAllTraffic = true only once the engine really forwards packets,
 * otherwise a full-route VPN would blackhole the device.
 */
interface TunnelEngine {
    val capturesAllTraffic: Boolean
    suspend fun start(config: TunnelConfig): ConnectionDetails
    suspend fun stop()
    fun trafficFlow(): Flow<TrafficSample>
}

/**
 * Local SOCKS5/HTTP listeners (and optional chain to a secondary proxy).
 * Plug a real implementation (e.g. a Go proxy bound to the tunnel's netstack) here.
 */
interface LocalProxyRunner {
    suspend fun start(socks: LocalProxyConfig?, http: LocalProxyConfig?, chain: ChainProxyConfig?)
    suspend fun stop()
}

/** Swap these two lines to plug in real implementations. */
object Engines {
    val tunnel: TunnelEngine = StubTunnelEngine()
    val proxies: LocalProxyRunner = StubLocalProxyRunner()
}

class StubTunnelEngine : TunnelEngine {
    override val capturesAllTraffic = false

    override suspend fun start(config: TunnelConfig): ConnectionDetails {
        delay(900) // simulated handshake
        val v4 = "104.28.${Random.nextInt(1, 255)}.${Random.nextInt(1, 255)}"
        val v6 = "2a09:bac1:${Integer.toHexString(Random.nextInt(0x1000, 0xffff))}::1"
        return ConnectionDetails(
            exitIpv4 = if (config.ipPreference == IpPreference.IPV6) "Disabled" else v4,
            exitIpv6 = if (config.ipPreference == IpPreference.IPV4) "Disabled" else v6,
            endpoint = config.profile.endpoint,
            protocol = config.profile.protocol.label
        )
    }

    override suspend fun stop() { delay(200) }

    override fun trafficFlow(): Flow<TrafficSample> = flow {
        var down = 800_000.0
        var up = 120_000.0
        while (true) {
            delay(1000)
            down = (down + Random.nextDouble(-250_000.0, 300_000.0)).coerceIn(20_000.0, 6_000_000.0)
            up = (up + Random.nextDouble(-60_000.0, 70_000.0)).coerceIn(5_000.0, 900_000.0)
            emit(TrafficSample(down.toLong(), up.toLong()))
        }
    }
}

class StubLocalProxyRunner : LocalProxyRunner {
    override suspend fun start(socks: LocalProxyConfig?, http: LocalProxyConfig?, chain: ChainProxyConfig?) {
        socks?.let { Log.i("Proxy", "SOCKS5 would listen on ${it.listenV4}:${it.port} / [${it.listenV6}]:${it.port} auth=${it.authEnabled}") }
        http?.let { Log.i("Proxy", "HTTP would listen on ${it.listenV4}:${it.port} / [${it.listenV6}]:${it.port} auth=${it.authEnabled}") }
        chain?.let { Log.i("Proxy", "Chain via ${it.type} ${it.host}:${it.port}") }
    }
    override suspend fun stop() { Log.i("Proxy", "stopped") }
}
