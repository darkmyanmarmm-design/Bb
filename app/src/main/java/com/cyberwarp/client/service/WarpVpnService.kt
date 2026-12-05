package com.cyberwarp.client.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.net.SocketProtector
import kotlinx.coroutines.flow.MutableStateFlow

class WarpVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.cyberwarp.client.VPN_START"
        const val ACTION_STOP = "com.cyberwarp.client.VPN_STOP"
        const val EXTRA_FULL = "full_capture"
        const val EXTRA_V4 = "addr_v4"
        const val EXTRA_V6 = "addr_v6"
        const val EXTRA_DNS = "dns"
        const val EXTRA_MTU = "mtu"
        private const val FALLBACK_DNS_1 = "1.1.1.1"
        private const val FALLBACK_DNS_2 = "1.0.0.1"

        /** Handed to TunnelService / the engine once the TUN interface exists. */
        val tunnelFd = MutableStateFlow<ParcelFileDescriptor?>(null)

        /** Only call after VpnService.prepare() returned null (consent granted). */
        fun startIntent(ctx: Context, full: Boolean, warp: WarpConfig): Intent =
            Intent(ctx, WarpVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_FULL, full)
                .putExtra(EXTRA_V4, warp.addressV4)
                .putExtra(EXTRA_V6, warp.addressV6)
                .putExtra(EXTRA_DNS, warp.dns.toTypedArray())
                .putExtra(EXTRA_MTU, warp.mtu)
    }

    private var tun: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        // From here on, Outbound sockets call protect() so they bypass the VPN interface.
        SocketProtector.vpn = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when {
            intent?.action == ACTION_STOP -> { close(); stopSelf() }
            intent != null -> establish(intent)
        }
        return START_NOT_STICKY
    }

    private fun establish(i: Intent) {
        close()
        val d = WarpConfig()
        val full = i.getBooleanExtra(EXTRA_FULL, true)
        val v4 = i.getStringExtra(EXTRA_V4) ?: d.addressV4
        val v6 = i.getStringExtra(EXTRA_V6) ?: d.addressV6
        val dns = i.getStringArrayExtra(EXTRA_DNS)?.toList().orEmpty()
        val mtu = i.getIntExtra(EXTRA_MTU, d.mtu).coerceIn(1280, 1500)

        val b = Builder().setSession("CyberWarp").setMtu(mtu)
        runCatching { b.addAddress(v4, 32) }.onFailure { b.addAddress(d.addressV4, 32) }
        runCatching { b.addAddress(v6, 128) }.onFailure { b.addAddress(d.addressV6, 128) }

        // IPv4 resolvers only: the forwarder handles IPv4 UDP/53 and drops IPv6.
        val resolvers = dns.filter { !it.contains(':') }.ifEmpty { listOf(FALLBACK_DNS_1, FALLBACK_DNS_2) }
        resolvers.forEach { runCatching { b.addDnsServer(it) }.onFailure { e -> Log.w("WarpVpn", "bad DNS $it: $e") } }

        // Our own sockets (forwarder, local proxies, probes) stay outside the tunnel.
        // Together with protect() in SocketProtector this prevents routing loops.
        runCatching { b.addDisallowedApplication(packageName) }
        if (full) {
            b.addRoute("0.0.0.0", 0)   // all IPv4 -> TunForwarder
            b.addRoute("::", 0)        // all IPv6 -> captured and dropped (no leaks)
        } else {
            b.addRoute("192.0.2.0", 24)
        }
        tun = try { b.establish() } catch (e: Exception) { Log.e("WarpVpn", "establish failed", e); null }
        tunnelFd.value = tun
    }

    private fun close() {
        runCatching { tun?.close() }
        tun = null
        tunnelFd.value = null
    }

    override fun onRevoke() {
        // User turned the VPN off from system UI: intentional, don't engage the kill switch.
        TunnelRuntime.expectedStop = true
        close()
        TunnelService.disconnect(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        close()
        SocketProtector.vpn = null
        super.onDestroy()
    }
}
