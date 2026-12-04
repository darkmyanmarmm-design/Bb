package com.cyberwarp.client.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.cyberwarp.client.net.SocketProtector
import kotlinx.coroutines.flow.MutableStateFlow

class WarpVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.cyberwarp.client.VPN_START"
        const val ACTION_STOP = "com.cyberwarp.client.VPN_STOP"
        const val EXTRA_FULL = "full_capture"
        /** Handed to TunnelService / the engine once the TUN interface exists. */
        val tunnelFd = MutableStateFlow<ParcelFileDescriptor?>(null)
    }

    private var tun: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        // From here on, Outbound sockets call protect() so they bypass the VPN interface.
        SocketProtector.vpn = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            close(); stopSelf()
        } else {
            establish(intent?.getBooleanExtra(EXTRA_FULL, true) != false)
        }
        return START_NOT_STICKY
    }

    private fun establish(full: Boolean) {
        close()
        val b = Builder()
            .setSession("CyberWarp")
            .setMtu(1500)
            .addAddress("172.16.0.2", 32)
            .addAddress("fd01:5ca1:ab1e:8a2e::2", 128)
            // IPv4 resolvers only: we forward IPv4 UDP/53, and IPv6 is dropped.
            .addDnsServer("1.1.1.1")
            .addDnsServer("1.0.0.1")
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
        // User turned the VPN off from system UI: this is intentional, don't engage the kill switch.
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
