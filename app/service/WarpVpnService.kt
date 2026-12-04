package com.cyberwarp.client.service

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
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

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            close(); stopSelf()
        } else {
            establish(intent?.getBooleanExtra(EXTRA_FULL, false) == true)
        }
        return START_NOT_STICKY
    }

    private fun establish(full: Boolean) {
        close()
        val b = Builder()
            .setSession("CyberWarp")
            .setMtu(1280)
            .addAddress("172.16.0.2", 32)
            .addAddress("fd01:5ca1:ab1e:8a2e::2", 128)
            .addDnsServer("1.1.1.1")
            .addDnsServer("2606:4700:4700::1111")
        // Keep our own sockets (engine, local proxies) outside the tunnel to avoid loops.
        runCatching { b.addDisallowedApplication(packageName) }
        if (full) {
            b.addRoute("0.0.0.0", 0)   // all IPv4
            b.addRoute("::", 0)        // all IPv6
        } else {
            // Stub mode: only a documentation prefix, so the device keeps working normally.
            b.addRoute("192.0.2.0", 24)
        }
        tun = b.establish()
        tunnelFd.value = tun
    }

    private fun close() {
        runCatching { tun?.close() }
        tun = null
        tunnelFd.value = null
    }

    override fun onRevoke() {
        // User turned the VPN off from system UI.
        close()
        TunnelService.disconnect(this)
        super.onRevoke()
    }

    override fun onDestroy() { close(); super.onDestroy() }
}
