package com.cyberwarp.client.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.cyberwarp.client.data.AppRules
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.net.SocketProtector
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.DatagramSocket

class WarpVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.cyberwarp.client.VPN_START"
        const val ACTION_STOP = "com.cyberwarp.client.VPN_STOP"
        const val EXTRA_FULL = "full_capture"
        const val EXTRA_ROUTE_SELF = "route_self"
        const val EXTRA_V4 = "addr_v4"
        const val EXTRA_V6 = "addr_v6"
        const val EXTRA_DNS = "dns"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_RULE_MODE = "rule_mode"
        const val EXTRA_RULE_PKGS = "rule_pkgs"
        private const val RULE_OFF = "off"
        private const val RULE_ONLY = "ONLY_SELECTED"
        private const val RULE_BYPASS = "BYPASS_SELECTED"
        private const val FALLBACK_DNS_1 = "1.1.1.1"
        private const val FALLBACK_DNS_2 = "1.0.0.1"

        /** Handed to TunnelService / the engine once the TUN interface exists. */
        val tunnelFd = MutableStateFlow<ParcelFileDescriptor?>(null)

        @Volatile private var instance: WarpVpnService? = null

        /** Excludes [s] from the VPN (the WireGuard UDP socket must never enter its own tunnel). */
        fun protectSocket(s: DatagramSocket): Boolean = instance?.protect(s) ?: false

        /** Same for a raw socket fd (used by the native MASQUE engine through JNI). */
        fun protectFd(fd: Int): Boolean = instance?.protect(fd) ?: false

        /**
         * Only call after VpnService.prepare() returned null (consent granted).
         * [routeSelf] = true lets this app's own sockets enter the tunnel (so local proxies and the chain
         * proxy egress through WARP); false keeps the app outside the VPN.
         * [rules] are the per-app rules; the VPN only ever applies one of allowed/disallowed lists.
         */
        fun startIntent(ctx: Context, full: Boolean, warp: WarpConfig, routeSelf: Boolean, rules: AppRules = AppRules()): Intent =
            Intent(ctx, WarpVpnService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_FULL, full)
                .putExtra(EXTRA_ROUTE_SELF, routeSelf)
                .putExtra(EXTRA_V4, warp.addressV4)
                .putExtra(EXTRA_V6, warp.addressV6)
                .putExtra(EXTRA_DNS, warp.dns.toTypedArray())
                .putExtra(EXTRA_MTU, warp.mtu)
                .putExtra(EXTRA_RULE_MODE, if (rules.enabled) rules.mode.name else RULE_OFF)
                .putExtra(EXTRA_RULE_PKGS, rules.packages.toTypedArray())
    }

    private var tun: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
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
        val routeSelf = i.getBooleanExtra(EXTRA_ROUTE_SELF, false)
        val v4 = i.getStringExtra(EXTRA_V4) ?: d.addressV4
        val v6 = i.getStringExtra(EXTRA_V6) ?: d.addressV6
        val dns = i.getStringArrayExtra(EXTRA_DNS)?.toList().orEmpty()
        val mtu = i.getIntExtra(EXTRA_MTU, d.mtu).coerceIn(1280, 1500)
        val ruleMode = i.getStringExtra(EXTRA_RULE_MODE) ?: RULE_OFF
        val rulePkgs = i.getStringArrayExtra(EXTRA_RULE_PKGS)?.toList().orEmpty()

        // In route-self mode our sockets are deliberately NOT protected, so they enter the tunnel.
        SocketProtector.vpn = if (routeSelf) null else this

        val b = Builder().setSession("CyberWarp").setMtu(mtu)
        runCatching { b.addAddress(v4, 32) }.onFailure { b.addAddress(d.addressV4, 32) }
        runCatching { b.addAddress(v6, 128) }.onFailure { b.addAddress(d.addressV6, 128) }

        // The WireGuard/MASQUE paths carry IPv6, so v6 resolvers are fine there; otherwise IPv4 only.
        val resolvers = (if (routeSelf) dns else dns.filter { !it.contains(':') })
            .ifEmpty { listOf(FALLBACK_DNS_1, FALLBACK_DNS_2) }
        resolvers.forEach { runCatching { b.addDnsServer(it) }.onFailure { e -> Log.w("WarpVpn", "bad DNS $it: $e") } }

        applyAppRules(b, ruleMode, rulePkgs, routeSelf)

        if (full) {
            b.addRoute("0.0.0.0", 0)
            b.addRoute("::", 0)
        } else {
            b.addRoute("192.0.2.0", 24)
        }
        tun = try { b.establish() } catch (e: Exception) { Log.e("WarpVpn", "establish failed", e); null }
        tunnelFd.value = tun
    }

    /**
     * Android allows either an allowed list or a disallowed list, never both.
     *  - ONLY_SELECTED: allowed list. With no selection we allow only ourselves, so nothing else is tunneled.
     *  - BYPASS_SELECTED: disallowed list.
     *  - off: everything is tunneled.
     * This app itself is kept inside the tunnel when [routeSelf] is true and outside it otherwise.
     */
    private fun applyAppRules(b: Builder, mode: String, pkgs: List<String>, routeSelf: Boolean) {
        val others = pkgs.filter { it != packageName }
        when (mode) {
            RULE_ONLY -> {
                val allowed = if (routeSelf || others.isEmpty()) others + packageName else others
                allowed.forEach { runCatching { b.addAllowedApplication(it) }.onFailure { e -> Log.w("WarpVpn", "allow $it: $e") } }
            }
            RULE_BYPASS -> {
                val disallowed = if (routeSelf) others else others + packageName
                disallowed.forEach { runCatching { b.addDisallowedApplication(it) }.onFailure { e -> Log.w("WarpVpn", "bypass $it: $e") } }
            }
            else -> if (!routeSelf) runCatching { b.addDisallowedApplication(packageName) }
        }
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
        if (instance === this) instance = null
        super.onDestroy()
    }
}
