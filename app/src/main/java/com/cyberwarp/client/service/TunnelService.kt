package com.cyberwarp.client.service

import android.app.*
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.cyberwarp.client.MainActivity
import com.cyberwarp.client.R
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.data.model.ConnectionState
import com.cyberwarp.client.data.model.ProxySettings
import com.cyberwarp.client.repo
import com.cyberwarp.client.warpConfig
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update

/**
 * Foreground service that orchestrates: WarpConfig -> (optional) TUN via WarpVpnService ->
 * TunnelEngine -> LocalProxyRunner, and publishes state/errors to TunnelRuntime.
 * The UI is responsible for obtaining VPN consent first; this service re-checks it as a safety net.
 */
class TunnelService : Service() {

    companion object {
        private const val ACTION_CONNECT = "com.cyberwarp.client.CONNECT"
        private const val ACTION_DISCONNECT = "com.cyberwarp.client.DISCONNECT"
        private const val CHANNEL = "tunnel_status"
        private const val NOTIF_ID = 1

        fun connect(ctx: Context) = ContextCompat.startForegroundService(
            ctx, Intent(ctx, TunnelService::class.java).setAction(ACTION_CONNECT))

        fun disconnect(ctx: Context) {
            if (TunnelRuntime.connection.value == ConnectionState.Disconnected && !TunnelRuntime.blocked.value) return
            ContextCompat.startForegroundService(
                ctx, Intent(ctx, TunnelService::class.java).setAction(ACTION_DISCONNECT))
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null

    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(
            this, NOTIF_ID, notification("Working…"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        if (intent?.action == ACTION_DISCONNECT) runDisconnect() else runConnect()
        return START_NOT_STICKY
    }

    private fun runConnect() {
        job?.cancel()
        job = scope.launch {
            val repo = applicationContext.repo
            TunnelRuntime.expectedStop = false
            TunnelRuntime.error.value = null
            TunnelRuntime.blocked.value = false
            TunnelRuntime.vpnPermissionRequired.value = false
            TunnelRuntime.connection.value = ConnectionState.Connecting
            try {
                val profile = repo.activeProfile.first()
                val settings = repo.settings.first()
                val proxy = repo.proxy.first()

                require(proxy.vpnEnabled || proxy.socks.enabled || proxy.http.enabled) {
                    "Nothing to run: enable Device Traffic (VPN) or a local proxy on the Proxy tab."
                }
                checkChain(proxy)

                // WARP keys + endpoint settings: generated on first use, validated every time.
                val warp = applicationContext.warpConfig.current().withProxyPorts(proxy)
                warp.requireValid()

                Engines.tunnel.stop(); Engines.proxies.stop()

                var tun: ParcelFileDescriptor? = null
                if (proxy.vpnEnabled) {
                    // Safety net: the UI should already have run the consent flow.
                    if (VpnService.prepare(this@TunnelService) != null) {
                        TunnelRuntime.vpnPermissionRequired.value = true
                        error("VPN permission not granted. Open CyberWarp and approve the VPN request.")
                    }
                    WarpVpnService.tunnelFd.value = null
                    startService(WarpVpnService.startIntent(this@TunnelService, Engines.tunnel.capturesAllTraffic, warp))
                    tun = withTimeoutOrNull(5_000) { WarpVpnService.tunnelFd.filterNotNull().first() }
                        ?: error("VPN interface could not be established")
                } else {
                    // Proxies only: make sure no stale TUN is left from an earlier session.
                    stopService(Intent(this@TunnelService, WarpVpnService::class.java))
                }

                val cfg = TunnelConfig(
                    profile = profile,
                    ipPreference = settings.ipPreference,
                    socks = proxy.socks.takeIf { it.enabled },
                    http = proxy.http.takeIf { it.enabled },
                    chain = proxy.chain.takeIf { it.enabled },
                    warp = warp,
                    tun = tun
                )
                val details = Engines.tunnel.start(cfg)
                Engines.proxies.start(cfg.socks, cfg.http, cfg.chain, cfg.ipPreference)   // throws if a port is taken

                TunnelRuntime.details.value = details
                TunnelRuntime.traffic.value = emptyList()
                TunnelRuntime.connectedSince.value = System.currentTimeMillis()
                TunnelRuntime.connection.value = ConnectionState.Connected
                updateNotification("Connected · ${profile.name}")

                coroutineScope {
                    launch { Engines.tunnel.trafficFlow().collect { TunnelRuntime.push(it) } }
                    launch {
                        val (v4, v6) = Engines.tunnel.probeExit(settings.ipPreference)
                        TunnelRuntime.details.update { it.copy(exitIpv4 = v4, exitIpv6 = v6) }
                    }
                    // Suspends until the engine reports a fatal error, then fails this scope.
                    val msg = Engines.tunnel.failures.first()
                    throw IllegalStateException(msg)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("TunnelService", "tunnel failed", e)
                onFailure(e)
            }
        }
    }

    /** A chain that points back at our own listeners would loop forever. */
    private fun checkChain(p: ProxySettings) {
        val c = p.chain.takeIf { it.enabled } ?: return
        require(c.host.isNotBlank()) { "Chain proxy host is empty." }
        val local = c.host.trim().lowercase() in setOf("127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0")
        if (local) {
            require(!(p.socks.enabled && c.port == p.socks.port)) { "Chain proxy points at this app's own SOCKS5 listener." }
            require(!(p.http.enabled && c.port == p.http.port)) { "Chain proxy points at this app's own HTTP listener." }
        }
    }

    private suspend fun onFailure(e: Exception) {
        if (TunnelRuntime.expectedStop) { shutdown(); return }
        TunnelRuntime.error.value = e.message ?: e.javaClass.simpleName
        runCatching { Engines.tunnel.stop(); Engines.proxies.stop() }
        TunnelRuntime.resetSession()
        val repo = applicationContext.repo
        val killSwitch = repo.settings.first().killSwitch
        val vpn = repo.proxy.first().vpnEnabled && VpnService.prepare(this) == null
        if (killSwitch && vpn) {
            // Kill switch: keep a full-route TUN that nobody reads -> device traffic is dropped.
            // If the stored WARP config is invalid, the VPN interface falls back to default addresses.
            val stored = applicationContext.warpConfig.current()
            val warp = if (stored.validate() == null) stored else WarpConfig()
            startService(WarpVpnService.startIntent(this, true, warp))
            TunnelRuntime.blocked.value = true
            TunnelRuntime.connection.value = ConnectionState.Disconnected
            updateNotification("Kill Switch active · traffic blocked")
        } else {
            shutdown()
        }
    }

    private fun runDisconnect() {
        TunnelRuntime.expectedStop = true
        job?.cancel()
        job = scope.launch {
            TunnelRuntime.connection.value = ConnectionState.Disconnecting
            runCatching { Engines.tunnel.stop(); Engines.proxies.stop() }
            shutdown()
        }
    }

    private fun shutdown() {
        stopService(Intent(this, WarpVpnService::class.java))
        TunnelRuntime.resetSession()
        TunnelRuntime.blocked.value = false
        TunnelRuntime.connection.value = ConnectionState.Disconnected
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Tunnel status", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getForegroundService(
            this, 1, Intent(this, TunnelService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(open)
            .addAction(0, "Disconnect", stop)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun updateNotification(text: String) =
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notification(text))

    override fun onDestroy() {
        scope.cancel()
        if (!TunnelRuntime.blocked.value) TunnelRuntime.connection.value = ConnectionState.Disconnected
        super.onDestroy()
    }
}
