package com.cyberwarp.client.service

import android.app.*
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.cyberwarp.client.MainActivity
import com.cyberwarp.client.R
import com.cyberwarp.client.data.model.ConnectionState
import com.cyberwarp.client.repo
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first

/**
 * Foreground service that orchestrates: (optional) TUN via WarpVpnService ->
 * TunnelEngine -> LocalProxyRunner, and publishes state to TunnelRuntime.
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
        // Must be called promptly after startForegroundService().
        ServiceCompat.startForeground(
            this, NOTIF_ID, notification("Working…"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        if (intent?.action == ACTION_DISCONNECT) runDisconnect() else runConnect()
        return START_NOT_STICKY
    }

    private fun runConnect() {
        job?.cancel()
        job = scope.launch {
            val repo = applicationContext.repo
            TunnelRuntime.error.value = null
            TunnelRuntime.blocked.value = false
            TunnelRuntime.connection.value = ConnectionState.Connecting
            try {
                val profile = repo.activeProfile.first()
                val settings = repo.settings.first()
                val proxy = repo.proxy.first()

                Engines.tunnel.stop(); Engines.proxies.stop()

                var fd: Int? = null
                if (proxy.vpnEnabled && VpnService.prepare(this@TunnelService) == null) {
                    WarpVpnService.tunnelFd.value = null
                    startVpn(full = Engines.tunnel.capturesAllTraffic)
                    val pfd = withTimeoutOrNull(5_000) { WarpVpnService.tunnelFd.filterNotNull().first() }
                        ?: error("VPN interface could not be established")
                    fd = pfd.fd
                }

                val cfg = TunnelConfig(
                    profile = profile,
                    ipPreference = settings.ipPreference,
                    socks = proxy.socks.takeIf { it.enabled },
                    http = proxy.http.takeIf { it.enabled },
                    chain = proxy.chain.takeIf { it.enabled },
                    tunFd = fd
                )
                val details = Engines.tunnel.start(cfg)
                Engines.proxies.start(cfg.socks, cfg.http, cfg.chain)

                TunnelRuntime.details.value = details
                TunnelRuntime.traffic.value = emptyList()
                TunnelRuntime.connectedSince.value = System.currentTimeMillis()
                TunnelRuntime.connection.value = ConnectionState.Connected
                updateNotification("Connected · ${profile.name}")

                Engines.tunnel.trafficFlow().collect { TunnelRuntime.push(it) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("TunnelService", "connect failed", e)
                onFailure(e)
            }
        }
    }

    private suspend fun onFailure(e: Exception) {
        TunnelRuntime.error.value = e.message ?: e.javaClass.simpleName
        runCatching { Engines.tunnel.stop(); Engines.proxies.stop() }
        TunnelRuntime.resetSession()
        val repo = applicationContext.repo
        val killSwitch = repo.settings.first().killSwitch
        val vpn = repo.proxy.first().vpnEnabled && VpnService.prepare(this) == null
        if (killSwitch && vpn) {
            // Kill switch: keep a full-route TUN that nobody reads from -> traffic is dropped.
            startVpn(full = true)
            TunnelRuntime.blocked.value = true
            TunnelRuntime.connection.value = ConnectionState.Disconnected
            updateNotification("Kill Switch active · traffic blocked")
        } else {
            shutdown()
        }
    }

    private fun runDisconnect() {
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

    private fun startVpn(full: Boolean) {
        startService(
            Intent(this, WarpVpnService::class.java)
                .setAction(WarpVpnService.ACTION_START)
                .putExtra(WarpVpnService.EXTRA_FULL, full))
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
