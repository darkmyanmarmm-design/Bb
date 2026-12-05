package com.cyberwarp.client.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.cyberwarp.client.repo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = context.repo
                if (repo.settings.first().autoConnect) {
                    val needsVpn = repo.proxy.first().vpnEnabled
                    // A receiver can't show the consent dialog; skip until the user opens the app once.
                    if (needsVpn && VpnService.prepare(context) != null) {
                        Log.w("BootReceiver", "Auto-connect skipped: VPN permission not granted")
                    } else {
                        TunnelService.connect(context)
                    }
                }
            } finally { pending.finish() }
        }
    }
}
