package com.cyberwarp.client.ui.components

import android.app.Activity
import android.content.ActivityNotFoundException
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.platform.LocalContext

/**
 * Returns a function that makes sure the user has granted VPN consent:
 *  - VpnService.prepare() == null  -> already granted, [onGranted] runs immediately
 *  - otherwise the system dialog is launched; RESULT_OK -> [onGranted], anything else -> [onDenied]
 * Start WarpVpnService / TunnelService only from [onGranted].
 */
@Composable
fun rememberVpnPermissionRequest(onGranted: () -> Unit, onDenied: () -> Unit): () -> Unit {
    val ctx = LocalContext.current
    val granted by rememberUpdatedState(onGranted)
    val denied by rememberUpdatedState(onDenied)

    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) granted() else denied()
    }

    return remember(ctx, launcher) {
        val request: () -> Unit = {
            val prepared = runCatching { VpnService.prepare(ctx) }
            if (prepared.isFailure) {
                denied()
            } else {
                val intent = prepared.getOrNull()
                if (intent == null) {
                    granted()
                } else {
                    try {
                        launcher.launch(intent)
                    } catch (e: ActivityNotFoundException) {
                        denied()   // device without a VPN consent activity
                    }
                }
            }
        }
        request
    }
}
