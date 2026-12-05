package com.cyberwarp.client.ui.screens

import android.app.Application
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.model.AppSettings
import com.cyberwarp.client.data.model.IpPreference
import com.cyberwarp.client.repo
import com.cyberwarp.client.service.Engines
import com.cyberwarp.client.ui.components.*
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class SettingsViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = app.repo
    val state: StateFlow<AppSettings> =
        repo.settings.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppSettings())

    fun update(t: (AppSettings) -> AppSettings) {
        viewModelScope.launch { repo.updateSettings(t) }
    }
}

@Composable
fun SettingsScreen(onOpenApps: () -> Unit, vm: SettingsViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val ctx = LocalContext.current
    val version = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "?"

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("Settings", style = MaterialTheme.typography.headlineMedium)

        SectionTitle("Kill Switch")
        CyberCard {
            SwitchRow(
                "Block traffic when tunnel drops",
                "With Device Traffic on, an established tunnel that dies keeps the VPN up and drops packets until you reconnect or release it",
                s.killSwitch
            ) { on -> vm.update { it.copy(killSwitch = on) } }
            OutlinedButton(onClick = {
                ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }) { Text("System VPN settings") }
            Text(
                "For OS-level protection, enable \"Always-on VPN\" and \"Block connections without VPN\" for this app there.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        SectionTitle("IP version")
        CyberCard {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IpPreference.entries.forEach { p ->
                    FilterChip(
                        selected = s.ipPreference == p,
                        onClick = { vm.update { it.copy(ipPreference = p) } },
                        label = { Text(p.label) }
                    )
                }
            }
        }

        SectionTitle("Per-app rules")
        CyberCard {
            Text(
                "Choose which apps use the VPN, or which ones bypass it.",
                style = MaterialTheme.typography.bodyMedium
            )
            OutlinedButton(onClick = onOpenApps) { Text("Configure apps") }
        }

        SectionTitle("WARP keys")
        CyberCard {
            Text(
                "WARP keys, registration and endpoint are per profile. Open Profiles and tap the pencil on a profile to view, copy, regenerate, register or edit them.",
                style = MaterialTheme.typography.bodyMedium
            )
        }

        SectionTitle("Startup")
        CyberCard {
            SwitchRow("Auto-connect on boot", "Reconnects after the device restarts (needs VPN permission granted once)", s.autoConnect) { on ->
                vm.update { it.copy(autoConnect = on) }
            }
        }

        SectionTitle("About")
        CyberCard {
            InfoRow("App", "CyberWarp $version")
            InfoRow("Package", ctx.packageName)
            InfoRow("Engine", Engines.tunnel::class.simpleName ?: "—")
            InfoRow("Android", "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
        }
        Spacer(Modifier.height(8.dp))
    }
}
