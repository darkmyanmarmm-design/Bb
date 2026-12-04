package com.cyberwarp.client.ui.screens

import android.app.Activity
import android.app.Application
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.model.*
import com.cyberwarp.client.repo
import com.cyberwarp.client.service.TunnelRuntime
import com.cyberwarp.client.service.TunnelService
import com.cyberwarp.client.ui.components.*
import com.cyberwarp.client.ui.theme.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import java.util.Locale

data class HomeUiState(
    val connection: ConnectionState = ConnectionState.Disconnected,
    val elapsed: String = "00:00:00",
    val profile: Profile? = null,
    val killSwitch: Boolean = true,
    val vpnEnabled: Boolean = false,
    val history: List<TrafficSample> = emptyList(),
    val details: ConnectionDetails = ConnectionDetails(),
    val blocked: Boolean = false,
    val error: String? = null
)

private data class HomeConfig(
    val profile: Profile, val killSwitch: Boolean, val vpn: Boolean, val blocked: Boolean, val error: String?
)

class HomeViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = app.repo
    private val ticker = flow { while (true) { emit(System.currentTimeMillis()); delay(1000) } }

    private val runtime = combine(
        TunnelRuntime.connection, TunnelRuntime.connectedSince, ticker,
        TunnelRuntime.traffic, TunnelRuntime.details
    ) { c, since, now, t, d ->
        HomeUiState(
            connection = c,
            elapsed = since?.let { formatElapsed((now - it) / 1000) } ?: "00:00:00",
            history = t, details = d
        )
    }

    private val config = combine(
        repo.activeProfile, repo.settings, repo.proxy, TunnelRuntime.blocked, TunnelRuntime.error
    ) { p, s, px, b, e -> HomeConfig(p, s.killSwitch, px.vpnEnabled, b, e) }

    val state: StateFlow<HomeUiState> = combine(runtime, config) { r, c ->
        r.copy(profile = c.profile, killSwitch = c.killSwitch, vpnEnabled = c.vpn, blocked = c.blocked, error = c.error)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), HomeUiState())

    fun connect() = TunnelService.connect(getApplication())
    fun disconnect() = TunnelService.disconnect(getApplication())
    fun setKillSwitch(on: Boolean) {
        viewModelScope.launch { repo.updateSettings { it.copy(killSwitch = on) } }
    }

    private fun formatElapsed(s: Long) =
        String.format(Locale.US, "%02d:%02d:%02d", s / 3600, s / 60 % 60, s % 60)
}

@Composable
fun HomeScreen(vm: HomeViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val ctx = LocalContext.current

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) vm.connect()
    }

    fun toggle() {
        if (s.connection == ConnectionState.Disconnected && !s.blocked) {
            val consent = if (s.vpnEnabled) VpnService.prepare(ctx) else null
            if (consent != null) vpnLauncher.launch(consent) else vm.connect()
        } else vm.disconnect()
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("CyberWarp", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, color = CyberPurpleLight)
        StatusBadge(s.connection, s.blocked)
        ConnectButton(s.connection, onClick = ::toggle)
        Text(
            s.elapsed, fontFamily = FontFamily.Monospace, fontSize = 40.sp,
            fontWeight = FontWeight.Light, color = MaterialTheme.colorScheme.onBackground
        )
        s.profile?.let { p ->
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("${p.region} • ${p.endpoint}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                Text(
                    p.protocol.label,
                    Modifier.clip(RoundedCornerShape(50)).background(CyberPurpleDeep).padding(horizontal = 12.dp, vertical = 4.dp),
                    color = CyberPurpleLight, style = MaterialTheme.typography.labelLarge
                )
            }
        }

        if (s.blocked) {
            CyberCard {
                Text("Kill Switch is blocking traffic", color = CyberRed, fontWeight = FontWeight.SemiBold)
                Text(s.error ?: "The tunnel dropped.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = vm::connect) { Text("Reconnect") }
                    OutlinedButton(onClick = vm::disconnect) { Text("Release block") }
                }
            }
        } else if (s.error != null && s.connection == ConnectionState.Disconnected) {
            Text("Last error: ${s.error}", color = CyberRed, style = MaterialTheme.typography.bodySmall)
        }

        TrafficCard(s.history)

        CyberCard {
            InfoRow("Profile / scene", s.profile?.let { "${it.name} · ${it.scene}" } ?: "—")
            SwitchRow(
                "Kill Switch",
                if (s.killSwitch) "Block traffic if the tunnel drops" else "Off",
                s.killSwitch, onChange = vm::setKillSwitch
            )
        }

        CyberCard {
            Text("Connection details", style = MaterialTheme.typography.titleMedium)
            InfoRow("Exit IPv4", s.details.exitIpv4)
            InfoRow("Exit IPv6", s.details.exitIpv6)
            InfoRow("Endpoint", s.details.endpoint)
            InfoRow("Protocol", s.details.protocol)
        }
        Spacer(Modifier.height(8.dp))
    }
}
