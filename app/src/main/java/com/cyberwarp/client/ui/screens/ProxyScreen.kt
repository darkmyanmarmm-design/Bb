package com.cyberwarp.client.ui.screens

import android.app.Application
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.model.*
import com.cyberwarp.client.repo
import com.cyberwarp.client.service.TunnelRuntime
import com.cyberwarp.client.ui.components.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class ProxyViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = app.repo
    val state: StateFlow<ProxySettings> =
        repo.proxy.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), ProxySettings())

    private val _notice = MutableStateFlow<String?>(null)
    val notice: StateFlow<String?> = _notice

    fun update(t: (ProxySettings) -> ProxySettings) {
        viewModelScope.launch { repo.updateProxy(t) }
    }

    /** VPN consent granted: persist the toggle. */
    fun enableVpn() {
        _notice.value = null
        update { it.copy(vpnEnabled = true) }
    }

    fun disableVpn() {
        _notice.value = null
        update { it.copy(vpnEnabled = false) }
    }

    /** VPN consent denied: keep Device Traffic off and tell the user why. */
    fun onVpnDenied() {
        _notice.value = "VPN permission denied. Device Traffic stays off; local proxies still work."
        update { it.copy(vpnEnabled = false) }
    }
}

@Composable
fun ProxyScreen(vm: ProxyViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val notice by vm.notice.collectAsStateWithLifecycle()
    val running by TunnelRuntime.proxyStatus.collectAsStateWithLifecycle()

    val requestVpn = rememberVpnPermissionRequest(
        onGranted = { vm.enableVpn() },
        onDenied = { vm.onVpnDenied() }
    )

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("Proxy", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Changes apply the next time you connect.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        if (running.isNotEmpty()) {
            CyberCard {
                Text("Running listeners", style = MaterialTheme.typography.titleMedium)
                running.forEach { (name, where) -> InfoRow(name, where) }
            }
        }

        SectionTitle("Device traffic (VPN)")
        CyberCard {
            SwitchRow(
                "Capture device traffic",
                "Routes apps through the tunnel using Android VpnService",
                s.vpnEnabled
            ) { on -> if (on) requestVpn() else vm.disableVpn() }
            notice?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        }

        SectionTitle("Local proxies")
        LocalProxyCard("SOCKS5 proxy", "Local SOCKS5 listener", s.socks) { n -> vm.update { it.copy(socks = n) } }
        LocalProxyCard("HTTP proxy", "Local HTTP/HTTPS CONNECT listener", s.http) { n -> vm.update { it.copy(http = n) } }

        SectionTitle("Chain proxy")
        ChainProxyCard(s.chain) { n -> vm.update { it.copy(chain = n) } }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun LocalProxyCard(
    title: String, subtitle: String, cfg: LocalProxyConfig, onChange: (LocalProxyConfig) -> Unit
) {
    // Drafts reset only when the *saved* values change (not when just toggling enabled).
    val base = cfg.copy(enabled = false)
    var v4 by remember(base) { mutableStateOf(cfg.listenV4) }
    var v6 by remember(base) { mutableStateOf(cfg.listenV6) }
    var port by remember(base) { mutableStateOf(cfg.port.toString()) }
    var auth by remember(base) { mutableStateOf(cfg.authEnabled) }
    var user by remember(base) { mutableStateOf(cfg.username) }
    var pass by remember(base) { mutableStateOf(cfg.password) }

    val portInt = port.toIntOrNull()?.takeIf { it in 1..65535 }
    val valid = v4.isNotBlank() && v6.isNotBlank() && portInt != null &&
        (!auth || (user.isNotBlank() && pass.isNotBlank()))
    val draft = cfg.copy(
        listenV4 = v4.trim(), listenV6 = v6.trim(), port = portInt ?: cfg.port,
        authEnabled = auth, username = user, password = pass
    )

    CyberCard {
        SwitchRow(title, subtitle, cfg.enabled) { onChange(cfg.copy(enabled = it)) }
        if (cfg.enabled) {
            CyberTextField(v4, { v4 = it }, "Listen IPv4")
            CyberTextField(v6, { v6 = it }, "Listen IPv6")
            CyberTextField(port, { port = it.filter(Char::isDigit).take(5) }, "Port",
                keyboardType = KeyboardType.Number, isError = portInt == null)
            SwitchRow("Require authentication", null, auth) { auth = it }
            if (auth) {
                CyberTextField(user, { user = it }, "Username", isError = user.isBlank())
                CyberTextField(pass, { pass = it }, "Password", password = true, isError = pass.isBlank())
                Text("Credentials are stored with Android Keystore encryption.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Button(onClick = { onChange(draft) }, enabled = valid && draft != cfg) { Text("Save") }
        }
    }
}

@Composable
private fun ChainProxyCard(cfg: ChainProxyConfig, onChange: (ChainProxyConfig) -> Unit) {
    val base = cfg.copy(enabled = false)
    var type by remember(base) { mutableStateOf(cfg.type) }
    var host by remember(base) { mutableStateOf(cfg.host) }
    var port by remember(base) { mutableStateOf(cfg.port.toString()) }
    var auth by remember(base) { mutableStateOf(cfg.authEnabled) }
    var user by remember(base) { mutableStateOf(cfg.username) }
    var pass by remember(base) { mutableStateOf(cfg.password) }

    val portInt = port.toIntOrNull()?.takeIf { it in 1..65535 }
    val valid = host.isNotBlank() && portInt != null && (!auth || (user.isNotBlank() && pass.isNotBlank()))
    val draft = cfg.copy(
        type = type, host = host.trim(), port = portInt ?: cfg.port,
        authEnabled = auth, username = user, password = pass
    )

    CyberCard {
        SwitchRow("Route through secondary proxy", "Traffic exits via this proxy after the primary tunnel",
            cfg.enabled) { onChange(cfg.copy(enabled = it)) }
        if (cfg.enabled) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ChainType.entries.forEach {
                    FilterChip(selected = type == it, onClick = { type = it }, label = { Text(it.label) })
                }
            }
            CyberTextField(host, { host = it }, "Host", isError = host.isBlank())
            CyberTextField(port, { port = it.filter(Char::isDigit).take(5) }, "Port",
                keyboardType = KeyboardType.Number, isError = portInt == null)
            SwitchRow("Require authentication", null, auth) { auth = it }
            if (auth) {
                CyberTextField(user, { user = it }, "Username", isError = user.isBlank())
                CyberTextField(pass, { pass = it }, "Password", password = true, isError = pass.isBlank())
            }
            Button(onClick = { onChange(draft) }, enabled = valid && draft != cfg) { Text("Save") }
        }
    }
}
