package com.cyberwarp.client.ui.screens

import android.app.Application
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.ui.components.CyberCard
import com.cyberwarp.client.ui.components.CyberTextField
import com.cyberwarp.client.warpConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

data class WarpMessage(val text: String, val isError: Boolean)

class WarpConfigViewModel(app: Application) : AndroidViewModel(app) {
    private val manager = app.warpConfig

    val config: StateFlow<WarpConfig> = manager.config

    private val _message = MutableStateFlow<WarpMessage?>(null)
    val message: StateFlow<WarpMessage?> = _message

    init {
        // First launch: generate the Curve25519 keypair off the main thread.
        viewModelScope.launch(Dispatchers.Default) {
            runCatching { manager.ensureKeys() }
                .onFailure { _message.value = WarpMessage(it.message ?: "Key generation failed.", true) }
        }
    }

    fun regenerate() {
        viewModelScope.launch(Dispatchers.Default) {
            runCatching { manager.regenerateKeys() }.fold(
                onSuccess = { _message.value = WarpMessage("New keypair generated. Register the new public key with your WARP peer.", false) },
                onFailure = { _message.value = WarpMessage(it.message ?: "Key generation failed.", true) }
            )
        }
    }

    fun save(draft: WarpConfig) {
        viewModelScope.launch(Dispatchers.Default) {
            manager.update(draft).fold(
                onSuccess = { _message.value = WarpMessage("WARP settings saved. Applies on next connect.", false) },
                onFailure = { _message.value = WarpMessage(it.message ?: "Invalid settings.", true) }
            )
        }
    }

    fun importProfile(text: String) {
        viewModelScope.launch(Dispatchers.Default) {
            manager.importWgQuick(text).fold(
                onSuccess = { _message.value = WarpMessage("Profile imported. Keys, addresses and peer were replaced.", false) },
                onFailure = { _message.value = WarpMessage(it.message ?: "Could not parse profile.", true) }
            )
        }
    }

    fun info(text: String) { _message.value = WarpMessage(text, false) }
}

@Composable
fun WarpConfigSection(vm: WarpConfigViewModel = viewModel()) {
    val cfg by vm.config.collectAsStateWithLifecycle()
    val msg by vm.message.collectAsStateWithLifecycle()
    val clipboard = LocalClipboardManager.current

    var reveal by remember { mutableStateOf(false) }
    var confirmRegen by remember { mutableStateOf(false) }
    var showImport by remember { mutableStateOf(false) }

    // Drafts reset whenever the saved config changes (save, import, regenerate).
    var v4 by remember(cfg) { mutableStateOf(cfg.addressV4) }
    var v6 by remember(cfg) { mutableStateOf(cfg.addressV6) }
    var dns by remember(cfg) { mutableStateOf(cfg.dns.joinToString(", ")) }
    var mtu by remember(cfg) { mutableStateOf(cfg.mtu.toString()) }
    var peer by remember(cfg) { mutableStateOf(cfg.peerPublicKey) }
    var host by remember(cfg) { mutableStateOf(cfg.endpointHost) }
    var port by remember(cfg) { mutableStateOf(cfg.endpointPort.toString()) }

    val draft = cfg.copy(
        addressV4 = v4, addressV6 = v6,
        dns = dns.split(',').map { it.trim() }.filter { it.isNotEmpty() },
        mtu = mtu.toIntOrNull() ?: 0,
        peerPublicKey = peer, endpointHost = host,
        endpointPort = port.toIntOrNull() ?: 0
    )

    CyberCard {
        Text("WireGuard keys", style = MaterialTheme.typography.titleMedium)

        Text("Public key", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            cfg.publicKey.ifBlank { "Generating…" },
            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedButton(
                enabled = cfg.publicKey.isNotBlank(),
                onClick = { clipboard.setText(AnnotatedString(cfg.publicKey)); vm.info("Public key copied.") }
            ) { Text("Copy") }
        }

        Text("Private key", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            when {
                cfg.privateKey.isBlank() -> "Generating…"
                reveal -> cfg.privateKey
                else -> "•".repeat(44)
            },
            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(enabled = cfg.privateKey.isNotBlank(), onClick = { reveal = !reveal }) {
                Text(if (reveal) "Hide" else "Reveal")
            }
            OutlinedButton(
                enabled = cfg.privateKey.isNotBlank(),
                onClick = { clipboard.setText(AnnotatedString(cfg.privateKey)); vm.info("Private key copied. Clear your clipboard when done.") }
            ) { Text("Copy") }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { confirmRegen = true }) { Text("Regenerate") }
            FilledTonalButton(onClick = { showImport = true }) { Text("Import profile") }
        }
        Text(
            "Keys are generated on this device and stored with Android Keystore encryption. " +
                "A new public key only works once it is registered with the WARP peer; " +
                "importing a wgcf profile gives you registered values.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    CyberCard {
        Text("Interface & peer", style = MaterialTheme.typography.titleMedium)
        CyberTextField(v4, { v4 = it }, "Interface IPv4")
        CyberTextField(v6, { v6 = it }, "Interface IPv6")
        CyberTextField(dns, { dns = it }, "DNS servers (comma separated)")
        CyberTextField(mtu, { mtu = it.filter(Char::isDigit).take(4) }, "MTU (1280-1500)", keyboardType = KeyboardType.Number)
        CyberTextField(peer, { peer = it }, "Peer public key")
        CyberTextField(host, { host = it }, "Endpoint host")
        CyberTextField(port, { port = it.filter(Char::isDigit).take(5) }, "Endpoint port", keyboardType = KeyboardType.Number)
        Button(onClick = { vm.save(draft) }, enabled = draft != cfg) { Text("Save") }
        msg?.let {
            Text(
                it.text, style = MaterialTheme.typography.bodySmall,
                color = if (it.isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary
            )
        }
    }

    if (confirmRegen) {
        AlertDialog(
            onDismissRequest = { confirmRegen = false },
            title = { Text("Regenerate keypair?") },
            text = { Text("The current private key is discarded. Any peer that knew the old public key will reject this device until the new one is registered.") },
            confirmButton = { TextButton(onClick = { vm.regenerate(); confirmRegen = false; reveal = false }) { Text("Regenerate") } },
            dismissButton = { TextButton(onClick = { confirmRegen = false }) { Text("Cancel") } }
        )
    }

    if (showImport) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showImport = false },
            title = { Text("Import WireGuard profile") },
            text = {
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    label = { Text("Paste wg-quick config") },
                    minLines = 6, maxLines = 10, modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(enabled = text.isNotBlank(), onClick = { vm.importProfile(text); showImport = false }) { Text("Import") }
            },
            dismissButton = { TextButton(onClick = { showImport = false }) { Text("Cancel") } }
        )
    }
}
