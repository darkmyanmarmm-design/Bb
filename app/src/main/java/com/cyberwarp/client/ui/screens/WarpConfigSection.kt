package com.cyberwarp.client.ui.screens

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
import com.cyberwarp.client.ui.components.CyberCard
import com.cyberwarp.client.ui.components.CyberTextField

/**
 * WARP registration, keys and interface/peer fields for one profile.
 * State lives in ProfileEditorViewModel; this composable only renders it and reports edits.
 * It emits several cards, so call it inside a Column.
 */
@Composable
fun WarpConfigSection(
    s: EditorState,
    onRegister: () -> Unit,
    onPrivateKey: (String) -> Unit,
    onEdit: ((EditorState) -> EditorState) -> Unit,
    onRegenerate: () -> Unit,
    onImport: (String) -> Unit,
    onInfo: (String) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var reveal by remember { mutableStateOf(false) }
    var confirmRegen by remember { mutableStateOf(false) }
    var showImport by remember { mutableStateOf(false) }

    CyberCard {
        Text("WARP registration", style = MaterialTheme.typography.titleMedium)
        Text(s.accountInfo, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Button(onClick = onRegister, enabled = s.reg !is RegStatus.Working) {
            Text(if (s.registered) "Re-register WARP (new keys)" else "Generate / Register WARP")
        }
        when (val r = s.reg) {
            RegStatus.Idle -> {}
            RegStatus.Working -> Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                Text("Contacting Cloudflare…", style = MaterialTheme.typography.bodySmall)
            }
            is RegStatus.Ok -> Text(r.message, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
            is RegStatus.Failed -> Text(r.message, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }

    CyberCard {
        Text("Keys", style = MaterialTheme.typography.titleMedium)
        CyberTextField(
            value = s.privateKey, onValueChange = onPrivateKey, label = "Private key",
            isError = s.publicKey.isBlank(), password = !reveal
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { reveal = !reveal }) { Text(if (reveal) "Hide" else "Reveal") }
            OutlinedButton(
                enabled = s.privateKey.isNotBlank(),
                onClick = {
                    clipboard.setText(AnnotatedString(s.privateKey))
                    onInfo("Private key copied. Clear your clipboard when done.")
                }
            ) { Text("Copy private") }
        }
        Text(
            "Public key (derived from the private key)",
            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            s.publicKey.ifBlank { "Invalid private key" },
            style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace
        )
        OutlinedButton(
            enabled = s.publicKey.isNotBlank(),
            onClick = { clipboard.setText(AnnotatedString(s.publicKey)); onInfo("Public key copied.") }
        ) { Text("Copy public") }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { confirmRegen = true }) { Text("Regenerate") }
            FilledTonalButton(onClick = { showImport = true }) { Text("Import wg-quick") }
        }
    }

    CyberCard {
        Text("Interface & peer", style = MaterialTheme.typography.titleMedium)
        CyberTextField(s.v4, { v -> onEdit { it.copy(v4 = v) } }, "Interface IPv4")
        CyberTextField(s.v6, { v -> onEdit { it.copy(v6 = v) } }, "Interface IPv6")
        CyberTextField(s.dns, { v -> onEdit { it.copy(dns = v) } }, "DNS servers (comma separated)")
        CyberTextField(
            s.mtu, { v -> onEdit { it.copy(mtu = v.filter(Char::isDigit).take(4)) } },
            "MTU (1280-1500)", keyboardType = KeyboardType.Number
        )
        CyberTextField(s.peerKey, { v -> onEdit { it.copy(peerKey = v) } }, "Peer public key")
        CyberTextField(s.endpoint, { v -> onEdit { it.copy(endpoint = v) } }, "Endpoint (host:port)")
        CyberTextField(s.reserved, { v -> onEdit { it.copy(reserved = v) } }, "Reserved bytes (e.g. 12, 34, 56)")
    }

    if (confirmRegen) {
        AlertDialog(
            onDismissRequest = { confirmRegen = false },
            title = { Text("Regenerate keypair?") },
            text = { Text("The current private key is discarded and this profile becomes unregistered until you register the new key.") },
            confirmButton = {
                TextButton(onClick = { onRegenerate(); confirmRegen = false; reveal = false }) { Text("Regenerate") }
            },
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
                TextButton(enabled = text.isNotBlank(), onClick = { onImport(text); showImport = false }) { Text("Import") }
            },
            dismissButton = { TextButton(onClick = { showImport = false }) { Text("Cancel") } }
        )
    }
}
