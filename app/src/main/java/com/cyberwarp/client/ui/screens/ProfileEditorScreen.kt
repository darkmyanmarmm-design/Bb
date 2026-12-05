package com.cyberwarp.client.ui.screens

import android.app.Application
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.data.WireGuardKeys
import com.cyberwarp.client.data.model.Profile
import com.cyberwarp.client.data.model.Protocol
import com.cyberwarp.client.repo
import com.cyberwarp.client.ui.components.CyberCard
import com.cyberwarp.client.ui.components.CyberTextField
import com.cyberwarp.client.warpAccounts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.UUID

sealed interface RegStatus {
    data object Idle : RegStatus
    data object Working : RegStatus
    data class Ok(val message: String) : RegStatus
    data class Failed(val message: String) : RegStatus
}

data class EditorState(
    val loading: Boolean = true,
    val isNew: Boolean = false,
    val name: String = "",
    val region: String = "Auto / Nearest",
    val scene: String = "Default",
    val protocol: Protocol = Protocol.WIREGUARD,
    val privateKey: String = "",
    val publicKey: String = "",
    val peerKey: String = "",
    val endpoint: String = "",
    val v4: String = "",
    val v6: String = "",
    val dns: String = "",
    val mtu: String = "",
    val reserved: String = "",
    val registered: Boolean = false,
    val accountInfo: String = "",
    val reg: RegStatus = RegStatus.Idle,
    val error: String? = null,
    val info: String? = null,
    val done: Boolean = false
)

class ProfileEditorViewModel(app: Application, handle: SavedStateHandle) : AndroidViewModel(app) {
    private val repo = app.repo
    private val accounts = app.warpAccounts
    private val argId: String = handle["id"] ?: "new"
    private val profileId: String = if (argId == "new") UUID.randomUUID().toString() else argId

    /** Holds the non-editable registration data (device id, token, license, client id...). */
    private var base = WarpConfig()

    private val _s = MutableStateFlow(EditorState(isNew = argId == "new"))
    val state: StateFlow<EditorState> = _s.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.Default) { load() }
    }

    // ------------------------------------------------------------------ load

    private suspend fun load() {
        try {
            if (argId == "new") {
                base = accounts.newConfig()
                _s.value = fill(EditorState(isNew = true, loading = false, name = "My WARP"), base)
                registerNow()   // new profile: auto-register right away
            } else {
                val p = repo.profiles.first().firstOrNull { it.id == argId }
                    ?: throw IllegalStateException("Profile not found.")
                base = accounts.loadOrCreate(argId)
                _s.value = fill(
                    EditorState(
                        isNew = false, loading = false, name = p.name, region = p.region,
                        scene = p.scene, protocol = p.protocol
                    ), base
                )
            }
        } catch (e: Exception) {
            _s.update { it.copy(loading = false, error = e.message ?: "Could not load the profile.") }
        }
    }

    private fun describe(c: WarpConfig) =
        if (c.registered) {
            "Registered with Cloudflare" +
                (if (c.accountType.isNotBlank()) " · ${c.accountType}" else "") +
                (if (c.deviceId.isNotBlank()) " · device ${c.deviceId.take(8)}…" else "")
        } else {
            "Not registered by this app. Keys are valid, but the WARP peer only accepts registered keys."
        }

    private fun fill(s: EditorState, c: WarpConfig) = s.copy(
        privateKey = c.privateKey, publicKey = c.publicKey, peerKey = c.peerPublicKey,
        endpoint = c.endpoint, v4 = c.addressV4, v6 = c.addressV6, dns = c.dns.joinToString(", "),
        mtu = c.mtu.toString(), reserved = c.reserved.joinToString(", "),
        registered = c.registered, accountInfo = describe(c)
    )

    // ------------------------------------------------------------------ editing

    fun edit(t: (EditorState) -> EditorState) = _s.update { t(it).copy(error = null, info = null) }

    /** Editing the private key re-derives the public key; the old registration no longer applies. */
    fun setPrivateKey(text: String) {
        val pub = WireGuardKeys.publicFromPrivate(text).orEmpty()
        _s.update {
            val stillRegistered = base.registered && pub == base.publicKey
            it.copy(
                privateKey = text, publicKey = pub, registered = stillRegistered,
                accountInfo = if (stillRegistered) describe(base) else describe(base.copy(registered = false)),
                error = null, info = null
            )
        }
    }

    fun info(text: String) = _s.update { it.copy(info = text, error = null) }

    private fun resetRegistrationFields(kp: WireGuardKeys.KeyPair) {
        base = base.copy(
            privateKey = kp.privateKey, publicKey = kp.publicKey, registered = false,
            deviceId = "", token = "", licenseKey = "", clientId = "", accountType = "", reserved = emptyList()
        )
    }

    fun regenerate() {
        viewModelScope.launch(Dispatchers.Default) {
            try {
                val kp = WireGuardKeys.generate()
                resetRegistrationFields(kp)
                _s.update {
                    fill(it, base).copy(reg = RegStatus.Idle, info = "New keypair generated. Register it to get a working WARP config.", error = null)
                }
            } catch (e: Exception) {
                _s.update { it.copy(error = e.message ?: "Key generation failed.") }
            }
        }
    }

    fun importWgQuick(text: String) {
        WarpConfig.parseWgQuick(text).fold(
            onSuccess = { c ->
                base = c
                _s.update { fill(it, c).copy(reg = RegStatus.Idle, info = "Profile imported. Keys, addresses and peer were replaced.", error = null) }
            },
            onFailure = { e -> _s.update { it.copy(error = e.message ?: "Could not parse the profile.") } }
        )
    }

    // ------------------------------------------------------------------ registration

    fun register() { viewModelScope.launch(Dispatchers.Default) { registerNow() } }

    private suspend fun registerNow() {
        // Re-registering an already-registered key would duplicate a device; use a fresh keypair instead.
        if (_s.value.registered) {
            try {
                val kp = WireGuardKeys.generate()
                resetRegistrationFields(kp)
                _s.update { fill(it, base) }
            } catch (e: Exception) {
                _s.update { it.copy(reg = RegStatus.Failed(e.message ?: "Key generation failed.")) }
                return
            }
        }
        val cfg = buildConfig(_s.value).getOrElse { e ->
            _s.update { it.copy(reg = RegStatus.Failed(e.message ?: "Invalid fields.")) }
            return
        }
        _s.update { it.copy(reg = RegStatus.Working, error = null, info = null) }
        accounts.register(cfg).fold(
            onSuccess = { r ->
                base = r
                _s.update {
                    fill(it, r).copy(reg = RegStatus.Ok("Registered. Interface ${r.addressV4}, peer ${r.endpoint}."))
                }
            },
            onFailure = { e ->
                _s.update {
                    it.copy(
                        reg = RegStatus.Failed(
                            "${e.message}. The keys and fields below are still editable: " +
                                "you can enter values by hand or import a wgcf profile."
                        )
                    )
                }
            }
        )
    }

    // ------------------------------------------------------------------ save

    private fun buildConfig(s: EditorState): Result<WarpConfig> {
        val ep = WarpConfig.parseEndpoint(s.endpoint)
            ?: return Result.failure(IllegalArgumentException("Endpoint must look like host:port."))
        val reserved = WarpConfig.parseReserved(s.reserved)
            ?: return Result.failure(IllegalArgumentException("Reserved must be three numbers 0-255 (e.g. 12, 34, 56) or empty."))
        val mtu = s.mtu.trim().toIntOrNull()
            ?: return Result.failure(IllegalArgumentException("MTU must be a number."))
        val cfg = base.copy(
            privateKey = s.privateKey, publicKey = s.publicKey, peerPublicKey = s.peerKey,
            addressV4 = s.v4, addressV6 = s.v6,
            dns = s.dns.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() },
            mtu = mtu, endpointHost = ep.first, endpointPort = ep.second,
            endpointIpV4 = if (ep.first == base.endpointHost) base.endpointIpV4 else "",
            reserved = reserved, registered = s.registered
        ).normalized()
        cfg.validate()?.let { return Result.failure(IllegalArgumentException(it)) }
        return Result.success(cfg)
    }

    fun save() {
        val s = _s.value
        if (s.name.isBlank()) { _s.update { it.copy(error = "Name is required.") }; return }
        val cfg = buildConfig(s).getOrElse { e ->
            _s.update { it.copy(error = e.message ?: "Invalid settings.") }
            return
        }
        viewModelScope.launch(Dispatchers.Default) {
            try {
                accounts.save(profileId, cfg)
                val profile = Profile(
                    id = profileId, name = s.name.trim(), region = s.region.trim(),
                    endpoint = cfg.endpoint, protocol = s.protocol, scene = s.scene.trim()
                )
                val list = repo.profiles.first()
                repo.saveProfiles(
                    if (list.any { it.id == profileId }) list.map { if (it.id == profileId) profile else it }
                    else list + profile
                )
                _s.update { it.copy(done = true) }
            } catch (e: Exception) {
                _s.update { it.copy(error = e.message ?: "Could not save.") }
            }
        }
    }
}

@Composable
fun ProfileEditorScreen(onBack: () -> Unit, vm: ProfileEditorViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    val clipboard = LocalClipboardManager.current

    var reveal by remember { mutableStateOf(false) }
    var confirmRegen by remember { mutableStateOf(false) }
    var showImport by remember { mutableStateOf(false) }

    LaunchedEffect(s.done) { if (s.done) onBack() }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).imePadding().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back") }
            Text(if (s.isNew) "New profile" else "Edit profile", style = MaterialTheme.typography.headlineSmall)
        }

        if (s.loading) {
            CircularProgressIndicator()
            return@Column
        }

        CyberCard {
            Text("Profile", style = MaterialTheme.typography.titleMedium)
            CyberTextField(s.name, { v -> vm.edit { it.copy(name = v) } }, "Name", isError = s.name.isBlank())
            CyberTextField(s.region, { v -> vm.edit { it.copy(region = v) } }, "Region")
            CyberTextField(s.scene, { v -> vm.edit { it.copy(scene = v) } }, "Scene")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Protocol.entries.forEach { p ->
                    FilterChip(
                        selected = s.protocol == p,
                        onClick = { vm.edit { it.copy(protocol = p) } },
                        label = { Text(p.label) }
                    )
                }
            }
            if (s.protocol == Protocol.MASQUE) {
                Text(
                    "MASQUE needs a native QUIC core that this build doesn't include. With Device Traffic on, " +
                        "connecting reports an error until you switch the profile to WireGuard.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error
                )
            }
        }

        CyberCard {
            Text("WARP registration", style = MaterialTheme.typography.titleMedium)
            Text(s.accountInfo, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Button(
                onClick = vm::register,
                enabled = s.reg !is RegStatus.Working
            ) { Text(if (s.registered) "Re-register WARP (new keys)" else "Generate / Register WARP") }
            when (val r = s.reg) {
                RegStatus.Idle -> {}
                RegStatus.Working -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
                s.privateKey, vm::setPrivateKey, "Private key",
                password = !reveal, isError = s.publicKey.isBlank()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { reveal = !reveal }) { Text(if (reveal) "Hide" else "Reveal") }
                OutlinedButton(
                    enabled = s.privateKey.isNotBlank(),
                    onClick = { clipboard.setText(AnnotatedString(s.privateKey)); vm.info("Private key copied. Clear your clipboard when done.") }
                ) { Text("Copy private") }
            }
            Text("Public key (derived from the private key)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                s.publicKey.ifBlank { "Invalid private key" },
                style = MaterialTheme.typography.bodySmall, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
            )
            OutlinedButton(
                enabled = s.publicKey.isNotBlank(),
                onClick = { clipboard.setText(AnnotatedString(s.publicKey)); vm.info("Public key copied.") }
            ) { Text("Copy public") }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { confirmRegen = true }) { Text("Regenerate") }
                FilledTonalButton(onClick = { showImport = true }) { Text("Import wg-quick") }
            }
        }

        CyberCard {
            Text("Interface & peer", style = MaterialTheme.typography.titleMedium)
            CyberTextField(s.v4, { v -> vm.edit { it.copy(v4 = v) } }, "Interface IPv4")
            CyberTextField(s.v6, { v -> vm.edit { it.copy(v6 = v) } }, "Interface IPv6")
            CyberTextField(s.dns, { v -> vm.edit { it.copy(dns = v) } }, "DNS servers (comma separated)")
            CyberTextField(
                s.mtu, { v -> vm.edit { it.copy(mtu = v.filter(Char::isDigit).take(4)) } },
                "MTU (1280-1500)", keyboardType = KeyboardType.Number
            )
            CyberTextField(s.peerKey, { v -> vm.edit { it.copy(peerKey = v) } }, "Peer public key")
            CyberTextField(s.endpoint, { v -> vm.edit { it.copy(endpoint = v) } }, "Endpoint (host:port)")
            CyberTextField(s.reserved, { v -> vm.edit { it.copy(reserved = v) } }, "Reserved bytes (e.g. 12, 34, 56)")
        }

        s.error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        s.info?.let { Text(it, color = MaterialTheme.colorScheme.secondary, style = MaterialTheme.typography.bodySmall) }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = vm::save, enabled = s.reg !is RegStatus.Working) { Text("Save") }
            OutlinedButton(onClick = onBack) { Text("Cancel") }
        }
        Text("Changes apply the next time you connect.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
    }

    if (confirmRegen) {
        AlertDialog(
            onDismissRequest = { confirmRegen = false },
            title = { Text("Regenerate keypair?") },
            text = { Text("The current private key is discarded and this profile becomes unregistered until you register the new key.") },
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
                TextButton(enabled = text.isNotBlank(), onClick = { vm.importWgQuick(text); showImport = false }) { Text("Import") }
            },
            dismissButton = { TextButton(onClick = { showImport = false }) { Text("Cancel") } }
        )
    }
}
