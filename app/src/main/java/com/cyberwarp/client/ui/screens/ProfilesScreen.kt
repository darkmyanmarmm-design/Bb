package com.cyberwarp.client.ui.screens

import android.app.Application
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.model.ConnectionState
import com.cyberwarp.client.data.model.Profile
import com.cyberwarp.client.data.model.Protocol
import com.cyberwarp.client.repo
import com.cyberwarp.client.service.TunnelRuntime
import com.cyberwarp.client.service.TunnelService
import com.cyberwarp.client.ui.components.CyberTextField
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class ProfilesUiState(val profiles: List<Profile> = emptyList(), val activeId: String = "")

class ProfilesViewModel(private val app: Application) : AndroidViewModel(app) {
    private val repo = app.repo

    val state: StateFlow<ProfilesUiState> = combine(repo.profiles, repo.activeProfile) { l, a ->
        ProfilesUiState(l, a.id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), ProfilesUiState())

    fun activate(id: String) = viewModelScope.launch {
        repo.setActive(id)
        // Switching while connected -> reconnect on the new profile.
        if (TunnelRuntime.connection.value == ConnectionState.Connected) TunnelService.connect(app)
    }

    fun upsert(p: Profile) = viewModelScope.launch {
        val list = repo.profiles.first()
        repo.saveProfiles(if (list.any { it.id == p.id }) list.map { if (it.id == p.id) p else it } else list + p)
    }

    fun delete(id: String) = viewModelScope.launch {
        val list = repo.profiles.first()
        if (list.size <= 1) return@launch
        val remaining = list.filter { it.id != id }
        val wasActive = repo.activeProfile.first().id == id
        repo.saveProfiles(remaining)
        if (wasActive) repo.setActive(remaining.first().id)
    }
}

@Composable
fun ProfilesScreen(vm: ProfilesViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()
    var editing by remember { mutableStateOf<Profile?>(null) }
    var creating by remember { mutableStateOf(false) }

    LazyColumn(
        Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Profiles", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.weight(1f))
                FilledTonalButton(onClick = { creating = true }) {
                    Icon(Icons.Rounded.Add, null); Spacer(Modifier.width(6.dp)); Text("Add")
                }
            }
        }
        items(s.profiles, key = { it.id }) { p ->
            val active = p.id == s.activeId
            Card(
                Modifier.fillMaxWidth().clickable { vm.activate(p.id) },
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(if (active) 2.dp else 1.dp,
                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.5f))
            ) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = active, onClick = { vm.activate(p.id) })
                    Column(Modifier.weight(1f)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium)
                        Text("${p.region} · ${p.protocol.label} · ${p.scene}", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(p.endpoint, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.secondary)
                    }
                    IconButton(onClick = { editing = p }) { Icon(Icons.Rounded.Edit, "Edit") }
                    IconButton(onClick = { vm.delete(p.id) }, enabled = s.profiles.size > 1) {
                        Icon(Icons.Rounded.Delete, "Delete")
                    }
                }
            }
        }
    }

    if (creating || editing != null) {
        ProfileDialog(
            initial = editing,
            onDismiss = { creating = false; editing = null },
            onSave = { vm.upsert(it); creating = false; editing = null }
        )
    }
}

@Composable
private fun ProfileDialog(initial: Profile?, onDismiss: () -> Unit, onSave: (Profile) -> Unit) {
    var name by remember { mutableStateOf(initial?.name.orEmpty()) }
    var region by remember { mutableStateOf(initial?.region ?: "Auto / Nearest") }
    var endpoint by remember { mutableStateOf(initial?.endpoint.orEmpty()) }
    var scene by remember { mutableStateOf(initial?.scene ?: "Default") }
    var protocol by remember { mutableStateOf(initial?.protocol ?: Protocol.MASQUE) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "New profile" else "Edit profile") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CyberTextField(name, { name = it }, "Name")
                CyberTextField(region, { region = it }, "Region")
                CyberTextField(endpoint, { endpoint = it }, "Endpoint (host:port)")
                CyberTextField(scene, { scene = it }, "Scene")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Protocol.entries.forEach {
                        FilterChip(selected = protocol == it, onClick = { protocol = it }, label = { Text(it.label) })
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = name.isNotBlank() && endpoint.isNotBlank(),
                onClick = {
                    onSave(
                        (initial ?: Profile(name = "", region = "", endpoint = "", protocol = protocol))
                            .copy(name = name.trim(), region = region.trim(), endpoint = endpoint.trim(),
                                scene = scene.trim(), protocol = protocol)
                    )
                }
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}
