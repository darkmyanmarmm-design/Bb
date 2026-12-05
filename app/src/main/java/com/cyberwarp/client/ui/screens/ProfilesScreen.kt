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
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.data.model.ConnectionState
import com.cyberwarp.client.data.model.Profile
import com.cyberwarp.client.repo
import com.cyberwarp.client.service.TunnelRuntime
import com.cyberwarp.client.service.TunnelService
import com.cyberwarp.client.ui.theme.CyberGreen
import com.cyberwarp.client.ui.theme.CyberMuted
import com.cyberwarp.client.warpAccounts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class ProfilesUiState(
    val profiles: List<Profile> = emptyList(),
    val activeId: String = "",
    val registered: Set<String> = emptySet()
)

class ProfilesViewModel(private val app: Application) : AndroidViewModel(app) {
    private val repo = app.repo
    private val accounts = app.warpAccounts

    val state: StateFlow<ProfilesUiState> =
        combine(repo.profiles, repo.activeProfile, accounts.registeredIds) { l, a, r ->
            ProfilesUiState(l, a.id, r)
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), ProfilesUiState())

    fun activate(id: String) = viewModelScope.launch {
        repo.setActive(id)
        // Switching while connected -> reconnect on the new profile.
        if (TunnelRuntime.connection.value == ConnectionState.Connected) TunnelService.connect(app)
    }

    fun delete(id: String) = viewModelScope.launch {
        val list = repo.profiles.first()
        if (list.size <= 1) return@launch
        val remaining = list.filter { it.id != id }
        val wasActive = repo.activeProfile.first().id == id
        repo.saveProfiles(remaining)
        if (wasActive) repo.setActive(remaining.first().id)
        launch(Dispatchers.IO) { accounts.delete(id) }
    }
}

@Composable
fun ProfilesScreen(onEdit: (String) -> Unit, vm: ProfilesViewModel = viewModel()) {
    val s by vm.state.collectAsStateWithLifecycle()

    LazyColumn(
        Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Profiles", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.weight(1f))
                FilledTonalButton(onClick = { onEdit("new") }) {
                    Icon(Icons.Rounded.Add, null); Spacer(Modifier.width(6.dp)); Text("Add")
                }
            }
        }
        items(s.profiles, key = { it.id }) { p ->
            val active = p.id == s.activeId
            val registered = p.id in s.registered
            Card(
                Modifier.fillMaxWidth().clickable { vm.activate(p.id) },
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(
                    if (active) 2.dp else 1.dp,
                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.5f)
                )
            ) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = active, onClick = { vm.activate(p.id) })
                    Column(Modifier.weight(1f)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            "${p.region} · ${p.protocol.label} · ${p.scene}",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(p.endpoint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
                        Text(
                            if (registered) "WARP registered" else "Not registered: open ✏️ to register",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (registered) CyberGreen else CyberMuted
                        )
                    }
                    IconButton(onClick = { onEdit(p.id) }) { Icon(Icons.Rounded.Edit, "Edit") }
                    IconButton(onClick = { vm.delete(p.id) }, enabled = s.profiles.size > 1) {
                        Icon(Icons.Rounded.Delete, "Delete")
                    }
                }
            }
        }
    }
}
