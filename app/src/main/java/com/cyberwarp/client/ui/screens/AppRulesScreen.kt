package com.cyberwarp.client.ui.screens

import android.app.Application
import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cyberwarp.client.appRules
import com.cyberwarp.client.data.AppRules
import com.cyberwarp.client.data.RuleMode
import com.cyberwarp.client.ui.components.CyberCard
import com.cyberwarp.client.ui.components.CyberTextField
import com.cyberwarp.client.ui.components.SwitchRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class AppEntry(val pkg: String, val label: String)

class AppRulesViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = app.appRules

    val rules: StateFlow<AppRules> =
        repo.rules.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppRules())

    private val _apps = MutableStateFlow<List<AppEntry>?>(null)
    val apps: StateFlow<List<AppEntry>?> = _apps

    init {
        viewModelScope.launch(Dispatchers.IO) { _apps.value = loadApps() }
    }

    /** Launchable apps only (needs the <queries> entry in the manifest on Android 11+). */
    private fun loadApps(): List<AppEntry> {
        val app = getApplication<Application>()
        val pm = app.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return pm.queryIntentActivities(intent, 0)
            .map { AppEntry(it.activityInfo.packageName, it.loadLabel(pm).toString()) }
            .filter { it.pkg != app.packageName }
            .distinctBy { it.pkg }
            .sortedBy { it.label.lowercase() }
    }

    fun setEnabled(on: Boolean) { viewModelScope.launch { repo.setEnabled(on) } }
    fun setMode(mode: RuleMode) { viewModelScope.launch { repo.setMode(mode) } }
    fun toggle(pkg: String, checked: Boolean) { viewModelScope.launch { repo.setChecked(pkg, checked) } }
}

@Composable
fun AppRulesScreen(onBack: () -> Unit, vm: AppRulesViewModel = viewModel()) {
    val rules by vm.rules.collectAsStateWithLifecycle()
    val apps by vm.apps.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("") }
    val shown = remember(apps, query) {
        apps.orEmpty().filter {
            query.isBlank() || it.label.contains(query, ignoreCase = true) || it.pkg.contains(query, ignoreCase = true)
        }
    }

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Back") }
                Text("Per-app rules", style = MaterialTheme.typography.headlineSmall)
            }
        }
        item {
            CyberCard {
                SwitchRow(
                    "Use per-app rules",
                    "Off: every app uses the VPN. Applies the next time you connect.",
                    rules.enabled
                ) { vm.setEnabled(it) }
                if (rules.enabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RuleMode.entries.forEach { m ->
                            FilterChip(
                                selected = rules.mode == m,
                                onClick = { vm.setMode(m) },
                                label = { Text(m.label) }
                            )
                        }
                    }
                    Text(
                        "${rules.packages.size} selected. New apps are not selected automatically. " +
                            "With \"Block connections without VPN\" enabled in Android, apps outside the VPN lose network access.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        if (rules.enabled) {
            item { CyberTextField(query, { query = it }, "Search apps") }
            if (apps == null) {
                item { CircularProgressIndicator() }
            } else {
                items(shown, key = { it.pkg }) { a ->
                    val checked = a.pkg in rules.packages
                    Row(
                        Modifier.fillMaxWidth().clickable { vm.toggle(a.pkg, !checked) },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(checked = checked, onCheckedChange = { vm.toggle(a.pkg, it) })
                        Column(Modifier.weight(1f)) {
                            Text(a.label, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                a.pkg, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}
