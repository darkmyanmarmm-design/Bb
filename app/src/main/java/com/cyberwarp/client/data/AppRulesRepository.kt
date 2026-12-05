package com.cyberwarp.client.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException

private val Context.rulesDataStore: DataStore<Preferences> by preferencesDataStore("cyberwarp_app_rules")

enum class RuleMode(val label: String) {
    ONLY_SELECTED("Only selected apps use the VPN"),
    BYPASS_SELECTED("Selected apps bypass the VPN")
}

data class AppRules(
    val enabled: Boolean = false,
    val mode: RuleMode = RuleMode.ONLY_SELECTED,
    val packages: Set<String> = emptySet()
)

class AppRulesRepository(context: Context) {
    private val ds = context.applicationContext.rulesDataStore

    private object K {
        val ENABLED = booleanPreferencesKey("enabled")
        val MODE = stringPreferencesKey("mode")
        val PKGS = stringSetPreferencesKey("packages")
    }

    val rules: Flow<AppRules> = ds.data
        .catch { if (it is IOException) emit(emptyPreferences()) else throw it }
        .map { p ->
            AppRules(
                enabled = p[K.ENABLED] ?: false,
                mode = RuleMode.entries.firstOrNull { it.name == p[K.MODE] } ?: RuleMode.ONLY_SELECTED,
                packages = p[K.PKGS] ?: emptySet()
            )
        }
        .distinctUntilChanged()

    suspend fun current(): AppRules = rules.first()

    suspend fun setEnabled(on: Boolean) { ds.edit { it[K.ENABLED] = on } }

    suspend fun setMode(mode: RuleMode) { ds.edit { it[K.MODE] = mode.name } }

    suspend fun setChecked(pkg: String, checked: Boolean) {
        ds.edit {
            val cur = it[K.PKGS]?.toMutableSet() ?: mutableSetOf()
            if (checked) cur.add(pkg) else cur.remove(pkg)
            it[K.PKGS] = cur
        }
    }
}
