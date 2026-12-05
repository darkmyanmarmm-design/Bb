package com.cyberwarp.client.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import com.cyberwarp.client.data.model.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore("cyberwarp_settings")

private fun LocalProxyConfig.withCreds(prefix: String, s: Map<String, String>) =
    copy(username = s["$prefix.user"].orEmpty(), password = s["$prefix.pass"].orEmpty())

private fun ChainProxyConfig.withCreds(prefix: String, s: Map<String, String>) =
    copy(username = s["$prefix.user"].orEmpty(), password = s["$prefix.pass"].orEmpty())

class SettingsRepository(context: Context) {
    private val ds = context.applicationContext.dataStore
    private val secure = SecureStore(context)
    private val mutex = Mutex()

    private object K {
        val PROFILES = stringPreferencesKey("profiles_json")
        val ACTIVE = stringPreferencesKey("active_profile")
        val KILL = booleanPreferencesKey("kill_switch")
        val IP = stringPreferencesKey("ip_pref")
        val AUTO = booleanPreferencesKey("auto_connect")
        val VPN = booleanPreferencesKey("vpn_enabled")
        val SOCKS = stringPreferencesKey("socks_json")
        val HTTP = stringPreferencesKey("http_json")
        val CHAIN = stringPreferencesKey("chain_json")
    }

    private val prefs: Flow<Preferences> = ds.data.catch {
        if (it is IOException) emit(emptyPreferences()) else throw it
    }

    val profiles: Flow<List<Profile>> = prefs
        .map { p -> p[K.PROFILES]?.let(::parseProfiles)?.takeIf { it.isNotEmpty() } ?: DEFAULT_PROFILES }
        .distinctUntilChanged()

    val settings: Flow<AppSettings> = prefs.map { p ->
        AppSettings(
            killSwitch = p[K.KILL] ?: true,
            ipPreference = enumOf(p[K.IP], IpPreference.DUAL),
            autoConnect = p[K.AUTO] ?: false,
            activeProfileId = p[K.ACTIVE]
        )
    }.distinctUntilChanged()

    val proxy: Flow<ProxySettings> = combine(prefs, secure.state) { p, sec ->
        val d = ProxySettings()
        ProxySettings(
            vpnEnabled = p[K.VPN] ?: false,
            socks = decodeLocal(p[K.SOCKS], d.socks).withCreds("socks", sec),
            http = decodeLocal(p[K.HTTP], d.http).withCreds("http", sec),
            chain = decodeChain(p[K.CHAIN], d.chain).withCreds("chain", sec)
        )
    }.distinctUntilChanged()

    val activeProfile: Flow<Profile> = combine(profiles, settings) { list, s ->
        list.firstOrNull { it.id == s.activeProfileId } ?: list.first()
    }.distinctUntilChanged()

    suspend fun updateSettings(t: (AppSettings) -> AppSettings) = mutex.withLock {
        val n = t(settings.first())
        ds.edit {
            it[K.KILL] = n.killSwitch
            it[K.IP] = n.ipPreference.name
            it[K.AUTO] = n.autoConnect
            val active = n.activeProfileId
            if (active != null) it[K.ACTIVE] = active else it.remove(K.ACTIVE)
        }
    }

    suspend fun setActive(id: String) = updateSettings { it.copy(activeProfileId = id) }

    suspend fun saveProfiles(list: List<Profile>) = mutex.withLock {
        ds.edit { it[K.PROFILES] = encodeProfiles(list) }
    }

    suspend fun updateProxy(t: (ProxySettings) -> ProxySettings) = mutex.withLock {
        val n = t(proxy.first())
        secure.put("socks.user", n.socks.username); secure.put("socks.pass", n.socks.password)
        secure.put("http.user", n.http.username);   secure.put("http.pass", n.http.password)
        secure.put("chain.user", n.chain.username); secure.put("chain.pass", n.chain.password)
        ds.edit {
            it[K.VPN] = n.vpnEnabled
            it[K.SOCKS] = n.socks.encode()
            it[K.HTTP] = n.http.encode()
            it[K.CHAIN] = n.chain.encode()
        }
    }

    companion object {
        // WireGuard first: it is the protocol the built-in engine can actually run.
        // Open a profile's editor to generate/register its WARP keys.
        val DEFAULT_PROFILES = listOf(
            Profile("default-wg", "WARP WireGuard", "Auto / Nearest", "engage.cloudflareclient.com:2408", Protocol.WIREGUARD, "Everyday"),
            Profile("default-masque", "WARP Auto (MASQUE)", "Auto / Nearest", "162.159.198.2:443", Protocol.MASQUE, "Experimental")
        )
    }
}
