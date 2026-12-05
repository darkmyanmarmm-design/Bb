package com.cyberwarp.client.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Keystore-backed string storage. Separate [fileName]s keep proxy credentials and WARP keys apart. */
class SecureStore(context: Context, private val fileName: String = "cyberwarp_secure") {
    private val prefs: SharedPreferences = create(context.applicationContext)
    private val _state = MutableStateFlow(prefs.all.mapValues { it.value?.toString().orEmpty() })
    val state: StateFlow<Map<String, String>> = _state

    fun get(key: String): String? = prefs.getString(key, null)

    fun put(key: String, value: String) = putAll(mapOf(key to value))

    /** Writes all values in one commit. */
    fun putAll(values: Map<String, String>) {
        prefs.edit().apply { values.forEach { (k, v) -> putString(k, v) } }.apply()
        _state.value = _state.value + values
    }

    fun remove(key: String) {
        prefs.edit().remove(key).apply()
        _state.value = _state.value - key
    }

    private fun create(ctx: Context): SharedPreferences = try {
        open(ctx)
    } catch (e: Exception) {
        // Corrupted keystore / backup restore: reset and start clean.
        ctx.deleteSharedPreferences(fileName)
        open(ctx)
    }

    private fun open(ctx: Context): SharedPreferences = EncryptedSharedPreferences.create(
        ctx, fileName,
        MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )
}
