package com.cyberwarp.client.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Keystore-backed storage for proxy usernames/passwords. */
class SecureStore(context: Context) {
    private val prefs: SharedPreferences = create(context.applicationContext)
    private val _state = MutableStateFlow(prefs.all.mapValues { it.value?.toString().orEmpty() })
    val state: StateFlow<Map<String, String>> = _state

    fun put(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
        _state.value = _state.value + (key to value)
    }

    private fun create(ctx: Context): SharedPreferences = try {
        open(ctx)
    } catch (e: Exception) {
        // Corrupted keystore / backup restore: reset and start clean.
        ctx.deleteSharedPreferences(FILE)
        open(ctx)
    }

    private fun open(ctx: Context): SharedPreferences = EncryptedSharedPreferences.create(
        ctx, FILE,
        MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    private companion object { const val FILE = "cyberwarp_secure" }
}
