package com.cyberwarp.client.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Owns the WireGuard keypair and WARP interface/peer settings, stored in EncryptedSharedPreferences.
 * Key generation runs X25519 (a few ms to tens of ms), so call [ensureKeys]/[current] off the main thread.
 */
class WarpConfigManager(context: Context) {
    private val store = SecureStore(context, FILE)
    private val _config = MutableStateFlow(load())
    val config: StateFlow<WarpConfig> = _config.asStateFlow()

    /** Returns the stored config, generating (or repairing) the keypair first if needed. */
    @Synchronized
    fun current(): WarpConfig = ensureKeys()

    @Synchronized
    fun ensureKeys(): WarpConfig {
        val c = _config.value
        val derived = WireGuardKeys.publicFromPrivate(c.privateKey)
        return when {
            derived == null -> regenerateKeys()                       // missing or corrupt private key
            derived != c.publicKey -> persist(c.copy(publicKey = derived))  // repair public key
            else -> c
        }
    }

    /** Replaces the keypair. The old public key stops working with any peer it was registered with. */
    @Synchronized
    fun regenerateKeys(): WarpConfig {
        val kp = WireGuardKeys.generate()
        return persist(_config.value.copy(privateKey = kp.privateKey, publicKey = kp.publicKey))
    }

    /** Saves interface/peer settings from [edit]. Keys are never taken from [edit]. */
    @Synchronized
    fun update(edit: WarpConfig): Result<WarpConfig> {
        val keys = ensureKeys()
        val merged = edit.normalized().copy(
            privateKey = keys.privateKey, publicKey = keys.publicKey, socksPort = null, httpPort = null
        )
        merged.validate()?.let { return Result.failure(IllegalArgumentException(it)) }
        return Result.success(persist(merged))
    }

    /** Imports a wg-quick profile, replacing keys, addresses, DNS, MTU, peer and endpoint. */
    @Synchronized
    fun importWgQuick(text: String): Result<WarpConfig> =
        WarpConfig.parseWgQuick(text).mapCatching { persist(it) }

    private fun persist(c: WarpConfig): WarpConfig {
        val clean = c.copy(socksPort = null, httpPort = null)
        store.putAll(
            mapOf(
                K_PRIV to clean.privateKey, K_PUB to clean.publicKey,
                K_V4 to clean.addressV4, K_V6 to clean.addressV6,
                K_DNS to clean.dns.joinToString(","), K_MTU to clean.mtu.toString(),
                K_PEER to clean.peerPublicKey, K_HOST to clean.endpointHost,
                K_PORT to clean.endpointPort.toString()
            )
        )
        _config.value = clean
        return clean
    }

    private fun load(): WarpConfig {
        val d = WarpConfig()
        fun s(k: String, def: String) = store.get(k)?.takeIf { it.isNotBlank() } ?: def
        return WarpConfig(
            privateKey = store.get(K_PRIV).orEmpty(),
            publicKey = store.get(K_PUB).orEmpty(),
            addressV4 = s(K_V4, d.addressV4),
            addressV6 = s(K_V6, d.addressV6),
            dns = s(K_DNS, d.dns.joinToString(",")).split(',').map { it.trim() }.filter { it.isNotEmpty() },
            mtu = store.get(K_MTU)?.toIntOrNull() ?: d.mtu,
            peerPublicKey = s(K_PEER, d.peerPublicKey),
            endpointHost = s(K_HOST, d.endpointHost),
            endpointPort = store.get(K_PORT)?.toIntOrNull() ?: d.endpointPort
        )
    }

    private companion object {
        const val FILE = "cyberwarp_warp"
        const val K_PRIV = "warp.private"
        const val K_PUB = "warp.public"
        const val K_V4 = "warp.v4"
        const val K_V6 = "warp.v6"
        const val K_DNS = "warp.dns"
        const val K_MTU = "warp.mtu"
        const val K_PEER = "warp.peer"
        const val K_HOST = "warp.host"
        const val K_PORT = "warp.port"
    }
}
