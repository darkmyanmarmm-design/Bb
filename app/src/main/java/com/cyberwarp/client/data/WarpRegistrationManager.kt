package com.cyberwarp.client.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.time.Instant
import java.util.Base64
import javax.net.ssl.SSLException

/**
 * Per-profile WARP keys + registration data, in EncryptedSharedPreferences (one JSON blob per profile id).
 * Key generation is a few ms of BigInteger math and registration is network I/O: call off the main thread.
 */
class WarpRegistrationManager(context: Context) {
    private val store = SecureStore(context, FILE)

    /** Profile ids whose stored config came from a successful Cloudflare registration. */
    val registeredIds: Flow<Set<String>> = store.state.map { all ->
        all.filter { (k, v) ->
            k.startsWith(PREFIX) && runCatching { JSONObject(v).optBoolean("registered") }.getOrDefault(false)
        }.keys.map { it.removePrefix(PREFIX) }.toSet()
    }.distinctUntilChanged()

    fun load(profileId: String): WarpConfig? =
        store.get(PREFIX + profileId)?.let { runCatching { decode(it) }.getOrNull() }

    /** A fresh config with a newly generated Curve25519 keypair (not yet stored or registered). */
    fun newConfig(): WarpConfig {
        val kp = WireGuardKeys.generate()
        return WarpConfig(privateKey = kp.privateKey, publicKey = kp.publicKey)
    }

    /** Returns the stored config, generating (or repairing) the keypair if it is missing or corrupt. */
    @Synchronized
    fun loadOrCreate(profileId: String): WarpConfig {
        val existing = load(profileId)
        if (existing != null) {
            val derived = WireGuardKeys.publicFromPrivate(existing.privateKey)
            if (derived != null) {
                if (derived == existing.publicKey) return existing
                return existing.copy(publicKey = derived).also { save(profileId, it) }
            }
        }
        return newConfig().also { save(profileId, it) }
    }

    fun save(profileId: String, cfg: WarpConfig) {
        store.put(PREFIX + profileId, encode(cfg.copy(socksPort = null, httpPort = null)))
    }

    fun delete(profileId: String) = store.remove(PREFIX + profileId)

    /** Registers [cfg].publicKey with Cloudflare and returns [cfg] filled with the assigned parameters. */
    suspend fun register(cfg: WarpConfig): Result<WarpConfig> = withContext(Dispatchers.IO) {
        try {
            Result.success(WarpApi.register(cfg))
        } catch (e: Exception) {
            Result.failure(IOException(friendly(e), e))
        }
    }

    private fun friendly(e: Exception): String = when (e) {
        is UnknownHostException -> "Cannot reach api.cloudflareclient.com (no internet, or DNS is blocked)"
        is SocketTimeoutException -> "Cloudflare did not answer in time"
        is SSLException -> "TLS connection to Cloudflare failed (${e.message})"
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun encode(c: WarpConfig): String = JSONObject()
        .put("priv", c.privateKey).put("pub", c.publicKey)
        .put("v4", c.addressV4).put("v6", c.addressV6)
        .put("dns", JSONArray(c.dns)).put("mtu", c.mtu)
        .put("peer", c.peerPublicKey).put("host", c.endpointHost).put("port", c.endpointPort)
        .put("ip4", c.endpointIpV4).put("reserved", JSONArray(c.reserved))
        .put("clientId", c.clientId).put("deviceId", c.deviceId).put("token", c.token)
        .put("license", c.licenseKey).put("account", c.accountType).put("registered", c.registered)
        .toString()

    private fun decode(json: String): WarpConfig {
        val o = JSONObject(json)
        val d = WarpConfig()
        val dnsArr = o.optJSONArray("dns")
        val dns = if (dnsArr != null) List(dnsArr.length()) { dnsArr.getString(it) } else d.dns
        val resArr = o.optJSONArray("reserved")
        val reserved = if (resArr != null) List(resArr.length()) { resArr.getInt(it) } else emptyList()
        return WarpConfig(
            privateKey = o.optString("priv"), publicKey = o.optString("pub"),
            addressV4 = o.optString("v4", d.addressV4), addressV6 = o.optString("v6", d.addressV6),
            dns = dns, mtu = o.optInt("mtu", d.mtu),
            peerPublicKey = o.optString("peer", d.peerPublicKey),
            endpointHost = o.optString("host", d.endpointHost), endpointPort = o.optInt("port", d.endpointPort),
            endpointIpV4 = o.optString("ip4"), reserved = reserved,
            clientId = o.optString("clientId"), deviceId = o.optString("deviceId"), token = o.optString("token"),
            licenseKey = o.optString("license"), accountType = o.optString("account"),
            registered = o.optBoolean("registered")
        )
    }

    private companion object {
        const val FILE = "cyberwarp_warp_profiles"
        const val PREFIX = "cfg."
    }
}

/**
 * Cloudflare WARP client registration. This API is undocumented (it is the call the official client and
 * wgcf make) and can change. If registration starts failing with 4xx, update these two constants first.
 */
object WarpApi {
    private const val BASE = "https://api.cloudflareclient.com/v0a2158"
    private const val CLIENT_VERSION = "a-6.10-2158"
    private const val USER_AGENT = "okhttp/3.12.1"

    fun register(cfg: WarpConfig): WarpConfig {
        require(cfg.hasKeys) { "Generate a keypair first." }
        val body = JSONObject()
            .put("key", cfg.publicKey)
            .put("install_id", "")
            .put("fcm_token", "")
            .put("tos", Instant.now().toString())
            .put("type", "Android")
            .put("model", "PC")
            .put("locale", "en_US")
        val (code, text) = post("$BASE/reg", body.toString())
        if (code !in 200..299) throw IOException(httpError(code, text))
        return parse(cfg, text)
    }

    private fun post(url: String, payload: String): Pair<Int, String> {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 15_000
            conn.readTimeout = 20_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.setRequestProperty("CF-Client-Version", CLIENT_VERSION)
            conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            return code to text
        } finally {
            conn.disconnect()
        }
    }

    private fun httpError(code: Int, body: String): String {
        val snippet = body.replace(Regex("\\s+"), " ").take(160)
        val hint = when (code) {
            403 -> " (Cloudflare rejected the request: the client-version header may be outdated, or your network is blocked)"
            429 -> " (rate limited: wait a few minutes and retry)"
            else -> ""
        }
        return "Registration failed: HTTP $code$hint${if (snippet.isNotEmpty()) " - $snippet" else ""}"
    }

    private fun parse(cfg: WarpConfig, text: String): WarpConfig {
        val o = try { JSONObject(text) } catch (e: Exception) { throw IOException("Unexpected registration response") }
        val config = o.optJSONObject("config") ?: throw IOException("Registration response has no config")
        val peers = config.optJSONArray("peers")
        val peer = peers?.optJSONObject(0) ?: throw IOException("Registration response has no peer")
        val addrs = config.optJSONObject("interface")?.optJSONObject("addresses")
            ?: throw IOException("Registration response has no interface addresses")

        val ep = peer.optJSONObject("endpoint")
        val hostField = ep?.optString("host").orEmpty()
        val parsed = WarpConfig.parseEndpoint(hostField)
        val host = parsed?.first ?: hostField.substringBefore(':').ifBlank { WarpConfig.DEFAULT_ENDPOINT_HOST }
        val port = parsed?.second?.takeIf { it in 1..65535 } ?: WarpConfig.DEFAULT_ENDPOINT_PORT
        val ip4 = ep?.optString("v4").orEmpty().substringBeforeLast(':', "")

        val clientId = config.optString("client_id")
        val reserved = runCatching {
            Base64.getDecoder().decode(clientId).take(3).map { it.toInt() and 0xFF }
        }.getOrDefault(emptyList()).takeIf { it.size == 3 } ?: emptyList()

        val merged = cfg.copy(
            addressV4 = addrs.optString("v4").ifBlank { cfg.addressV4 },
            addressV6 = addrs.optString("v6").ifBlank { cfg.addressV6 },
            peerPublicKey = peer.optString("public_key").ifBlank { cfg.peerPublicKey },
            endpointHost = host, endpointPort = port, endpointIpV4 = ip4,
            reserved = reserved, clientId = clientId,
            deviceId = o.optString("id"), token = o.optString("token"),
            licenseKey = o.optJSONObject("account")?.optString("license").orEmpty(),
            accountType = o.optJSONObject("account")?.optString("account_type").orEmpty(),
            registered = true
        ).normalized()
        merged.validate()?.let { throw IOException("Registration returned an unusable config: $it") }
        return merged
    }
}
