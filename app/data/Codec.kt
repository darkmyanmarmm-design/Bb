package com.cyberwarp.client.data

import com.cyberwarp.client.data.model.*
import org.json.JSONArray
import org.json.JSONObject

/** Credentials are intentionally NOT serialized here; they live in SecureStore. */

internal inline fun <reified E : Enum<E>> enumOf(name: String?, default: E): E =
    enumValues<E>().firstOrNull { it.name == name } ?: default

internal fun encodeProfiles(list: List<Profile>): String =
    JSONArray(list.map {
        JSONObject().put("id", it.id).put("name", it.name).put("region", it.region)
            .put("endpoint", it.endpoint).put("protocol", it.protocol.name).put("scene", it.scene)
    }).toString()

internal fun parseProfiles(json: String): List<Profile>? = runCatching {
    val a = JSONArray(json)
    List(a.length()) {
        val o = a.getJSONObject(it)
        Profile(
            id = o.getString("id"), name = o.getString("name"),
            region = o.optString("region"), endpoint = o.optString("endpoint"),
            protocol = enumOf(o.optString("protocol"), Protocol.MASQUE),
            scene = o.optString("scene", "Default")
        )
    }
}.getOrNull()

internal fun LocalProxyConfig.encode(): String = JSONObject()
    .put("enabled", enabled).put("listenV4", listenV4).put("listenV6", listenV6)
    .put("port", port).put("authEnabled", authEnabled).toString()

internal fun decodeLocal(json: String?, d: LocalProxyConfig): LocalProxyConfig {
    if (json == null) return d
    return runCatching {
        val o = JSONObject(json)
        d.copy(
            enabled = o.optBoolean("enabled", d.enabled),
            listenV4 = o.optString("listenV4", d.listenV4),
            listenV6 = o.optString("listenV6", d.listenV6),
            port = o.optInt("port", d.port),
            authEnabled = o.optBoolean("authEnabled", d.authEnabled)
        )
    }.getOrDefault(d)
}

internal fun ChainProxyConfig.encode(): String = JSONObject()
    .put("enabled", enabled).put("type", type.name).put("host", host)
    .put("port", port).put("authEnabled", authEnabled).toString()

internal fun decodeChain(json: String?, d: ChainProxyConfig): ChainProxyConfig {
    if (json == null) return d
    return runCatching {
        val o = JSONObject(json)
        d.copy(
            enabled = o.optBoolean("enabled", d.enabled),
            type = enumOf(o.optString("type"), ChainType.SOCKS5),
            host = o.optString("host", d.host),
            port = o.optInt("port", d.port),
            authEnabled = o.optBoolean("authEnabled", d.authEnabled)
        )
    }.getOrDefault(d)
}
