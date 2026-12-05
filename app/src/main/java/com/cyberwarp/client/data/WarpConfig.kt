package com.cyberwarp.client.data

import com.cyberwarp.client.data.model.ProxySettings
import com.cyberwarp.client.net.literalBytes

/**
 * Everything a WireGuard/WARP core needs for one profile. Persisted (encrypted) by [WarpRegistrationManager].
 * [socksPort]/[httpPort] are a snapshot of the enabled local proxies at connect time (not persisted).
 */
data class WarpConfig(
    val privateKey: String = "",
    val publicKey: String = "",
    val addressV4: String = DEFAULT_V4,
    val addressV6: String = DEFAULT_V6,
    val dns: List<String> = DEFAULT_DNS,
    val mtu: Int = DEFAULT_MTU,
    val peerPublicKey: String = CLOUDFLARE_PEER_KEY,
    val endpointHost: String = DEFAULT_ENDPOINT_HOST,
    val endpointPort: Int = DEFAULT_ENDPOINT_PORT,
    /** Fallback IPv4 of the endpoint from registration, used if DNS fails. */
    val endpointIpV4: String = "",
    /** 3 bytes (0-255) put into bytes 1..3 of every WireGuard message; empty = zeros. */
    val reserved: List<Int> = emptyList(),
    val clientId: String = "",
    val deviceId: String = "",
    val token: String = "",
    val licenseKey: String = "",
    val accountType: String = "",
    /** True when these values came from a successful Cloudflare registration of [publicKey]. */
    val registered: Boolean = false,
    val socksPort: Int? = null,
    val httpPort: Int? = null
) {
    val hasKeys: Boolean get() = privateKey.isNotBlank() && publicKey.isNotBlank()

    val endpoint: String
        get() = if (endpointHost.contains(':')) "[$endpointHost]:$endpointPort" else "$endpointHost:$endpointPort"

    fun reservedBytes(): ByteArray? =
        reserved.takeIf { it.size == 3 }?.let { r -> ByteArray(3) { i -> r[i].toByte() } }

    /** Returns a user-facing problem description, or null when the config is usable. */
    fun validate(): String? {
        val priv = WireGuardKeys.decode32(privateKey)
            ?: return "Private key is missing or not a valid 32-byte base64 key."
        if (WireGuardKeys.encode(X25519.publicKey(priv)) != publicKey)
            return "Public key does not match the private key."
        if (WireGuardKeys.decode32(peerPublicKey) == null)
            return "Peer public key must be a 32-byte base64 key."
        if (endpointHost.isBlank() || endpointHost.any { it.isWhitespace() })
            return "Endpoint host is empty or invalid."
        if (endpointPort !in 1..65535) return "Endpoint port must be 1-65535."
        if (literalBytes(addressV4)?.size != 4) return "Interface IPv4 address is invalid."
        if (literalBytes(addressV6)?.size != 16) return "Interface IPv6 address is invalid."
        if (dns.isEmpty() || dns.any { literalBytes(it) == null }) return "DNS servers must be IP addresses."
        if (mtu !in 1280..1500) return "MTU must be between 1280 and 1500."
        if (reserved.isNotEmpty() && (reserved.size != 3 || reserved.any { it !in 0..255 }))
            return "Reserved must be three numbers between 0 and 255."
        return null
    }

    fun requireValid() { validate()?.let { throw IllegalArgumentException(it) } }

    fun normalized(): WarpConfig = copy(
        privateKey = privateKey.trim(),
        publicKey = publicKey.trim(),
        addressV4 = addressV4.substringBefore('/').trim(),
        addressV6 = addressV6.substringBefore('/').trim(),
        dns = dns.map { it.trim() }.filter { it.isNotEmpty() },
        peerPublicKey = peerPublicKey.trim(),
        endpointHost = endpointHost.trim().trim('[', ']'),
        endpointIpV4 = endpointIpV4.trim()
    )

    fun withProxyPorts(p: ProxySettings): WarpConfig = copy(
        socksPort = p.socks.port.takeIf { p.socks.enabled },
        httpPort = p.http.port.takeIf { p.http.enabled }
    )

    /** wg-quick text. Contains the private key. */
    fun toWgQuick(): String = buildString {
        appendLine("[Interface]")
        appendLine("PrivateKey = $privateKey")
        appendLine("Address = $addressV4/32, $addressV6/128")
        appendLine("DNS = ${dns.joinToString(", ")}")
        appendLine("MTU = $mtu")
        if (reserved.size == 3) appendLine("# Reserved = ${reserved.joinToString(", ")}")
        appendLine()
        appendLine("[Peer]")
        appendLine("PublicKey = $peerPublicKey")
        appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
        appendLine("Endpoint = $endpoint")
    }

    companion object {
        const val CLOUDFLARE_PEER_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        const val DEFAULT_ENDPOINT_HOST = "engage.cloudflareclient.com"
        const val DEFAULT_ENDPOINT_PORT = 2408
        const val DEFAULT_V4 = "172.16.0.2"
        const val DEFAULT_V6 = "fd01:5ca1:ab1e:8a2e::2"
        const val DEFAULT_MTU = 1280
        val DEFAULT_DNS = listOf("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111")

        /** "host:port" or "[v6]:port". Returns null when malformed. */
        fun parseEndpoint(s: String): Pair<String, Int>? {
            val t = s.trim()
            if (t.startsWith("[")) {
                val e = t.indexOf(']')
                if (e < 0) return null
                val p = t.substring(e + 1).removePrefix(":").toIntOrNull() ?: return null
                return t.substring(1, e) to p
            }
            val i = t.lastIndexOf(':')
            if (i <= 0) return null
            val p = t.substring(i + 1).toIntOrNull() ?: return null
            return t.substring(0, i) to p
        }

        /** "12, 34, 56" -> [12, 34, 56]; blank -> empty list; anything else -> null. */
        fun parseReserved(text: String): List<Int>? {
            if (text.isBlank()) return emptyList()
            val parts = text.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }
            val nums = parts.map { it.toIntOrNull() ?: return null }
            return nums.takeIf { it.size == 3 && it.all { n -> n in 0..255 } }
        }

        /** Parses a wg-quick profile (e.g. from wgcf). Uses the first [Peer]. */
        fun parseWgQuick(text: String): Result<WarpConfig> = runCatching {
            var section = ""
            val iface = mutableMapOf<String, String>()
            val peer = mutableMapOf<String, String>()
            var reservedComment: List<Int>? = null
            for (raw in text.lineSequence()) {
                val trimmed = raw.trim()
                if (trimmed.startsWith("#")) {
                    val m = Regex("""#\s*reserved\s*=\s*(.+)""", RegexOption.IGNORE_CASE).find(trimmed)
                    if (m != null) reservedComment = parseReserved(m.groupValues[1])
                    continue
                }
                val line = trimmed.substringBefore('#').trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length - 1).trim().lowercase()
                    continue
                }
                val eq = line.indexOf('=')
                if (eq < 0) continue
                val k = line.substring(0, eq).trim().lowercase()
                val v = line.substring(eq + 1).trim()
                when (section) {
                    "interface" -> iface[k] = v
                    "peer" -> if (k !in peer) peer[k] = v
                }
            }
            val priv = iface["privatekey"] ?: throw IllegalArgumentException("No [Interface] PrivateKey found.")
            val pub = WireGuardKeys.publicFromPrivate(priv)
                ?: throw IllegalArgumentException("PrivateKey is not a valid WireGuard key.")
            val d = WarpConfig()
            val addrs = iface["address"].orEmpty().split(',')
                .map { it.trim().substringBefore('/') }.filter { it.isNotEmpty() }
            val dnsList = iface["dns"]?.split(',')?.map { it.trim() }?.filter { literalBytes(it) != null }
            val ep = peer["endpoint"]?.let { parseEndpoint(it) }

            val cfg = d.copy(
                privateKey = priv.trim(),
                publicKey = pub,
                addressV4 = addrs.firstOrNull { !it.contains(':') } ?: d.addressV4,
                addressV6 = addrs.firstOrNull { it.contains(':') } ?: d.addressV6,
                dns = if (dnsList.isNullOrEmpty()) d.dns else dnsList,
                mtu = iface["mtu"]?.toIntOrNull()?.coerceIn(1280, 1500) ?: d.mtu,
                peerPublicKey = peer["publickey"]?.trim() ?: d.peerPublicKey,
                endpointHost = ep?.first ?: d.endpointHost,
                endpointPort = ep?.second ?: d.endpointPort,
                reserved = reservedComment ?: emptyList()
            )
            cfg.validate()?.let { throw IllegalArgumentException(it) }
            cfg
        }
    }
}
