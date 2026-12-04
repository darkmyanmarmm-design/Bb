package com.cyberwarp.client.data.model

import java.util.UUID

enum class Protocol(val label: String) {
    MASQUE("MASQUE / HTTP3"),
    WIREGUARD("WireGuard")
}

enum class IpPreference(val label: String) {
    DUAL("Dual stack"), IPV4("IPv4 only"), IPV6("IPv6 only")
}

enum class ChainType(val label: String) { SOCKS5("SOCKS5"), HTTP("HTTP") }

enum class ConnectionState { Disconnected, Connecting, Connected, Disconnecting }

data class Profile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val region: String,
    val endpoint: String,
    val protocol: Protocol,
    val scene: String = "Default"
)

data class LocalProxyConfig(
    val enabled: Boolean = false,
    val listenV4: String = "127.0.0.1",
    val listenV6: String = "::1",
    val port: Int = 1080,
    val authEnabled: Boolean = false,
    val username: String = "",   // persisted in EncryptedSharedPreferences
    val password: String = ""    // persisted in EncryptedSharedPreferences
)

data class ChainProxyConfig(
    val enabled: Boolean = false,
    val type: ChainType = ChainType.SOCKS5,
    val host: String = "",
    val port: Int = 1080,
    val authEnabled: Boolean = false,
    val username: String = "",
    val password: String = ""
)

data class ProxySettings(
    val vpnEnabled: Boolean = false,
    val socks: LocalProxyConfig = LocalProxyConfig(port = 1080),
    val http: LocalProxyConfig = LocalProxyConfig(port = 8080),
    val chain: ChainProxyConfig = ChainProxyConfig()
)

data class AppSettings(
    val killSwitch: Boolean = true,
    val ipPreference: IpPreference = IpPreference.DUAL,
    val autoConnect: Boolean = false,
    val activeProfileId: String? = null
)

/** Bytes per second. */
data class TrafficSample(val down: Long, val up: Long)

data class ConnectionDetails(
    val exitIpv4: String = "—",
    val exitIpv6: String = "—",
    val endpoint: String = "—",
    val protocol: String = "—"
)
