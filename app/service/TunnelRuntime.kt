package com.cyberwarp.client.service

import com.cyberwarp.client.data.model.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

/** Process-wide live state written by TunnelService, read by ViewModels. */
object TunnelRuntime {
    const val WINDOW = 60

    val connection = MutableStateFlow(ConnectionState.Disconnected)
    val connectedSince = MutableStateFlow<Long?>(null)
    val traffic = MutableStateFlow<List<TrafficSample>>(emptyList())
    val details = MutableStateFlow(ConnectionDetails())
    val error = MutableStateFlow<String?>(null)
    /** True while the kill switch keeps the VPN up and blackholes traffic after a failure. */
    val blocked = MutableStateFlow(false)

    fun push(s: TrafficSample) = traffic.update { (it + s).takeLast(WINDOW) }

    fun resetSession() {
        connectedSince.value = null
        traffic.value = emptyList()
        details.value = ConnectionDetails()
    }
}
