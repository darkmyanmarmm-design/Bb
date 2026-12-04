package com.cyberwarp.client.net

import com.cyberwarp.client.data.model.ChainProxyConfig
import com.cyberwarp.client.data.model.ChainType
import com.cyberwarp.client.data.model.IpPreference
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * ===================== EGRESS HOOK POINT =====================
 * Every byte that leaves the device (TUN flows AND local proxy clients) goes through here.
 * Today: direct via protect()-ed sockets, or via the user's chain proxy.
 * To add a WARP core, make connect()/openUdp() open streams/datagrams inside the core's
 * userspace netstack instead of plain sockets.
 */
class Outbound(
    private val chain: ChainProxyConfig?,
    private val pref: IpPreference = IpPreference.DUAL
) {

    fun connect(host: String, port: Int): Socket {
        val c = chain ?: return connectDirect(host, port, 10_000, pref)
        val s = connectDirect(c.host.trim(), c.port, 10_000, IpPreference.DUAL)
        try {
            s.soTimeout = 15_000
            when (c.type) {
                ChainType.SOCKS5 -> Socks5Client.open(c, s, 1, host, port)
                ChainType.HTTP -> httpConnect(c, s, host, port)
            }
            s.soTimeout = 0
            return s
        } catch (e: Exception) {
            runCatching { s.close() }
            throw e
        }
    }

    fun openUdp(bufSize: Int = 2048): UdpSession {
        val c = chain ?: return DirectUdp(bufSize)
        return when (c.type) {
            ChainType.SOCKS5 -> ChainSocksUdp(c, this, bufSize)
            ChainType.HTTP -> DnsOverTcp(this)   // HTTP proxies can't carry UDP; DNS falls back to TCP
        }
    }

    /** Socket creation order matters: bind() forces the fd to exist so protect() has something to mark. */
    internal fun connectDirect(host: String, port: Int, timeoutMs: Int, pref: IpPreference): Socket {
        var addrs = InetAddress.getAllByName(host.trim('[', ']')).toList()
        if (!isIpLiteral(host)) {
            addrs = when (pref) {
                IpPreference.IPV4 -> addrs.filterIsInstance<Inet4Address>()
                IpPreference.IPV6 -> addrs.filterIsInstance<Inet6Address>()
                IpPreference.DUAL -> addrs
            }
            if (addrs.isEmpty()) throw UnknownHostException("No ${pref.label} address for $host")
        }
        var last: IOException? = null
        for (a in addrs.take(4)) {
            val s = Socket()
            try {
                s.bind(null)
                SocketProtector.protect(s)
                s.connect(InetSocketAddress(a, port), timeoutMs)
                s.tcpNoDelay = true
                return s
            } catch (e: IOException) {
                runCatching { s.close() }
                last = e
            }
        }
        throw last ?: IOException("No address for $host")
    }

    private fun httpConnect(c: ChainProxyConfig, s: Socket, host: String, port: Int) {
        val hp = if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
        val sb = StringBuilder("CONNECT $hp HTTP/1.1\r\nHost: $hp\r\n")
        if (c.authEnabled) {
            val tok = Base64.getEncoder().encodeToString("${c.username}:${c.password}".toByteArray())
            sb.append("Proxy-Authorization: Basic $tok\r\n")
        }
        sb.append("\r\n")
        s.getOutputStream().apply { write(sb.toString().toByteArray(Charsets.ISO_8859_1)); flush() }
        val head = readHead(s.getInputStream()) ?: throw IOException("Chain proxy closed the connection")
        val statusLine = head.lineSequence().first()
        if (statusLine.split(' ').getOrNull(1) != "200") throw ConnectException("Chain HTTP proxy: $statusLine")
    }
}

/** SOCKS5 client side, used for chain proxying. */
internal object Socks5Client {
    /** Auth + request. Returns the BND.ADDR/BND.PORT from the reply. */
    fun open(chain: ChainProxyConfig, s: Socket, cmd: Int, host: String, port: Int): Pair<String, Int> {
        val out = s.getOutputStream()
        val ins = DataInputStream(s.getInputStream())
        out.write(if (chain.authEnabled) byteArrayOf(5, 2, 0, 2) else byteArrayOf(5, 1, 0)); out.flush()
        if (ins.readUnsignedByte() != 5) throw IOException("Chain is not a SOCKS5 proxy")
        when (ins.readUnsignedByte()) {
            0 -> {}
            2 -> {
                if (!chain.authEnabled) throw IOException("Chain proxy demands authentication")
                val u = chain.username.toByteArray().take(255).toByteArray()
                val p = chain.password.toByteArray().take(255).toByteArray()
                out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); out.flush()
                ins.readUnsignedByte()
                if (ins.readUnsignedByte() != 0) throw IOException("Chain proxy authentication failed")
            }
            else -> throw IOException("Chain proxy rejected our authentication methods")
        }
        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(5, cmd.toByte(), 0), 0, 3)
        writeSocksAddr(req, host)
        req.write(port ushr 8); req.write(port and 0xFF)
        out.write(req.toByteArray()); out.flush()

        ins.readUnsignedByte()
        val rep = ins.readUnsignedByte()
        ins.readUnsignedByte()
        val bnd = readSocksAddr(ins) ?: throw IOException("Bad SOCKS5 reply")
        val bport = ins.readUnsignedShort()
        if (rep != 0) throw ConnectException("Chain SOCKS5 reply code $rep")
        return bnd to bport
    }
}

/** Plain UDP through a protect()-ed socket. */
class DirectUdp(bufSize: Int) : UdpSession {
    private val ds = DatagramSocket().also { SocketProtector.protect(it) }
    private val rb = ByteArray(bufSize)

    override fun send(host: String, port: Int, data: ByteArray, off: Int, len: Int) {
        ds.send(DatagramPacket(data, off, len, InetAddress.getByName(host), port))
    }

    override fun receive(): UdpPacket? {
        val pkt = DatagramPacket(rb, rb.size)
        return try {
            ds.receive(pkt)
            UdpPacket(pkt.address.hostAddress ?: "", pkt.port, pkt.data.copyOf(pkt.length))
        } catch (e: IOException) { null }
    }

    override fun close() { ds.close() }
}

/** UDP through a chain SOCKS5 proxy (UDP ASSOCIATE). The TCP control socket must stay open. */
class ChainSocksUdp(chain: ChainProxyConfig, outbound: Outbound, bufSize: Int) : UdpSession {
    private val control: Socket = outbound.connectDirect(chain.host.trim(), chain.port, 10_000, IpPreference.DUAL)
    private val ds = DatagramSocket().also { SocketProtector.protect(it) }
    private val relay: InetSocketAddress
    private val rb = ByteArray(bufSize + 300)

    init {
        try {
            control.soTimeout = 15_000
            val (bnd, bport) = Socks5Client.open(chain, control, 3, "0.0.0.0", 0)
            val h = if (bnd == "0.0.0.0" || bnd == "::" || bnd == "0:0:0:0:0:0:0:0") chain.host.trim() else bnd
            relay = InetSocketAddress(InetAddress.getByName(h), bport)
            control.soTimeout = 0
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    override fun send(host: String, port: Int, data: ByteArray, off: Int, len: Int) {
        val hdr = socksUdpHeader(host, port)
        val b = ByteArray(hdr.size + len)
        System.arraycopy(hdr, 0, b, 0, hdr.size)
        System.arraycopy(data, off, b, hdr.size, len)
        ds.send(DatagramPacket(b, b.size, relay))
    }

    override fun receive(): UdpPacket? {
        while (true) {
            val pkt = DatagramPacket(rb, rb.size)
            try { ds.receive(pkt) } catch (e: IOException) { return null }
            val h = runCatching { parseSocksUdp(pkt.data, 0, pkt.length) }.getOrNull() ?: continue
            return UdpPacket(h.host, h.port, pkt.data.copyOfRange(h.dataOff, pkt.length))
        }
    }

    override fun close() {
        runCatching { ds.close() }
        runCatching { control.close() }
    }
}

/** Fallback for HTTP chain proxies: only DNS (port 53) works, converted to DNS-over-TCP. */
class DnsOverTcp(private val outbound: Outbound) : UdpSession {
    private val q = LinkedBlockingQueue<UdpPacket>()
    @Volatile private var closed = false

    override fun send(host: String, port: Int, data: ByteArray, off: Int, len: Int) {
        if (port != 53 || closed) return
        val payload = data.copyOfRange(off, off + len)
        Net.pool.execute {
            try {
                outbound.connect(host, 53).use { s ->
                    s.soTimeout = 8_000
                    DataOutputStream(s.getOutputStream()).apply { writeShort(payload.size); write(payload); flush() }
                    val ins = DataInputStream(s.getInputStream())
                    val resp = ByteArray(ins.readUnsignedShort()).also { ins.readFully(it) }
                    if (!closed) q.put(UdpPacket(host, 53, resp))
                }
            } catch (_: Exception) { /* resolver retries */ }
        }
    }

    override fun receive(): UdpPacket? {
        while (!closed) q.poll(1, TimeUnit.SECONDS)?.let { return it }
        return null
    }

    override fun close() { closed = true }
}
