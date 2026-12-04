package com.cyberwarp.client.net

import android.net.VpnService
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Shared worker pool. Connections are thread-per-flow, so the pool is unbounded and cached. */
object Net {
    val pool: ExecutorService = Executors.newCachedThreadPool(object : ThreadFactory {
        private val n = AtomicInteger()
        override fun newThread(r: Runnable): Thread =
            Thread(r, "cw-net-${n.incrementAndGet()}").apply { isDaemon = true }
    })
}

/** Real byte counters, bumped by the TUN forwarder and the local proxy relays. */
object Traffic {
    val down = AtomicLong()   // upstream -> device/client
    val up = AtomicLong()     // device/client -> upstream
    fun reset() { down.set(0); up.set(0) }
}

/**
 * Keeps our own sockets out of the VPN interface so they can't loop back into it.
 * WarpVpnService registers itself here. Note WarpVpnService also calls
 * addDisallowedApplication(packageName), so this is belt and braces.
 */
object SocketProtector {
    @Volatile var vpn: VpnService? = null

    fun protect(s: Socket) {
        val v = vpn ?: return
        if (!v.protect(s)) Log.w("Protect", "protect(Socket) failed")
    }

    fun protect(s: DatagramSocket) {
        val v = vpn ?: return
        if (!v.protect(s)) Log.w("Protect", "protect(DatagramSocket) failed")
    }
}

class UdpPacket(val host: String, val port: Int, val data: ByteArray)

interface UdpSession {
    fun send(host: String, port: Int, data: ByteArray, off: Int, len: Int)
    /** Blocks. Returns null once the session is closed. */
    fun receive(): UdpPacket?
    fun close()
}

private val V4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

fun isIpLiteral(host: String) = V4.matches(host) || host.contains(':')

fun literalBytes(host: String): ByteArray? =
    if (isIpLiteral(host)) runCatching { InetAddress.getByName(host.trim('[', ']')).address }.getOrNull() else null

fun ipString(ip: Int) = "${ip ushr 24}.${(ip shr 16) and 255}.${(ip shr 8) and 255}.${ip and 255}"

/** Reads an HTTP head (through CRLFCRLF) one byte at a time so no body bytes are consumed. */
fun readHead(ins: InputStream, max: Int = 32 * 1024): String? {
    val sb = ByteArrayOutputStream()
    var last4 = 0
    while (sb.size() < max) {
        val b = ins.read()
        if (b < 0) return null
        sb.write(b)
        last4 = (last4 shl 8) or b
        if (last4 == 0x0D0A0D0A) return String(sb.toByteArray(), Charsets.ISO_8859_1)
    }
    return null
}

// ---- SOCKS5 address helpers (shared by the client and server sides) ----

fun readSocksAddr(ins: DataInputStream): String? = when (ins.readUnsignedByte()) {
    1 -> ByteArray(4).also { ins.readFully(it) }.let { InetAddress.getByAddress(it).hostAddress }
    4 -> ByteArray(16).also { ins.readFully(it) }.let { InetAddress.getByAddress(it).hostAddress }
    3 -> ByteArray(ins.readUnsignedByte()).also { ins.readFully(it) }.let { String(it, Charsets.ISO_8859_1) }
    else -> null
}

fun writeSocksAddr(os: ByteArrayOutputStream, host: String) {
    val lit = literalBytes(host)
    if (lit != null) {
        os.write(if (lit.size == 16) 4 else 1)
        os.write(lit, 0, lit.size)
    } else {
        val b = host.toByteArray(Charsets.ISO_8859_1)
        os.write(3); os.write(b.size and 0xFF); os.write(b, 0, minOf(b.size, 255))
    }
}

/** RSV RSV FRAG ATYP ADDR PORT, the SOCKS5 UDP datagram header. */
fun socksUdpHeader(host: String, port: Int): ByteArray {
    val os = ByteArrayOutputStream()
    os.write(0); os.write(0); os.write(0)
    writeSocksAddr(os, host)
    os.write(port ushr 8); os.write(port and 0xFF)
    return os.toByteArray()
}

class SocksUdpHeader(val host: String, val port: Int, val dataOff: Int)

fun parseSocksUdp(b: ByteArray, off: Int, len: Int): SocksUdpHeader? {
    if (len < 10 || b[off + 2].toInt() != 0) return null   // fragmentation unsupported
    var i = off + 3
    val end = off + len
    val host = when (b[i++].toInt()) {
        1 -> { val a = b.copyOfRange(i, i + 4); i += 4; InetAddress.getByAddress(a).hostAddress }
        4 -> { if (len < 22) return null; val a = b.copyOfRange(i, i + 16); i += 16; InetAddress.getByAddress(a).hostAddress }
        3 -> { val l = b[i++].toInt() and 0xFF; if (i + l > end) return null; val s = String(b, i, l, Charsets.ISO_8859_1); i += l; s }
        else -> return null
    } ?: return null
    if (i + 2 > end) return null
    val port = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    return SocksUdpHeader(host, port, i + 2)
}

// ---- Bidirectional TCP relay ----

/** Pipes client <-> remote until both directions finish. [clientIn] may carry already-buffered bytes. */
fun relay(client: Socket, clientIn: InputStream, remote: Socket) {
    val back = Net.pool.submit(Runnable {
        pipe(remote.getInputStream(), client.getOutputStream(), client, remote, Traffic.down)
    })
    pipe(clientIn, remote.getOutputStream(), remote, client, Traffic.up)
    try { back.get() } catch (_: Exception) {}
    runCatching { client.close() }
    runCatching { remote.close() }
}

private fun pipe(i: InputStream, o: OutputStream, dst: Socket, src: Socket, counter: AtomicLong) {
    val buf = ByteArray(16 * 1024)
    try {
        while (true) {
            val n = i.read(buf)
            if (n < 0) break
            o.write(buf, 0, n)
            counter.addAndGet(n.toLong())
        }
        runCatching { dst.shutdownOutput() }          // half-close: let the other direction drain
    } catch (e: IOException) {
        runCatching { dst.close() }
        runCatching { src.close() }
    }
}
