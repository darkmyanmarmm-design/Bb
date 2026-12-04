package com.cyberwarp.client.net

import android.util.Log
import com.cyberwarp.client.data.model.LocalProxyConfig
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference

/**
 * Accept loop on every configured listen address (IPv4 and IPv6 loopback by default).
 * Binding to a non-loopback address exposes the proxy to the LAN; enable auth if you do.
 */
abstract class LocalListener(private val label: String, protected val cfg: LocalProxyConfig) {
    private val servers = CopyOnWriteArrayList<ServerSocket>()
    private val live: MutableSet<Closeable> = Collections.newSetFromMap(ConcurrentHashMap<Closeable, Boolean>())
    @Volatile private var running = false

    protected abstract fun handle(client: Socket)

    /** Returns a human-readable list of bound addresses, or throws if nothing could bind. */
    fun start(): String {
        running = true
        val bound = mutableListOf<String>()
        val errors = mutableListOf<String>()
        val hosts = listOf(cfg.listenV4, cfg.listenV6).map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        for (host in hosts) {
            try {
                val ss = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(InetAddress.getByName(host), cfg.port), 128)
                }
                servers += ss
                bound += if (host.contains(':')) "[$host]:${cfg.port}" else "$host:${cfg.port}"
                Net.pool.execute { acceptLoop(ss) }
            } catch (e: Exception) {
                errors += "$host (${e.message})"
            }
        }
        if (bound.isEmpty()) {
            stop()
            throw IOException("$label cannot listen on port ${cfg.port}: ${errors.joinToString()}")
        }
        if (errors.isNotEmpty()) Log.w(label, "partial bind: ${errors.joinToString()}")
        return bound.joinToString(", ")
    }

    fun stop() {
        running = false
        servers.forEach { runCatching { it.close() } }
        servers.clear()
        live.forEach { runCatching { it.close() } }
        live.clear()
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running) {
            val c = try { ss.accept() } catch (e: IOException) { break }
            Net.pool.execute {
                live += c
                try {
                    c.tcpNoDelay = true
                    handle(c)
                } catch (e: Exception) {
                    Log.d(label, "client ended: ${e.message}")
                } finally {
                    live -= c
                    runCatching { c.close() }
                }
            }
        }
    }

    protected fun ctEq(a: ByteArray, b: String) = MessageDigest.isEqual(a, b.toByteArray())
}

// ===================================================================================
// SOCKS5 (RFC 1928 / 1929): CONNECT + UDP ASSOCIATE, optional username/password
// ===================================================================================
class SocksListener(cfg: LocalProxyConfig, private val outbound: Outbound) : LocalListener("SOCKS5", cfg) {

    override fun handle(client: Socket) {
        client.soTimeout = 15_000
        val ins = DataInputStream(client.getInputStream())
        val out = client.getOutputStream()

        if (ins.readUnsignedByte() != 5) return
        val methods = ByteArray(ins.readUnsignedByte()).also { ins.readFully(it) }
        val want = (if (cfg.authEnabled) 2 else 0).toByte()
        if (want !in methods) { out.write(byteArrayOf(5, 0xFF.toByte())); out.flush(); return }
        out.write(byteArrayOf(5, want)); out.flush()

        if (cfg.authEnabled) {
            if (ins.readUnsignedByte() != 1) return
            val u = ByteArray(ins.readUnsignedByte()).also { ins.readFully(it) }
            val p = ByteArray(ins.readUnsignedByte()).also { ins.readFully(it) }
            val ok = ctEq(u, cfg.username) and ctEq(p, cfg.password)
            out.write(byteArrayOf(1, if (ok) 0 else 1)); out.flush()
            if (!ok) return
        }

        if (ins.readUnsignedByte() != 5) return
        val cmd = ins.readUnsignedByte()
        ins.readUnsignedByte()
        val host = readSocksAddr(ins) ?: run { reply(out, 8); return }
        val port = ins.readUnsignedShort()

        when (cmd) {
            1 -> connect(client, ins, out, host, port)
            3 -> udpAssociate(client, out)
            else -> reply(out, 7)
        }
    }

    private fun connect(client: Socket, ins: DataInputStream, out: OutputStream, host: String, port: Int) {
        val remote = try {
            outbound.connect(host, port)
        } catch (e: Exception) {
            reply(out, errorCode(e)); return
        }
        reply(out, 0)
        client.soTimeout = 0
        relay(client, ins, remote)
    }

    private fun udpAssociate(client: Socket, out: OutputStream) {
        val session = try { outbound.openUdp(65535) } catch (e: Exception) { reply(out, 1); return }
        val local = client.localAddress
        val ds = DatagramSocket(InetSocketAddress(local, 0))
        reply(out, 0, local.address, ds.localPort)
        client.soTimeout = 0

        val clientIp = client.inetAddress
        val clientAddr = AtomicReference<SocketAddress?>(null)

        Net.pool.execute {   // client -> upstream
            val buf = ByteArray(65535)
            try {
                while (true) {
                    val pkt = DatagramPacket(buf, buf.size)
                    ds.receive(pkt)
                    if (pkt.address != clientIp) continue
                    clientAddr.set(InetSocketAddress(pkt.address, pkt.port))
                    val h = parseSocksUdp(buf, 0, pkt.length) ?: continue
                    val n = pkt.length - h.dataOff
                    session.send(h.host, h.port, buf, h.dataOff, n)
                    Traffic.up.addAndGet(n.toLong())
                }
            } catch (_: Exception) {}
        }
        Net.pool.execute {   // upstream -> client
            try {
                while (true) {
                    val p = session.receive() ?: break
                    val to = clientAddr.get() ?: continue
                    val data = socksUdpHeader(p.host, p.port) + p.data
                    ds.send(DatagramPacket(data, data.size, to))
                    Traffic.down.addAndGet(p.data.size.toLong())
                }
            } catch (_: Exception) {}
        }

        // The association lives as long as the TCP control connection.
        try { val i = client.getInputStream(); while (i.read() >= 0) { /* drain */ } } catch (_: IOException) {}
        runCatching { ds.close() }
        session.close()
    }

    private fun reply(out: OutputStream, code: Int, addr: ByteArray = byteArrayOf(0, 0, 0, 0), port: Int = 0) {
        val b = ByteArrayOutputStream()
        b.write(5); b.write(code); b.write(0)
        b.write(if (addr.size == 16) 4 else 1)
        b.write(addr, 0, addr.size)
        b.write(port ushr 8); b.write(port and 0xFF)
        out.write(b.toByteArray()); out.flush()
    }

    private fun errorCode(e: Exception) = when (e) {
        is ConnectException -> 5
        is UnknownHostException -> 4
        is NoRouteToHostException -> 3
        is SocketTimeoutException -> 6
        else -> 1
    }
}

// ===================================================================================
// HTTP proxy: CONNECT tunnels + plain http:// forwarding, optional Basic auth
// ===================================================================================
class HttpListener(cfg: LocalProxyConfig, private val outbound: Outbound) : LocalListener("HTTP", cfg) {

    private val hopByHop = setOf("proxy-authorization", "proxy-connection", "connection", "keep-alive")

    override fun handle(client: Socket) {
        client.soTimeout = 30_000
        val ins = BufferedInputStream(client.getInputStream(), 8192)
        val out = client.getOutputStream()

        val head = readHead(ins) ?: return
        val lines = head.split("\r\n")
        val parts = lines[0].split(" ")
        if (parts.size < 3) { respond(out, "400 Bad Request"); return }
        val (method, target, version) = Triple(parts[0], parts[1], parts[2])
        val headers = lines.drop(1).filter { it.isNotEmpty() }

        if (cfg.authEnabled && !authorized(headers)) {
            respond(out, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"CyberWarp\"\r\n")
            return
        }

        if (method.equals("CONNECT", ignoreCase = true)) {
            val (host, port) = splitHostPort(target, 443)
            val remote = try { outbound.connect(host, port) } catch (e: Exception) {
                respond(out, "502 Bad Gateway"); return
            }
            out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray()); out.flush()
            client.soTimeout = 0
            relay(client, ins, remote)
            return
        }

        val uri = runCatching { URI(target) }.getOrNull()
        val host = uri?.host?.trim('[', ']')
        if (uri == null || host.isNullOrEmpty() || !"http".equals(uri.scheme, ignoreCase = true)) {
            respond(out, "400 Bad Request"); return
        }
        val port = if (uri.port > 0) uri.port else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")

        val remote = try { outbound.connect(host, port) } catch (e: Exception) {
            respond(out, "502 Bad Gateway"); return
        }
        val req = StringBuilder("$method $path $version\r\n")
        headers.filterNot { it.substringBefore(':').trim().lowercase() in hopByHop }
            .forEach { req.append(it).append("\r\n") }
        req.append("Connection: close\r\n\r\n")   // one request per connection keeps the relay simple
        remote.getOutputStream().apply { write(req.toString().toByteArray(Charsets.ISO_8859_1)); flush() }
        client.soTimeout = 0
        relay(client, ins, remote)   // forwards any request body and streams the response back
    }

    private fun authorized(headers: List<String>): Boolean {
        val v = headers.firstOrNull { it.startsWith("Proxy-Authorization:", ignoreCase = true) }
            ?.substringAfter(':')?.trim() ?: return false
        if (!v.startsWith("Basic ", ignoreCase = true)) return false
        val decoded = try {
            String(Base64.getDecoder().decode(v.substring(6).trim()), Charsets.UTF_8)
        } catch (e: IllegalArgumentException) { return false }
        val i = decoded.indexOf(':')
        if (i < 0) return false
        return ctEq(decoded.substring(0, i).toByteArray(), cfg.username) and
            ctEq(decoded.substring(i + 1).toByteArray(), cfg.password)
    }

    private fun splitHostPort(t: String, def: Int): Pair<String, Int> {
        if (t.startsWith("[")) {
            val e = t.indexOf(']')
            return t.substring(1, e) to (t.substring(e + 1).removePrefix(":").toIntOrNull() ?: def)
        }
        val i = t.lastIndexOf(':')
        return if (i < 0) t to def else t.substring(0, i) to (t.substring(i + 1).toIntOrNull() ?: def)
    }

    private fun respond(out: OutputStream, status: String, extra: String = "") {
        out.write("HTTP/1.1 $status\r\n${extra}Content-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
        out.flush()
    }
}
