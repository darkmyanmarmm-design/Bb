package com.cyberwarp.client.net

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * User-space forwarder for the VPN's TUN interface (IPv4 only).
 *
 *  - TCP: each SYN is terminated locally. We open the real connection through [Outbound];
 *    once it succeeds we answer SYN-ACK, then relay payload both ways with a small TCP state machine.
 *    Client->upstream data is ACKed only after it was written upstream (natural backpressure).
 *    Upstream->client data respects the client's advertised window. No retransmission timer:
 *    the TUN is a local pipe.
 *  - UDP: one [UdpSession] per (src port, dst ip, dst port) flow, with idle expiry.
 *  - IPv6 and ICMP are dropped (IPv6 drop prevents leaks; apps fall back to IPv4).
 *
 * [mtu] must match the MTU configured on the TUN interface (see WarpVpnService).
 * The TUN fd stays owned by WarpVpnService; this class never closes it.
 */
class TunForwarder(
    private val tun: ParcelFileDescriptor,
    private val outbound: Outbound,
    private val mtu: Int,
    private val onFatal: (String) -> Unit
) {
    private companion object {
        const val TAG = "TunForwarder"
        const val FIN = 0x01
        const val SYN = 0x02
        const val RST = 0x04
        const val PSH = 0x08
        const val ACK = 0x10
        const val WINDOW = 65535
        const val MAX_TCP = 4096
        const val TCP_IDLE_MS = 30 * 60_000L
        const val UDP_IDLE_MS = 60_000L
        const val DNS_IDLE_MS = 15_000L
        const val MASK = 0xFFFFFFFFL
    }

    private data class TcpKey(val clientIp: Int, val clientPort: Int, val dstIp: Int, val dstPort: Int)
    private data class UdpKey(val clientIp: Int, val clientPort: Int, val dstIp: Int, val dstPort: Int)
    private class Seg(val data: ByteArray, val endSeq: Long, val fin: Boolean)

    private val input = FileInputStream(tun.fileDescriptor)
    private val output = FileOutputStream(tun.fileDescriptor)
    private val ourMss = (mtu - 40).coerceIn(536, 1460)
    private val outLock = Any()
    private val tcp = ConcurrentHashMap<TcpKey, TcpFlow>()
    private val udp = ConcurrentHashMap<UdpKey, UdpFlow>()
    @Volatile private var running = false
    private var readerThread: Thread? = null
    private var janitorThread: Thread? = null
    private var warnedV6 = false

    fun start() {
        running = true
        readerThread = Thread(::readLoop, "cw-tun-reader").apply { isDaemon = true; start() }
        janitorThread = Thread(::janitor, "cw-tun-janitor").apply { isDaemon = true; start() }
    }

    fun stop() {
        running = false
        janitorThread?.interrupt()
        tcp.values.toList().forEach { it.abort(false) }
        udp.values.toList().forEach { it.close() }
        tcp.clear(); udp.clear()
    }

    // ------------------------------------------------------------------ read loop

    private fun readLoop() {
        val buf = ByteArray(32 * 1024)
        val pfd = StructPollfd().also {
            it.fd = tun.fileDescriptor
            it.events = OsConstants.POLLIN.toShort()
        }
        val arr = arrayOf(pfd)
        // poll() with a timeout so stop() takes effect even though a blocked read() on a TUN fd
        // is not reliably woken when the fd is closed from another thread.
        while (running) {
            if (!tun.fileDescriptor.valid()) { if (running) onFatal("TUN interface closed"); return }
            try {
                if (Os.poll(arr, 500) == 0) continue
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue
                if (running) onFatal("TUN poll failed: ${e.message}")
                return
            }
            val re = pfd.revents.toInt()
            if (re and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) {
                if (running) onFatal("TUN interface error (revents=$re)")
                return
            }
            if (re and OsConstants.POLLIN == 0) continue
            val n = try { input.read(buf) } catch (e: IOException) {
                if (running) onFatal("TUN read failed: ${e.message}")
                return
            }
            if (n < 0) { if (running) onFatal("TUN closed"); return }
            if (n > 0) try { handle(buf, n) } catch (e: Exception) { Log.w(TAG, "dropped packet: $e") }
        }
    }

    private fun handle(b: ByteArray, n: Int) {
        val ver = (b[0].toInt() shr 4) and 0xF
        if (ver != 4) {
            if (!warnedV6) { warnedV6 = true; Log.i(TAG, "IPv6 packets are dropped (blocked, not tunneled)") }
            return
        }
        val ihl = (b[0].toInt() and 0xF) * 4
        if (n < ihl + 8) return
        val total = minOf(u16(b, 2), n)
        if (u16(b, 6) and 0x3FFF != 0) return             // fragments unsupported
        when (b[9].toInt() and 0xFF) {
            6 -> handleTcp(b, ihl, total)
            17 -> handleUdp(b, ihl, total)
        }
    }

    // ------------------------------------------------------------------ UDP

    private fun handleUdp(b: ByteArray, ihl: Int, total: Int) {
        if (total < ihl + 8) return
        val srcIp = i32(b, 12); val dstIp = i32(b, 16)
        val sp = u16(b, ihl); val dp = u16(b, ihl + 2)
        val plen = minOf(u16(b, ihl + 4), total - ihl) - 8
        if (plen < 0) return
        val key = UdpKey(srcIp, sp, dstIp, dp)
        val flow = udp[key] ?: UdpFlow(key).also { udp[key] = it; Net.pool.execute { it.run() } }
        flow.last = System.currentTimeMillis()
        flow.queue.offer(b.copyOfRange(ihl + 8, ihl + 8 + plen))   // drop when the queue is full
    }

    private inner class UdpFlow(val key: UdpKey) {
        val queue = LinkedBlockingQueue<ByteArray>(256)
        @Volatile var alive = true
        @Volatile var last = System.currentTimeMillis()
        @Volatile var session: UdpSession? = null

        fun run() {
            val s = try { outbound.openUdp(2048) } catch (e: Exception) {
                Log.w(TAG, "UDP open failed: ${e.message}"); close(); return
            }
            session = s
            if (!alive) { s.close(); return }
            Net.pool.execute {
                while (alive) {
                    val p = s.receive() ?: break
                    if (p.data.size > mtu - 28) continue                // would exceed the TUN MTU
                    last = System.currentTimeMillis()
                    Traffic.down.addAndGet(p.data.size.toLong())
                    sendUdp(key.dstIp, key.dstPort, key.clientIp, key.clientPort, p.data)
                }
                close()
            }
            val dst = ipString(key.dstIp)
            while (alive) {
                val d = queue.poll(1, TimeUnit.SECONDS) ?: continue
                try {
                    s.send(dst, key.dstPort, d, 0, d.size)
                    Traffic.up.addAndGet(d.size.toLong())
                } catch (_: IOException) { /* drop datagram */ }
            }
        }

        @Synchronized fun close() {
            if (!alive && session == null) return
            alive = false
            udp.remove(key, this)
            session?.close()
        }
    }

    // ------------------------------------------------------------------ TCP

    private fun handleTcp(b: ByteArray, ihl: Int, total: Int) {
        if (total < ihl + 20) return
        val srcIp = i32(b, 12); val dstIp = i32(b, 16)
        val sp = u16(b, ihl); val dp = u16(b, ihl + 2)
        val seq = u32(b, ihl + 4); val ack = u32(b, ihl + 8)
        val dataOff = ((b[ihl + 12].toInt() shr 4) and 0xF) * 4
        val flags = b[ihl + 13].toInt() and 0x3F
        val win = u16(b, ihl + 14)
        val pOff = ihl + dataOff
        val pLen = total - pOff
        if (dataOff < 20 || pLen < 0) return

        val key = TcpKey(srcIp, sp, dstIp, dp)
        val f = tcp[key]

        if (flags and SYN != 0 && flags and ACK == 0) {
            if (f != null) { f.resendSynAck(); return }                      // retransmitted SYN
            if (tcp.size >= MAX_TCP) {
                sendTcp(dstIp, dp, srcIp, sp, 0, add(seq, 1), RST or ACK); return
            }
            val flow = TcpFlow(key, seq, parseMss(b, ihl + 20, pOff))
            tcp[key] = flow
            Net.pool.execute { flow.connectAndRun() }
            return
        }
        if (f == null) {
            // Unknown flow: reset it unless it is a bare ACK or an RST.
            if (flags and RST == 0 && (pLen > 0 || flags and (FIN or SYN) != 0)) {
                val synFin = if (flags and (SYN or FIN) != 0) 1 else 0
                if (flags and ACK != 0) sendTcp(dstIp, dp, srcIp, sp, ack, 0, RST)
                else sendTcp(dstIp, dp, srcIp, sp, 0, add(seq, (pLen + synFin).toLong()), RST or ACK)
            }
            return
        }
        f.onPacket(flags, seq, ack, win, b, pOff, pLen)
    }

    private fun parseMss(b: ByteArray, from: Int, to: Int): Int {
        var i = from
        while (i < to) {
            when (val kind = b[i].toInt() and 0xFF) {
                0 -> break
                1 -> i++
                else -> {
                    if (i + 1 >= to) break
                    val len = b[i + 1].toInt() and 0xFF
                    if (len < 2) break
                    if (kind == 2 && len == 4 && i + 3 < to) return minOf(u16(b, i + 2), ourMss)
                    i += len
                }
            }
        }
        return 536
    }

    private inner class TcpFlow(val key: TcpKey, val clientIsn: Long, clientMss: Int) {
        private val lock = ReentrantLock()
        private val cond = lock.newCondition()
        private val segSize = minOf(clientMss, ourMss).coerceAtLeast(64)
        private val isn = Random.nextLong() and MASK
        private val writeQ = LinkedBlockingQueue<Seg>()

        val created = System.currentTimeMillis()
        @Volatile var last = created
        @Volatile var alive = true
        @Volatile var connected = false
        @Volatile var socket: Socket? = null

        // Guarded by `lock`
        private var ourSeq = isn                         // next seq we will send
        private var clientNext = add(clientIsn, 1)       // next in-order byte expected from the client
        private var ackedToClient = clientNext           // what we have ACKed (after upstream write)
        private var clientAcked = isn                    // highest ack received from the client
        private var clientWindow = WINDOW
        private var clientFin = false
        private var clientFinDone = false
        private var serverFinSent = false

        private fun emit(flags: Int, seq: Long, ack: Long, d: ByteArray? = null, off: Int = 0, len: Int = 0, mss: Int = 0) =
            sendTcp(key.dstIp, key.dstPort, key.clientIp, key.clientPort, seq, ack, flags, d, off, len, mss)

        fun connectAndRun() {
            val s = try {
                outbound.connect(ipString(key.dstIp), key.dstPort)
            } catch (e: Exception) {
                Log.d(TAG, "connect ${ipString(key.dstIp)}:${key.dstPort} failed: ${e.message}")
                alive = false
                tcp.remove(key, this)
                emit(RST or ACK, 0, add(clientIsn, 1))      // client sees "connection refused" quickly
                return
            }
            socket = s
            lock.withLock {
                if (!alive) { runCatching { s.close() }; return }
                connected = true
                emit(SYN or ACK, isn, clientNext, mss = ourMss)
                ourSeq = add(ourSeq, 1)
            }
            Net.pool.execute { writerLoop(s) }
            readerLoop(s)
        }

        fun resendSynAck() = lock.withLock {
            if (connected && alive && sdiff(clientAcked, add(isn, 1)) < 0) emit(SYN or ACK, isn, clientNext, mss = ourMss)
        }

        // ---- upstream -> client
        private fun readerLoop(s: Socket) {
            val buf = ByteArray(segSize)
            try {
                val ins = s.getInputStream()
                while (alive) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    last = System.currentTimeMillis()
                    if (!sendData(buf, n)) return
                }
            } catch (e: IOException) {
                if (alive) abort(true)
                return
            }
            lock.withLock {
                if (alive && !serverFinSent) {
                    emit(FIN or ACK, ourSeq, ackedToClient)
                    ourSeq = add(ourSeq, 1)
                    serverFinSent = true
                    checkDone()
                }
            }
        }

        /** Sends [n] bytes, splitting to honour the client's receive window. */
        private fun sendData(buf: ByteArray, n: Int): Boolean {
            var off = 0
            val deadline = System.currentTimeMillis() + 120_000
            while (off < n) {
                var timedOut = false
                lock.lock()
                try {
                    var avail: Int
                    while (true) {
                        if (!alive) return false
                        avail = clientWindow - sdist(ourSeq, clientAcked).toInt()
                        if (avail > 0) break
                        if (System.currentTimeMillis() > deadline) { timedOut = true; break }
                        cond.await(500, TimeUnit.MILLISECONDS)
                    }
                    if (!timedOut) {
                        val chunk = minOf(n - off, avail)
                        emit(PSH or ACK, ourSeq, ackedToClient, buf, off, chunk)
                        ourSeq = add(ourSeq, chunk.toLong())
                        off += chunk
                        Traffic.down.addAndGet(chunk.toLong())
                    }
                } finally { lock.unlock() }
                if (timedOut) { abort(true); return false }
            }
            return true
        }

        // ---- client -> upstream
        private fun writerLoop(s: Socket) {
            val out = try { s.getOutputStream() } catch (e: IOException) { abort(true); return }
            while (alive) {
                val seg = writeQ.poll(1, TimeUnit.SECONDS) ?: continue
                if (seg.fin) {
                    runCatching { s.shutdownOutput() }
                    lock.withLock {
                        ackedToClient = seg.endSeq
                        emit(ACK, ourSeq, ackedToClient)
                        clientFinDone = true
                        checkDone()
                    }
                    return
                }
                try {
                    out.write(seg.data)
                    Traffic.up.addAndGet(seg.data.size.toLong())
                } catch (e: IOException) { abort(true); return }
                lock.withLock {
                    ackedToClient = seg.endSeq
                    emit(ACK, ourSeq, ackedToClient)
                }
            }
        }

        /** Runs on the TUN reader thread, so it must never block on I/O. */
        fun onPacket(flags: Int, seq: Long, ack: Long, win: Int, buf: ByteArray, off: Int, len: Int) {
            last = System.currentTimeMillis()
            if (flags and RST != 0) { abort(false); return }
            lock.withLock {
                if (!connected) return
                if (flags and ACK != 0) {
                    if (sdiff(ack, clientAcked) > 0 && sdiff(ack, ourSeq) <= 0) clientAcked = ack
                    clientWindow = win
                    cond.signalAll()
                    if (serverFinSent) checkDone()
                }
                if (len == 0 && flags and FIN == 0) return

                val delta = sdiff(seq, clientNext)
                if (delta > 0) { emit(ACK, ourSeq, ackedToClient); return }   // gap: duplicate ACK
                val skip = -delta
                if (skip > len) { emit(ACK, ourSeq, ackedToClient); return }  // pure retransmit
                val newLen = len - skip
                if (newLen > 0) {
                    val data = buf.copyOfRange(off + skip, off + len)
                    clientNext = add(clientNext, newLen.toLong())
                    writeQ.add(Seg(data, clientNext, false))
                }
                if (flags and FIN != 0 && !clientFin) {
                    clientFin = true
                    clientNext = add(clientNext, 1)
                    writeQ.add(Seg(ByteArray(0), clientNext, true))
                } else if (newLen == 0) {
                    emit(ACK, ourSeq, ackedToClient)
                }
            }
        }

        private fun checkDone() {
            if (clientFinDone && serverFinSent && sdiff(clientAcked, ourSeq) >= 0) abort(false)
        }

        fun abort(rst: Boolean) {
            lock.withLock {
                if (!alive) return
                alive = false
                if (rst && connected) emit(RST or ACK, ourSeq, ackedToClient)
                cond.signalAll()
            }
            tcp.remove(key, this)
            runCatching { socket?.close() }
        }
    }

    // ------------------------------------------------------------------ housekeeping

    private fun janitor() {
        while (running) {
            try { Thread.sleep(5_000) } catch (_: InterruptedException) { return }
            val now = System.currentTimeMillis()
            tcp.values.forEach {
                if (now - it.last > TCP_IDLE_MS || (!it.connected && now - it.created > 45_000)) it.abort(true)
            }
            udp.values.forEach {
                val idle = if (it.key.dstPort == 53) DNS_IDLE_MS else UDP_IDLE_MS
                if (now - it.last > idle) it.close()
            }
        }
    }

    // ------------------------------------------------------------------ packet building

    private fun writePacket(p: ByteArray) {
        try { synchronized(outLock) { output.write(p) } }
        catch (e: IOException) { if (running) Log.w(TAG, "TUN write failed: ${e.message}") }
    }

    private fun ipHeader(p: ByteArray, total: Int, proto: Int, src: Int, dst: Int) {
        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 6, 0x4000)                               // DF
        p[8] = 64
        p[9] = proto.toByte()
        put32(p, 12, src.toLong() and MASK)
        put32(p, 16, dst.toLong() and MASK)
        put16(p, 10, checksum(p, 0, 20, 0))
    }

    private fun sendUdp(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, payload: ByteArray) {
        val total = 28 + payload.size
        val p = ByteArray(total)
        ipHeader(p, total, 17, srcIp, dstIp)
        put16(p, 20, srcPort); put16(p, 22, dstPort); put16(p, 24, 8 + payload.size)
        // UDP checksum 0 = "none", which is valid for IPv4.
        System.arraycopy(payload, 0, p, 28, payload.size)
        writePacket(p)
    }

    private fun sendTcp(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, seq: Long, ack: Long, flags: Int,
        data: ByteArray? = null, off: Int = 0, len: Int = 0, mss: Int = 0
    ) {
        val opt = if (mss > 0) 4 else 0
        val tcpLen = 20 + opt + len
        val total = 20 + tcpLen
        val p = ByteArray(total)
        ipHeader(p, total, 6, srcIp, dstIp)
        val t = 20
        put16(p, t, srcPort); put16(p, t + 2, dstPort)
        put32(p, t + 4, seq); put32(p, t + 8, ack)
        p[t + 12] = (((20 + opt) / 4) shl 4).toByte()
        p[t + 13] = flags.toByte()
        put16(p, t + 14, WINDOW)
        if (opt > 0) { p[t + 20] = 2; p[t + 21] = 4; put16(p, t + 22, mss) }
        if (len > 0 && data != null) System.arraycopy(data, off, p, t + 20 + opt, len)
        val pseudo = ((srcIp ushr 16) and 0xFFFF).toLong() + (srcIp and 0xFFFF) +
            ((dstIp ushr 16) and 0xFFFF) + (dstIp and 0xFFFF) + 6 + tcpLen
        put16(p, t + 16, checksum(p, t, tcpLen, pseudo))
        writePacket(p)
    }

    private fun checksum(d: ByteArray, off: Int, len: Int, initial: Long): Int {
        var sum = initial
        var i = off
        val end = off + len
        while (i + 1 < end) { sum += ((d[i].toInt() and 0xFF) shl 8) or (d[i + 1].toInt() and 0xFF); i += 2 }
        if (i < end) sum += (d[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    // ------------------------------------------------------------------ byte helpers

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or ((b[o + 1].toLong() and 0xFF) shl 16) or
            ((b[o + 2].toLong() and 0xFF) shl 8) or (b[o + 3].toLong() and 0xFF)
    private fun i32(b: ByteArray, o: Int) = u32(b, o).toInt()
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte() }
    private fun put32(b: ByteArray, o: Int, v: Long) {
        b[o] = (v ushr 24).toByte(); b[o + 1] = (v ushr 16).toByte(); b[o + 2] = (v ushr 8).toByte(); b[o + 3] = v.toByte()
    }

    // 32-bit sequence arithmetic (values kept in a Long, masked to 32 bits)
    private fun add(a: Long, b: Long) = (a + b) and MASK
    private fun sdiff(a: Long, b: Long): Int = (a - b).toInt()            // signed distance
    private fun sdist(a: Long, b: Long): Long = (a - b) and MASK          // unsigned distance
}
