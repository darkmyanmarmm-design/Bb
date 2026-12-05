package com.cyberwarp.client.net.wg

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import com.cyberwarp.client.data.WarpConfig
import com.cyberwarp.client.data.WireGuardKeys
import com.cyberwarp.client.data.X25519
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Userspace WireGuard initiator (Noise_IKpsk2) bridging a TUN fd and one UDP peer.
 *
 *  TUN -> encrypt -> protected UDP socket -> peer        peer -> decrypt -> TUN
 *
 * Cloudflare WARP quirk: bytes 1..3 of every message carry the account's `reserved` bytes
 * (the first 3 bytes of the registration `client_id`), set before the MACs are computed.
 * The TUN fd stays owned by WarpVpnService; this class never closes it.
 * [protectSocket] must exclude the socket from the VPN (VpnService.protect) or packets loop.
 */
class WireGuardTunnel(
    private val tun: ParcelFileDescriptor,
    private val cfg: WarpConfig,
    private val endpoint: InetSocketAddress,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val onFatal: (String) -> Unit
) {
    private companion object {
        const val TAG = "WireGuard"
        val CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".toByteArray()
        val IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com".toByteArray()
        val LABEL_MAC1 = "mac1----".toByteArray()
        val EMPTY = ByteArray(0)
        const val REKEY_AFTER_MS = 120_000L
        const val REJECT_AFTER_MS = 180_000L
        const val REKEY_TIMEOUT_MS = 5_000L
        const val ATTEMPT_LIMIT_MS = 90_000L
        const val KEEPALIVE_MS = 25_000L
        const val DEAD_PEER_MS = 15_000L
        const val FIRST_HANDSHAKE_MS = 20_000L
        const val QUEUE_MAX = 64
        const val REPLAY_SIZE = 2048
    }

    private class ReplayWindow {
        private var max = -1L
        private val seen = BooleanArray(REPLAY_SIZE)

        @Synchronized
        fun accept(counter: Long): Boolean {
            if (counter > max) {
                val diff = counter - max
                if (diff >= REPLAY_SIZE) seen.fill(false)
                else for (i in 1..diff) seen[((max + i) % REPLAY_SIZE).toInt()] = false
                max = counter
                seen[(counter % REPLAY_SIZE).toInt()] = true
                return true
            }
            if (max - counter >= REPLAY_SIZE) return false
            val idx = (counter % REPLAY_SIZE).toInt()
            if (seen[idx]) return false
            seen[idx] = true
            return true
        }
    }

    private class Session(val localIndex: Int, val remoteIndex: Int, val sendKey: ByteArray, val recvKey: ByteArray) {
        val created = System.currentTimeMillis()
        val sendCounter = AtomicLong(0)
        val window = ReplayWindow()
    }

    private class Pending(val localIndex: Int, val ePriv: ByteArray, val c: ByteArray, val h: ByteArray, val sentAt: Long)

    private val rng = SecureRandom()
    private val staticPriv = requireNotNull(WireGuardKeys.decode32(cfg.privateKey)) { "Invalid private key" }
    private val staticPub = requireNotNull(WireGuardKeys.decode32(cfg.publicKey)) { "Invalid public key" }
    private val peerPub = requireNotNull(WireGuardKeys.decode32(cfg.peerPublicKey)) { "Invalid peer public key" }
    private val reserved: ByteArray = cfg.reservedBytes() ?: ByteArray(3)
    private val mac1Key = WgHash.hash(LABEL_MAC1, peerPub)
    private val c0 = WgHash.hash(CONSTRUCTION)
    private val h1 = WgHash.hash(WgHash.hash(c0, IDENTIFIER), peerPub)
    private val staticShared: ByteArray by lazy { X25519.scalarMult(staticPriv, peerPub) }
    private val zero32 = ByteArray(32)

    private val input = FileInputStream(tun.fileDescriptor)
    private val output = FileOutputStream(tun.fileDescriptor)
    private val outLock = Any()
    private val stateLock = Any()
    private val queue = ArrayDeque<ByteArray>()
    private val firstHandshake = CountDownLatch(1)

    @Volatile private var socket: DatagramSocket? = null
    @Volatile private var running = false
    @Volatile private var current: Session? = null
    @Volatile private var previous: Session? = null
    @Volatile private var pending: Pending? = null
    @Volatile private var attemptStart = 0L
    @Volatile private var attempts = 0
    @Volatile private var lastSent = 0L
    @Volatile private var lastDataSent = 0L
    @Volatile private var lastReceived = 0L

    /** Plaintext IP bytes from the peer / to the peer. */
    val rxBytes = AtomicLong()
    val txBytes = AtomicLong()

    private fun nowMs() = System.currentTimeMillis()

    // ------------------------------------------------------------------ lifecycle

    /** Starts the worker threads and blocks until the first handshake completes (or throws). */
    fun start() {
        socket = newSocket()
        running = true
        lastReceived = nowMs()
        daemon("cw-wg-udp", ::udpLoop)
        daemon("cw-wg-tun", ::tunLoop)
        daemon("cw-wg-timer", ::timerLoop)
        maybeInitiate()

        val deadline = nowMs() + FIRST_HANDSHAKE_MS
        while (running && nowMs() < deadline) {
            if (firstHandshake.await(250, TimeUnit.MILLISECONDS)) return
        }
        val wasRunning = running
        stop()
        if (!wasRunning) throw IOException("Connection cancelled")
        val hint = if (!cfg.registered) {
            " This profile's keys were not registered by this app: open Profiles, tap the pencil and use " +
                "Generate / Register WARP, or paste a wgcf profile."
        } else {
            " Check your internet connection, or try another endpoint port (2408, 500, 1701, 4500)."
        }
        throw IOException("No handshake response from WARP endpoint ${endpoint.address.hostAddress}:${endpoint.port}.$hint")
    }

    fun stop() {
        running = false
        runCatching { socket?.close() }
        current = null; previous = null; pending = null
        synchronized(queue) { queue.clear() }
    }

    private fun daemon(name: String, block: () -> Unit) {
        Thread(block, name).apply { isDaemon = true; start() }
    }

    private fun fatal(msg: String) {
        if (!running) return
        Log.e(TAG, msg)
        onFatal(msg)
    }

    private fun newSocket(): DatagramSocket {
        val s = DatagramSocket()   // binds immediately, so the fd exists for protect()
        if (!protectSocket(s)) {
            s.close()
            throw IOException("VpnService.protect() failed for the WireGuard socket")
        }
        return s
    }

    private fun recreateSocket() {
        try {
            val ns = newSocket()
            val old = socket
            socket = ns
            old?.close()
            Log.i(TAG, "UDP socket re-created")
        } catch (e: IOException) {
            Log.w(TAG, "socket re-create failed: ${e.message}")
        }
    }

    private fun sendRaw(p: ByteArray) {
        val s = socket ?: return
        try {
            s.send(DatagramPacket(p, p.size, endpoint))
            lastSent = nowMs()
        } catch (e: IOException) {
            Log.w(TAG, "UDP send failed: ${e.message}")
        }
    }

    // ------------------------------------------------------------------ handshake

    private fun tai64n(): ByteArray {
        val ms = nowMs()
        val secs = 0x400000000000000aL + ms / 1000
        val nanos = ((ms % 1000) * 1_000_000L).toInt()
        val out = ByteArray(12)
        for (i in 0 until 8) out[i] = (secs ushr (56 - 8 * i)).toByte()
        for (i in 0 until 4) out[8 + i] = (nanos ushr (24 - 8 * i)).toByte()
        return out
    }

    private fun maybeInitiate() {
        synchronized(stateLock) {
            val p = pending
            if (p != null && nowMs() - p.sentAt < REKEY_TIMEOUT_MS) return
            initiateLocked()
        }
    }

    private fun initiateLocked() {
        val now = nowMs()
        if (pending == null) { attemptStart = now; attempts = 0 }
        attempts++

        val ePriv = X25519.clamp(ByteArray(32).also { rng.nextBytes(it) })
        val ePub = X25519.publicKey(ePriv)
        val cE = WgHash.kdf1(c0, ePub)
        var h = WgHash.hash(h1, ePub)

        val (cA, kA) = WgHash.kdf2(cE, X25519.scalarMult(ePriv, peerPub))
        val encStatic = ChaChaPoly.seal(kA, 0L, h, staticPub, 32)            // 48 bytes
        h = WgHash.hash(h, encStatic)

        val (cB, kB) = WgHash.kdf2(cA, staticShared)
        val encTimestamp = ChaChaPoly.seal(kB, 0L, h, tai64n(), 12)          // 28 bytes
        h = WgHash.hash(h, encTimestamp)

        val index = rng.nextInt()
        val msg = ByteArray(148)
        msg[0] = 1
        System.arraycopy(reserved, 0, msg, 1, 3)
        putLe32(msg, 4, index)
        System.arraycopy(ePub, 0, msg, 8, 32)
        System.arraycopy(encStatic, 0, msg, 40, 48)
        System.arraycopy(encTimestamp, 0, msg, 88, 28)
        System.arraycopy(WgHash.mac128(mac1Key, msg, 116), 0, msg, 116, 16)   // mac2 stays zero

        pending = Pending(index, ePriv, cB, h, now)
        sendRaw(msg)
    }

    private fun onResponse(b: ByteArray, n: Int) {
        if (n != 92) return
        val sender = le32(b, 4)
        val receiver = le32(b, 8)
        val p = pending ?: return
        if (receiver != p.localIndex) return

        val ePubR = b.copyOfRange(12, 44)
        var c = WgHash.kdf1(p.c, ePubR)
        var h = WgHash.hash(p.h, ePubR)
        c = WgHash.kdf1(c, X25519.scalarMult(p.ePriv, ePubR))
        c = WgHash.kdf1(c, X25519.scalarMult(staticPriv, ePubR))
        val (cF, tau, k) = WgHash.kdf3(c, zero32)          // preshared key = 32 zero bytes
        h = WgHash.hash(h, tau)
        if (ChaChaPoly.open(k, 0L, h, b, 44, 16) == null) {
            Log.w(TAG, "handshake response failed authentication")
            return
        }
        // Transport keys: initiator sends with the first output, receives with the second.
        val (sendKey, recvKey) = WgHash.kdf2(cF, EMPTY)

        synchronized(stateLock) {
            if (pending !== p) return
            pending = null
            attempts = 0
            previous = current
            current = Session(p.localIndex, sender, sendKey, recvKey)
        }
        lastReceived = nowMs()
        firstHandshake.countDown()
        flushQueue()
    }

    private fun flushQueue() {
        val s = current ?: return
        val drained = synchronized(queue) { val l = queue.toList(); queue.clear(); l }
        if (drained.isEmpty()) {
            sendTransport(s, null, 0)   // keepalive confirms the session to the responder
        } else {
            drained.forEach { sendTransport(s, it, it.size) }
            lastDataSent = nowMs()
        }
    }

    // ------------------------------------------------------------------ data path

    private fun sendTransport(s: Session, pkt: ByteArray?, len: Int) {
        val counter = s.sendCounter.getAndIncrement()
        val padded = (len + 15) and 15.inv()
        val pt = ByteArray(padded)
        if (len > 0 && pkt != null) System.arraycopy(pkt, 0, pt, 0, len)
        val ct = ChaChaPoly.seal(s.sendKey, counter, EMPTY, pt, padded)
        val out = ByteArray(16 + ct.size)
        out[0] = 4
        System.arraycopy(reserved, 0, out, 1, 3)
        putLe32(out, 4, s.remoteIndex)
        putLe64(out, 8, counter)
        System.arraycopy(ct, 0, out, 16, ct.size)
        sendRaw(out)
        txBytes.addAndGet(len.toLong())
    }

    private fun sendPacket(pkt: ByteArray, len: Int) {
        val ver = (pkt[0].toInt() shr 4) and 0xF
        if (ver != 4 && ver != 6) return
        val now = nowMs()
        val s = current
        if (s != null && now - s.created < REJECT_AFTER_MS) {
            sendTransport(s, pkt, len)
            lastDataSent = now
            if (now - s.created >= REKEY_AFTER_MS) maybeInitiate()
        } else {
            synchronized(queue) {
                if (queue.size >= QUEUE_MAX) queue.removeFirst()
                queue.addLast(pkt.copyOf(len))
            }
            maybeInitiate()
        }
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun onTransport(b: ByteArray, n: Int) {
        if (n < 32) return
        val receiver = le32(b, 4)
        val counter = le64(b, 8)
        val cur = current
        val prev = previous
        val s = when {
            cur != null && cur.localIndex == receiver -> cur
            prev != null && prev.localIndex == receiver -> prev
            else -> return
        }
        val pt = ChaChaPoly.open(s.recvKey, counter, EMPTY, b, 16, n - 16) ?: return
        if (!s.window.accept(counter)) return
        lastReceived = nowMs()
        if (pt.isEmpty()) return   // keepalive

        val total = when ((pt[0].toInt() shr 4) and 0xF) {
            4 -> if (pt.size >= 20) u16(pt, 2) else return
            6 -> if (pt.size >= 40) u16(pt, 4) + 40 else return
            else -> return
        }
        if (total > pt.size || total < 20) return
        try {
            synchronized(outLock) { output.write(pt, 0, total) }
            rxBytes.addAndGet(total.toLong())
        } catch (e: IOException) {
            if (running) Log.w(TAG, "TUN write failed: ${e.message}")
        }
    }

    // ------------------------------------------------------------------ threads

    private fun udpLoop() {
        val buf = ByteArray(2048)
        while (running) {
            val s = socket ?: return
            val pkt = DatagramPacket(buf, buf.size)
            try {
                s.receive(pkt)
            } catch (e: IOException) {
                if (!running) return
                try { Thread.sleep(100) } catch (_: InterruptedException) { return }
                continue
            }
            try {
                if (pkt.length >= 4) when (buf[0].toInt()) {
                    2 -> onResponse(buf, pkt.length)
                    4 -> onTransport(buf, pkt.length)
                    3 -> Log.d(TAG, "cookie reply ignored")
                }
            } catch (e: Exception) {
                Log.w(TAG, "bad datagram: $e")
            }
        }
    }

    private fun tunLoop() {
        val buf = ByteArray(65536)
        val pfd = StructPollfd().also {
            it.fd = tun.fileDescriptor
            it.events = OsConstants.POLLIN.toShort()
        }
        val arr = arrayOf(pfd)
        while (running) {
            if (!tun.fileDescriptor.valid()) { fatal("VPN interface closed"); return }
            try {
                if (Os.poll(arr, 500) == 0) continue
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EINTR) continue
                fatal("TUN poll failed: ${e.message}")
                return
            }
            val re = pfd.revents.toInt()
            if (re and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) {
                fatal("VPN interface error (revents=$re)")
                return
            }
            if (re and OsConstants.POLLIN == 0) continue
            val n = try { input.read(buf) } catch (e: IOException) {
                fatal("TUN read failed: ${e.message}")
                return
            }
            if (n < 0) { fatal("VPN interface closed"); return }
            if (n > 0) try { sendPacket(buf, n) } catch (e: Exception) { Log.w(TAG, "send failed: $e") }
        }
    }

    private fun timerLoop() {
        while (running) {
            try { Thread.sleep(500) } catch (_: InterruptedException) { return }
            val now = nowMs()
            try {
                synchronized(stateLock) {
                    val p = pending
                    if (p != null) {
                        if (now - attemptStart > ATTEMPT_LIMIT_MS) {
                            fatal("WARP handshake timed out after ${ATTEMPT_LIMIT_MS / 1000} s (no reply from ${endpoint.address.hostAddress})")
                            return
                        }
                        if (now - p.sentAt >= REKEY_TIMEOUT_MS) {
                            if (attempts >= 2) recreateSocket()   // the network may have changed
                            initiateLocked()
                        }
                    }
                }
                val s = current
                if (s != null) {
                    val age = now - s.created
                    if (age >= REJECT_AFTER_MS) {
                        current = null
                    } else {
                        if (now - lastSent >= KEEPALIVE_MS) sendTransport(s, null, 0)
                        if (pending == null) {
                            val peerSilent = lastDataSent > lastReceived && now - lastDataSent >= DEAD_PEER_MS
                            if (age >= REKEY_AFTER_MS || peerSilent) maybeInitiate()
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "timer: $e")
            }
        }
    }
}
