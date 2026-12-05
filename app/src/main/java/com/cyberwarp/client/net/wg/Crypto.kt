package com.cyberwarp.client.net.wg

// ---------------------------------------------------------------- byte helpers

internal fun le32(b: ByteArray, o: Int): Int =
    (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
        ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

internal fun u32(b: ByteArray, o: Int): Long = le32(b, o).toLong() and 0xFFFFFFFFL

internal fun le64(b: ByteArray, o: Int): Long = u32(b, o) or (u32(b, o + 4) shl 32)

internal fun putLe32(b: ByteArray, o: Int, v: Int) {
    b[o] = v.toByte(); b[o + 1] = (v ushr 8).toByte(); b[o + 2] = (v ushr 16).toByte(); b[o + 3] = (v ushr 24).toByte()
}

internal fun putLe64(b: ByteArray, o: Int, v: Long) {
    putLe32(b, o, v.toInt()); putLe32(b, o + 4, (v ushr 32).toInt())
}

// ---------------------------------------------------------------- BLAKE2s (RFC 7693)

private val B2_IV = intArrayOf(
    0x6A09E667, 0xBB67AE85.toInt(), 0x3C6EF372, 0xA54FF53A.toInt(),
    0x510E527F, 0x9B05688C.toInt(), 0x1F83D9AB, 0x5BE0CD19
)

private val B2_SIGMA = arrayOf(
    intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
)

class Blake2s(private val outLen: Int, key: ByteArray = ByteArray(0)) {
    private val h = B2_IV.copyOf()
    private val buf = ByteArray(64)
    private var bufLen = 0
    private var t = 0L

    init {
        require(outLen in 1..32 && key.size <= 32)
        h[0] = h[0] xor (0x01010000 xor (key.size shl 8) xor outLen)
        if (key.isNotEmpty()) update(key.copyOf(64))
    }

    fun update(data: ByteArray, off: Int = 0, len: Int = data.size - off) {
        var i = off
        var remaining = len
        while (remaining > 0) {
            if (bufLen == 64) { t += 64; compress(false); bufLen = 0 }
            val n = minOf(64 - bufLen, remaining)
            System.arraycopy(data, i, buf, bufLen, n)
            bufLen += n; i += n; remaining -= n
        }
    }

    fun digest(): ByteArray {
        t += bufLen
        java.util.Arrays.fill(buf, bufLen, 64, 0)
        compress(true)
        val out = ByteArray(32)
        for (i in 0 until 8) putLe32(out, i * 4, h[i])
        return out.copyOf(outLen)
    }

    private fun compress(last: Boolean) {
        val m = IntArray(16) { le32(buf, it * 4) }
        val v = IntArray(16)
        for (i in 0 until 8) { v[i] = h[i]; v[i + 8] = B2_IV[i] }
        v[12] = v[12] xor t.toInt()
        v[13] = v[13] xor (t ushr 32).toInt()
        if (last) v[14] = v[14].inv()
        for (r in 0 until 10) {
            val s = B2_SIGMA[r]
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for (i in 0 until 8) h[i] = h[i] xor v[i] xor v[i + 8]
    }

    private fun g(v: IntArray, a: Int, b: Int, c: Int, d: Int, x: Int, y: Int) {
        v[a] = v[a] + v[b] + x; v[d] = Integer.rotateRight(v[d] xor v[a], 16)
        v[c] = v[c] + v[d]; v[b] = Integer.rotateRight(v[b] xor v[c], 12)
        v[a] = v[a] + v[b] + y; v[d] = Integer.rotateRight(v[d] xor v[a], 8)
        v[c] = v[c] + v[d]; v[b] = Integer.rotateRight(v[b] xor v[c], 7)
    }
}

/** Hash / MAC / KDF primitives exactly as the WireGuard whitepaper defines them. */
object WgHash {
    fun hash(vararg parts: ByteArray): ByteArray {
        val b = Blake2s(32)
        parts.forEach { b.update(it) }
        return b.digest()
    }

    /** Keyed BLAKE2s with a 16-byte output (the mac1/mac2 construction). */
    fun mac128(key: ByteArray, data: ByteArray, len: Int): ByteArray {
        val b = Blake2s(16, key)
        b.update(data, 0, len)
        return b.digest()
    }

    /** HMAC-BLAKE2s-256 (block size 64). */
    fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val k = if (key.size > 64) hash(key) else key
        val ipad = ByteArray(64) { 0x36 }
        val opad = ByteArray(64) { 0x5c }
        for (i in k.indices) {
            ipad[i] = (ipad[i].toInt() xor k[i].toInt()).toByte()
            opad[i] = (opad[i].toInt() xor k[i].toInt()).toByte()
        }
        val inner = Blake2s(32)
        inner.update(ipad)
        parts.forEach { inner.update(it) }
        val outer = Blake2s(32)
        outer.update(opad)
        outer.update(inner.digest())
        return outer.digest()
    }

    fun kdf1(key: ByteArray, input: ByteArray): ByteArray {
        val t0 = hmac(key, input)
        return hmac(t0, byteArrayOf(1))
    }

    fun kdf2(key: ByteArray, input: ByteArray): Pair<ByteArray, ByteArray> {
        val t0 = hmac(key, input)
        val t1 = hmac(t0, byteArrayOf(1))
        val t2 = hmac(t0, t1, byteArrayOf(2))
        return t1 to t2
    }

    fun kdf3(key: ByteArray, input: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
        val t0 = hmac(key, input)
        val t1 = hmac(t0, byteArrayOf(1))
        val t2 = hmac(t0, t1, byteArrayOf(2))
        val t3 = hmac(t0, t2, byteArrayOf(3))
        return Triple(t1, t2, t3)
    }
}

// ---------------------------------------------------------------- Poly1305 (26-bit limbs)

private const val M26 = 0x3ffffffL

internal class Poly1305(key: ByteArray) {
    private val r0 = u32(key, 0) and 0x3ffffff
    private val r1 = (u32(key, 3) ushr 2) and 0x3ffff03
    private val r2 = (u32(key, 6) ushr 4) and 0x3ffc0ff
    private val r3 = (u32(key, 9) ushr 6) and 0x3f03fff
    private val r4 = (u32(key, 12) ushr 8) and 0x00fffff
    private val s1 = r1 * 5
    private val s2 = r2 * 5
    private val s3 = r3 * 5
    private val s4 = r4 * 5
    private val pad0 = u32(key, 16)
    private val pad1 = u32(key, 20)
    private val pad2 = u32(key, 24)
    private val pad3 = u32(key, 28)
    private var h0 = 0L
    private var h1 = 0L
    private var h2 = 0L
    private var h3 = 0L
    private var h4 = 0L
    private val buf = ByteArray(16)
    private var bl = 0

    fun update(d: ByteArray, off: Int, len: Int) {
        var o = off
        var l = len
        if (bl > 0) {
            val n = minOf(16 - bl, l)
            System.arraycopy(d, o, buf, bl, n)
            bl += n; o += n; l -= n
            if (bl < 16) return
            block(buf, 0, HIBIT)
            bl = 0
        }
        while (l >= 16) { block(d, o, HIBIT); o += 16; l -= 16 }
        if (l > 0) { System.arraycopy(d, o, buf, 0, l); bl = l }
    }

    private fun block(m: ByteArray, off: Int, hibit: Long) {
        h0 += u32(m, off) and M26
        h1 += (u32(m, off + 3) ushr 2) and M26
        h2 += (u32(m, off + 6) ushr 4) and M26
        h3 += (u32(m, off + 9) ushr 6) and M26
        h4 += (u32(m, off + 12) ushr 8) or hibit

        var d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        var c = d0 ushr 26; h0 = d0 and M26; d1 += c
        c = d1 ushr 26; h1 = d1 and M26; d2 += c
        c = d2 ushr 26; h2 = d2 and M26; d3 += c
        c = d3 ushr 26; h3 = d3 and M26; d4 += c
        c = d4 ushr 26; h4 = d4 and M26
        h0 += c * 5
        c = h0 ushr 26; h0 = h0 and M26
        h1 += c
    }

    fun finish(): ByteArray {
        if (bl > 0) {
            val blk = ByteArray(16)
            System.arraycopy(buf, 0, blk, 0, bl)
            blk[bl] = 1
            block(blk, 0, 0L)
        }
        var c = h1 ushr 26; h1 = h1 and M26; h2 += c
        c = h2 ushr 26; h2 = h2 and M26; h3 += c
        c = h3 ushr 26; h3 = h3 and M26; h4 += c
        c = h4 ushr 26; h4 = h4 and M26; h0 += c * 5
        c = h0 ushr 26; h0 = h0 and M26; h1 += c

        var g0 = h0 + 5; c = g0 ushr 26; g0 = g0 and M26
        var g1 = h1 + c; c = g1 ushr 26; g1 = g1 and M26
        var g2 = h2 + c; c = g2 ushr 26; g2 = g2 and M26
        var g3 = h3 + c; c = g3 ushr 26; g3 = g3 and M26
        var g4 = h4 + c - (1L shl 26)

        val mask = (g4 ushr 63) - 1          // all ones when h >= p
        g0 = g0 and mask; g1 = g1 and mask; g2 = g2 and mask; g3 = g3 and mask; g4 = g4 and mask
        val nmask = mask.inv()
        h0 = (h0 and nmask) or g0
        h1 = (h1 and nmask) or g1
        h2 = (h2 and nmask) or g2
        h3 = (h3 and nmask) or g3
        h4 = (h4 and nmask) or g4

        val t0 = (h0 or (h1 shl 26)) and 0xFFFFFFFFL
        val t1 = ((h1 ushr 6) or (h2 shl 20)) and 0xFFFFFFFFL
        val t2 = ((h2 ushr 12) or (h3 shl 14)) and 0xFFFFFFFFL
        val t3 = ((h3 ushr 18) or (h4 shl 8)) and 0xFFFFFFFFL

        var f = t0 + pad0
        val o0 = f and 0xFFFFFFFFL
        f = t1 + pad1 + (f ushr 32)
        val o1 = f and 0xFFFFFFFFL
        f = t2 + pad2 + (f ushr 32)
        val o2 = f and 0xFFFFFFFFL
        f = t3 + pad3 + (f ushr 32)
        val o3 = f and 0xFFFFFFFFL

        val tag = ByteArray(16)
        putLe32(tag, 0, o0.toInt()); putLe32(tag, 4, o1.toInt())
        putLe32(tag, 8, o2.toInt()); putLe32(tag, 12, o3.toInt())
        return tag
    }

    private companion object { const val HIBIT = 1L shl 24 }
}

// ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)

object ChaChaPoly {
    private val ZEROS = ByteArray(16)

    private fun rotl(v: Int, n: Int) = (v shl n) or (v ushr (32 - n))

    private fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
        x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 16)
        x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 12)
        x[a] += x[b]; x[d] = rotl(x[d] xor x[a], 8)
        x[c] += x[d]; x[b] = rotl(x[b] xor x[c], 7)
    }

    internal fun chachaBlock(k: IntArray, counter: Int, n: IntArray, out: ByteArray, outOff: Int) {
        val s = intArrayOf(
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
            counter, n[0], n[1], n[2]
        )
        val x = s.copyOf()
        repeat(10) {
            qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15)
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14)
        }
        for (i in 0 until 16) putLe32(out, outOff + i * 4, x[i] + s[i])
    }

    private fun crypt(k: IntArray, n: IntArray, input: ByteArray, inOff: Int, len: Int, out: ByteArray, outOff: Int) {
        val ks = ByteArray(64)
        var ctr = 1
        var pos = 0
        while (pos < len) {
            chachaBlock(k, ctr++, n, ks, 0)
            val take = minOf(64, len - pos)
            for (i in 0 until take) {
                out[outOff + pos + i] = (input[inOff + pos + i].toInt() xor ks[i].toInt()).toByte()
            }
            pos += take
        }
    }

    private fun keyWords(key: ByteArray) = IntArray(8) { le32(key, it * 4) }
    private fun nonce(counter: Long) = intArrayOf(0, counter.toInt(), (counter ushr 32).toInt())

    private fun tag(k: IntArray, n: IntArray, aad: ByteArray, data: ByteArray, off: Int, len: Int): ByteArray {
        val otk = ByteArray(64)
        chachaBlock(k, 0, n, otk, 0)
        val p = Poly1305(otk.copyOf(32))
        p.update(aad, 0, aad.size)
        p.update(ZEROS, 0, (16 - aad.size % 16) % 16)
        p.update(data, off, len)
        p.update(ZEROS, 0, (16 - len % 16) % 16)
        val lens = ByteArray(16)
        putLe64(lens, 0, aad.size.toLong())
        putLe64(lens, 8, len.toLong())
        p.update(lens, 0, 16)
        return p.finish()
    }

    /** Returns ciphertext || 16-byte tag. Nonce = 4 zero bytes || counter (little-endian), as WireGuard uses. */
    fun seal(key: ByteArray, counter: Long, aad: ByteArray, pt: ByteArray, ptLen: Int): ByteArray {
        val k = keyWords(key)
        val n = nonce(counter)
        val out = ByteArray(ptLen + 16)
        crypt(k, n, pt, 0, ptLen, out, 0)
        System.arraycopy(tag(k, n, aad, out, 0, ptLen), 0, out, ptLen, 16)
        return out
    }

    /** Returns the plaintext, or null if authentication fails. */
    fun open(key: ByteArray, counter: Long, aad: ByteArray, ct: ByteArray, off: Int, len: Int): ByteArray? {
        if (len < 16) return null
        val k = keyWords(key)
        val n = nonce(counter)
        val ptLen = len - 16
        val expected = tag(k, n, aad, ct, off, ptLen)
        var diff = 0
        for (i in 0 until 16) diff = diff or (expected[i].toInt() xor ct[off + ptLen + i].toInt())
        if (diff != 0) return null
        val out = ByteArray(ptLen)
        crypt(k, n, ct, off, ptLen, out, 0)
        return out
    }
}

// ---------------------------------------------------------------- self-test

/** Known-answer tests, run once before the first handshake. A failure names the broken primitive. */
object WgSelfTest {
    @Volatile private var done = false

    fun run() {
        if (done) return

        val b2 = hex(WgHash.hash("abc".toByteArray()))
        check(b2 == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982") {
            "BLAKE2s self-test failed"
        }

        val poly = Poly1305(unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
        val msg = "Cryptographic Forum Research Group".toByteArray()
        poly.update(msg, 0, msg.size)
        check(hex(poly.finish()) == "a8061dc1305136c6c22b8baf0c0127a9") { "Poly1305 self-test failed" }

        val key = IntArray(8) { i ->
            val base = i * 4
            (base) or ((base + 1) shl 8) or ((base + 2) shl 16) or ((base + 3) shl 24)
        }
        val blk = ByteArray(64)
        ChaChaPoly.chachaBlock(key, 1, intArrayOf(0x09000000, 0x4a000000, 0), blk, 0)
        check(hex(blk.copyOf(16)) == "10f1e7e4d13b5915500fdd1fa32071c4") { "ChaCha20 self-test failed" }

        val k = ByteArray(32) { it.toByte() }
        val aad = byteArrayOf(1, 2, 3)
        val pt = "wireguard".toByteArray()
        val sealed = ChaChaPoly.seal(k, 7L, aad, pt, pt.size)
        val opened = ChaChaPoly.open(k, 7L, aad, sealed, 0, sealed.size)
        check(opened != null && opened.contentEquals(pt)) { "AEAD round-trip failed" }
        sealed[0] = (sealed[0].toInt() xor 1).toByte()
        check(ChaChaPoly.open(k, 7L, aad, sealed, 0, sealed.size) == null) { "AEAD tamper check failed" }

        done = true
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
