package com.cyberwarp.client.data

import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64

/** X25519 per RFC 7748 (Montgomery ladder). Used only for WireGuard key generation. */
object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val TWO: BigInteger = BigInteger.valueOf(2)
    private val BASE: ByteArray = ByteArray(32).also { it[0] = 9 }

    fun clamp(k: ByteArray): ByteArray {
        require(k.size == 32) { "X25519 keys are 32 bytes" }
        return k.copyOf().also {
            it[0] = (it[0].toInt() and 248).toByte()
            it[31] = ((it[31].toInt() and 127) or 64).toByte()
        }
    }

    fun publicKey(privateKey: ByteArray): ByteArray = scalarMult(privateKey, BASE)

    fun scalarMult(k: ByteArray, u: ByteArray): ByteArray {
        require(k.size == 32 && u.size == 32)
        val scalar = fromLE(clamp(k))
        val uMasked = u.copyOf().also { it[31] = (it[31].toInt() and 127).toByte() }
        val x1 = fromLE(uMasked).mod(P)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = false

        for (t in 254 downTo 0) {
            val kt = scalar.testBit(t)
            if (swap != kt) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val s1 = da.add(cb).mod(P)
            val s2 = da.subtract(cb).mod(P)
            x3 = s1.multiply(s1).mod(P)
            z3 = x1.multiply(s2.multiply(s2).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }
        if (swap) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }
        val inv = z2.modPow(P.subtract(TWO), P)
        return toLE(x2.multiply(inv).mod(P))
    }

    private fun fromLE(b: ByteArray): BigInteger = BigInteger(1, b.reversedArray())

    private fun toLE(n: BigInteger): ByteArray {
        val be = n.toByteArray()
        val out = ByteArray(32)
        for (i in 0 until 32) {
            val idx = be.size - 1 - i
            out[i] = if (idx >= 0) be[idx] else 0
        }
        return out
    }
}

/** WireGuard key helpers: generation, derivation and validation (base64, 32 bytes). */
object WireGuardKeys {
    data class KeyPair(val privateKey: String, val publicKey: String)

    private val rng = SecureRandom()
    @Volatile private var verified = false

    /** Generates a fresh, clamped Curve25519 keypair from [SecureRandom]. */
    fun generate(): KeyPair {
        verifyImplementation()
        val priv = X25519.clamp(ByteArray(32).also { rng.nextBytes(it) })
        return KeyPair(encode(priv), encode(X25519.publicKey(priv)))
    }

    fun publicFromPrivate(privateKeyB64: String): String? =
        decode32(privateKeyB64)?.let { encode(X25519.publicKey(it)) }

    fun decode32(b64: String): ByteArray? =
        runCatching { Base64.getDecoder().decode(b64.trim()) }.getOrNull()?.takeIf { it.size == 32 }

    fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** RFC 7748 section 6.1 test vector (Alice). Fails loudly instead of emitting bad keys. */
    private fun verifyImplementation() {
        if (verified) return
        val priv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val expected = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        check(X25519.publicKey(priv).contentEquals(expected)) { "X25519 self-test failed" }
        verified = true
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
