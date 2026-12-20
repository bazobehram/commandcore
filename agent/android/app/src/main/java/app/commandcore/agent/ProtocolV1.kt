package app.commandcore.agent

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.Base64

/**
 * Pure-Kotlin implementation of CommandCore Agent Protocol v1 cryptographic
 * primitives, verified byte-for-byte against
 * `packages/protocol/agent-protocol-v1-vectors.json`.
 */
object ProtocolV1 {
    const val PROTOCOL_VERSION = "1"
    const val AGENT_IMPLEMENTATION = "android-kotlin"
    const val AGENT_VERSION = "0.9.6"

    data class KeyPair(
        val privateSeedB64: String,
        val publicKeyB64: String,
    )

    fun generateKeyPair(random: SecureRandom = SecureRandom()): KeyPair {
        val seed = ByteArray(32)
        random.nextBytes(seed)
        return keyPairFromSeed(seed)
    }

    fun keyPairFromSeedB64(seedB64: String): KeyPair {
        val seed = Base64.getDecoder().decode(seedB64)
        return keyPairFromSeed(seed)
    }

    fun keyPairFromSeed(seed: ByteArray): KeyPair {
        require(seed.size == 32) { "Ed25519 private seed must be 32 bytes" }
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val publicKey = privateKey.generatePublicKey()
        return KeyPair(
            privateSeedB64 = Base64.getEncoder().encodeToString(seed),
            publicKeyB64 = Base64.getEncoder().encodeToString(publicKey.encoded),
        )
    }

    fun authMessage(deviceId: String, nonce: String): String =
        "commandcore-agent-auth-v1\n$deviceId\n$nonce"

    fun keyRotationPrepareMessage(
        deviceId: String,
        nonce: String,
        newPublicKeyB64: String,
    ): String =
        "commandcore-key-rotation-prepare-v1\n$deviceId\n$nonce\n$newPublicKeyB64"

    fun keyRotationConfirmMessage(deviceId: String, rotationId: String): String =
        "commandcore-key-rotation-confirm-v1\n$deviceId\n$rotationId"

    fun enrollInitMessage(metadataJson: String): String =
        "commandcore-enroll-init-v1\n$metadataJson"

    fun enrollClaimMessage(enrollmentId: String, pollToken: String): String =
        "commandcore-enroll-claim-v1\n$enrollmentId\n$pollToken"

    /**
     * Deterministic JSON serialization matching Python's
     * `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
     */
    fun canonicalJson(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is Boolean, is Number -> value.toString()
        is String -> JSONObject.quote(value)
        is JSONObject -> {
            val keys = value.keys().asSequence().toList().sorted()
            keys.joinToString(prefix = "{", postfix = "}", separator = ",") { key ->
                "${JSONObject.quote(key)}:${canonicalJson(value.opt(key))}"
            }
        }
        is JSONArray -> {
            (0 until value.length()).joinToString(prefix = "[", postfix = "]", separator = ",") { idx ->
                canonicalJson(value.opt(idx))
            }
        }
        else -> JSONObject.quote(value.toString())
    }

    fun signB64(privateSeedB64: String, messageUtf8: String): String {
        val seed = Base64.getDecoder().decode(privateSeedB64)
        require(seed.size == 32) { "Ed25519 private seed must be 32 bytes" }
        val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        val payload = messageUtf8.toByteArray(Charsets.UTF_8)
        signer.update(payload, 0, payload.size)
        return Base64.getEncoder().encodeToString(signer.generateSignature())
    }

    fun verifyB64(publicKeyB64: String, signatureB64: String, messageUtf8: String): Boolean {
        return try {
            val pubBytes = Base64.getDecoder().decode(publicKeyB64)
            val sigBytes = Base64.getDecoder().decode(signatureB64)
            if (pubBytes.size != 32 || sigBytes.size != 64) return false
            val publicKey = Ed25519PublicKeyParameters(pubBytes, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, publicKey)
            val payload = messageUtf8.toByteArray(Charsets.UTF_8)
            verifier.update(payload, 0, payload.size)
            verifier.verifySignature(sigBytes)
        } catch (_: Exception) {
            false
        }
    }
}
