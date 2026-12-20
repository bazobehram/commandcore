package app.commandcore.agent

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class EnrollmentSession(
    val enrollmentId: String,
    val pollToken: String,
    val verificationCode: String,
    val verificationUri: String,
    val expiresAtEpochSec: Double,
)

sealed class EnrollmentPollResult {
    data class Pending(val status: String) : EnrollmentPollResult()
    data class Approved(val deviceId: String, val deviceToken: String) : EnrollmentPollResult()
    data class Rejected(val status: String) : EnrollmentPollResult()
}

/**
 * Implements CommandCore's device-initiated enrollment flow:
 * - POST `/api/enrollment/start` signed with `commandcore-enroll-init-v1`
 * - POST `/api/enrollment/poll` signed with `commandcore-enroll-claim-v1`
 */
class EnrollmentClient(
    private val http: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .followRedirects(false)
        .build(),
) {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    fun normalizeOrigin(raw: String): String {
        val trimmed = raw.trim().trimEnd('/')
        require(
            trimmed.startsWith("https://") ||
                trimmed.startsWith("http://127.0.0.1") ||
                trimmed.startsWith("http://localhost")
        ) {
            "Server URL must start with https:// (or loopback http:// for local testing)"
        }
        return trimmed
    }

    fun toWebSocketUrl(origin: String): String =
        when {
            origin.startsWith("https://") -> "wss://" + origin.removePrefix("https://") + "/agent"
            origin.startsWith("http://") -> "ws://" + origin.removePrefix("http://") + "/agent"
            else -> throw IllegalArgumentException("Unsupported server origin: $origin")
        }

    fun startEnrollment(
        serverOrigin: String,
        displayName: String,
        hostname: String,
        architecture: String,
        localCeiling: String,
        keyPair: ProtocolV1.KeyPair,
        capabilities: JSONObject,
    ): EnrollmentSession {
        val origin = normalizeOrigin(serverOrigin)
        val ceiling = if (localCeiling == "READ_ONLY") "READ_ONLY" else "STANDARD"
        val metadata = JSONObject()
            .put("display_name", displayName.trim().take(120).ifEmpty { "Android Device" })
            .put("hostname", hostname.trim().take(120).ifEmpty { "android" })
            .put("platform", "Android")
            .put("architecture", architecture.trim().ifEmpty { "arm64-v8a" })
            .put("agent_version", ProtocolV1.AGENT_VERSION)
            .put("protocol_version", ProtocolV1.PROTOCOL_VERSION)
            .put("public_key_b64", keyPair.publicKeyB64)
            .put("capabilities", capabilities)
            .put("local_ceiling", ceiling)

        val canonical = ProtocolV1.canonicalJson(metadata)
        val proof = ProtocolV1.signB64(keyPair.privateSeedB64, ProtocolV1.enrollInitMessage(canonical))
        val body = JSONObject(canonical).put("proof", proof)

        val req = Request.Builder()
            .url("$origin/api/enrollment/start")
            .post(body.toString().toRequestBody(jsonMedia))
            .header("User-Agent", "CommandCore-Android-Agent/${ProtocolV1.AGENT_VERSION}")
            .build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IllegalStateException("Enrollment start failed (${resp.code}): $raw")
            }
            val data = JSONObject(raw)
            val enrollmentId = data.optString("id").ifEmpty { data.getString("enrollment_id") }
            val verificationCode = data.optString("verification_code").ifEmpty { data.getString("code") }
            return EnrollmentSession(
                enrollmentId = enrollmentId,
                pollToken = data.getString("poll_token"),
                verificationCode = verificationCode,
                verificationUri = data.getString("verification_uri"),
                expiresAtEpochSec = data.optDouble("expires_at", 0.0),
            )
        }
    }

    fun pollEnrollment(
        serverOrigin: String,
        session: EnrollmentSession,
        keyPair: ProtocolV1.KeyPair,
    ): EnrollmentPollResult {
        val origin = normalizeOrigin(serverOrigin)
        val proof = ProtocolV1.signB64(
            keyPair.privateSeedB64,
            ProtocolV1.enrollClaimMessage(session.enrollmentId, session.pollToken),
        )
        val body = JSONObject()
            .put("poll_token", session.pollToken)
            .put("proof", proof)

        val req = Request.Builder()
            .url("$origin/api/enrollment/poll")
            .post(body.toString().toRequestBody(jsonMedia))
            .header("User-Agent", "CommandCore-Android-Agent/${ProtocolV1.AGENT_VERSION}")
            .build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IllegalStateException("Enrollment poll failed (${resp.code}): $raw")
            }
            val data = JSONObject(raw)
            return when (val status = data.optString("status", "pending")) {
                "approved" -> EnrollmentPollResult.Approved(
                    deviceId = data.getString("device_id"),
                    deviceToken = data.getString("device_token"),
                )
                "rejected", "expired" -> EnrollmentPollResult.Rejected(status)
                else -> EnrollmentPollResult.Pending(status)
            }
        }
    }
}
