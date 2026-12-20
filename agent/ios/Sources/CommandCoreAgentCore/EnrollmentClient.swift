import Foundation

public struct EnrollmentSession: Equatable, Sendable {
    public let enrollmentId: String
    public let pollToken: String
    public let verificationCode: String
    public let verificationUri: String
    public let expiresAtEpochSec: Double
}

public enum EnrollmentPollResult: Equatable, Sendable {
    case pending(status: String)
    case approved(deviceId: String, deviceToken: String)
    case rejected(status: String)
}

/// Implements CommandCore's device-initiated enrollment flow:
/// - POST `/api/enrollment/start` signed with `commandcore-enroll-init-v1`
/// - POST `/api/enrollment/poll` signed with `commandcore-enroll-claim-v1`
public final class EnrollmentClient {
    public enum EnrollmentError: Error, LocalizedError {
        case invalidOrigin
        case httpError(Int, String)
        case invalidResponse

        public var errorDescription: String? {
            switch self {
            case .invalidOrigin:
                return "Server URL must start with https:// (or loopback http:// for local testing)"
            case .httpError(let code, let body):
                return "Enrollment request failed (\(code)): \(body)"
            case .invalidResponse:
                return "Unexpected JSON response from CommandCore server"
            }
        }
    }

    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func normalizeOrigin(_ raw: String) throws -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard
            trimmed.hasPrefix("https://")
                || trimmed.hasPrefix("http://127.0.0.1")
                || trimmed.hasPrefix("http://localhost")
        else {
            throw EnrollmentError.invalidOrigin
        }
        return trimmed
    }

    public func toWebSocketUrl(_ origin: String) throws -> String {
        let normalized = try normalizeOrigin(origin)
        if normalized.hasPrefix("https://") {
            return "wss://" + normalized.dropFirst("https://".count) + "/agent"
        }
        return "ws://" + normalized.dropFirst("http://".count) + "/agent"
    }

    public func startEnrollment(
        serverOrigin: String,
        displayName: String,
        hostname: String,
        architecture: String,
        localCeiling: String,
        keyPair: ProtocolV1.KeyPair,
        capabilities: [String: Any]
    ) async throws -> EnrollmentSession {
        let origin = try normalizeOrigin(serverOrigin)
        let ceiling = localCeiling == "READ_ONLY" ? "READ_ONLY" : "STANDARD"
        let cleanName = String(displayName.trimmingCharacters(in: .whitespacesAndNewlines).prefix(120))
        let cleanHost = String(hostname.trimmingCharacters(in: .whitespacesAndNewlines).prefix(120))

        let metadata: [String: Any] = [
            "display_name": cleanName.isEmpty ? "iOS Device" : cleanName,
            "hostname": cleanHost.isEmpty ? "ios-device" : cleanHost,
            "platform": "iOS",
            "architecture": architecture.isEmpty ? "arm64" : architecture,
            "agent_version": ProtocolV1.agentVersion,
            "protocol_version": ProtocolV1.protocolVersion,
            "public_key_b64": keyPair.publicKeyB64,
            "capabilities": capabilities,
            "local_ceiling": ceiling,
        ]

        let canonical = ProtocolV1.canonicalJson(metadata)
        let proof = try ProtocolV1.signB64(
            privateSeedB64: keyPair.privateSeedB64,
            messageUtf8: ProtocolV1.enrollInitMessage(metadataJson: canonical)
        )
        var body = metadata
        body["proof"] = proof
        let payload = ProtocolV1.canonicalJson(body)

        guard let url = URL(string: "\(origin)/api/enrollment/start") else {
            throw EnrollmentError.invalidOrigin
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        req.setValue("CommandCore-iOS-Agent/\(ProtocolV1.agentVersion)", forHTTPHeaderField: "User-Agent")
        req.httpBody = Data(payload.utf8)

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw EnrollmentError.invalidResponse
        }
        let raw = String(decoding: data, as: UTF8.self)
        guard (200..<300).contains(http.statusCode) else {
            throw EnrollmentError.httpError(http.statusCode, raw)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw EnrollmentError.invalidResponse
        }
        guard
            let enrollmentId = (json["id"] as? String) ?? (json["enrollment_id"] as? String),
            let pollToken = json["poll_token"] as? String,
            let verificationCode = (json["verification_code"] as? String) ?? (json["code"] as? String),
            let verificationUri = json["verification_uri"] as? String
        else {
            throw EnrollmentError.invalidResponse
        }
        let expiresAt = (json["expires_at"] as? NSNumber)?.doubleValue ?? 0.0
        return EnrollmentSession(
            enrollmentId: enrollmentId,
            pollToken: pollToken,
            verificationCode: verificationCode,
            verificationUri: verificationUri,
            expiresAtEpochSec: expiresAt
        )
    }

    public func pollEnrollment(
        serverOrigin: String,
        enrollment: EnrollmentSession,
        keyPair: ProtocolV1.KeyPair
    ) async throws -> EnrollmentPollResult {
        let origin = try normalizeOrigin(serverOrigin)
        let proof = try ProtocolV1.signB64(
            privateSeedB64: keyPair.privateSeedB64,
            messageUtf8: ProtocolV1.enrollClaimMessage(
                enrollmentId: enrollment.enrollmentId,
                pollToken: enrollment.pollToken
            )
        )
        let payload = ProtocolV1.canonicalJson([
            "poll_token": enrollment.pollToken,
            "proof": proof,
        ])
        guard let url = URL(string: "\(origin)/api/enrollment/poll") else {
            throw EnrollmentError.invalidOrigin
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data(payload.utf8)

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw EnrollmentError.invalidResponse
        }
        let raw = String(decoding: data, as: UTF8.self)
        guard (200..<300).contains(http.statusCode) else {
            throw EnrollmentError.httpError(http.statusCode, raw)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let status = json["status"] as? String
        else {
            throw EnrollmentError.invalidResponse
        }
        switch status {
        case "approved":
            guard let deviceId = json["device_id"] as? String,
                  let deviceToken = json["device_token"] as? String
            else {
                throw EnrollmentError.invalidResponse
            }
            return .approved(deviceId: deviceId, deviceToken: deviceToken)
        case "pending":
            return .pending(status: status)
        default:
            return .rejected(status: status)
        }
    }
}
