import CryptoKit
import Foundation

/// Pure-Swift implementation of CommandCore Agent Protocol v1 cryptographic
/// primitives, verified byte-for-byte against
/// `packages/protocol/agent-protocol-v1-vectors.json`.
public enum ProtocolV1 {
    public static let protocolVersion = "1"
    public static let agentImplementation = "ios-swift"
    public static let agentVersion = "0.9.6"

    public struct KeyPair: Equatable, Sendable {
        public let privateSeedB64: String
        public let publicKeyB64: String

        public init(privateSeedB64: String, publicKeyB64: String) {
            self.privateSeedB64 = privateSeedB64
            self.publicKeyB64 = publicKeyB64
        }
    }

    public enum ProtocolError: Error, LocalizedError {
        case invalidBase64
        case invalidSeedLength
        case invalidPublicKeyLength

        public var errorDescription: String? {
            switch self {
            case .invalidBase64: return "Invalid base64 encoding"
            case .invalidSeedLength: return "Ed25519 private seed must be 32 bytes"
            case .invalidPublicKeyLength: return "Ed25519 public key must be 32 bytes"
            }
        }
    }

    public static func generateKeyPair() -> KeyPair {
        let priv = Curve25519.Signing.PrivateKey()
        return KeyPair(
            privateSeedB64: priv.rawRepresentation.base64EncodedString(),
            publicKeyB64: priv.publicKey.rawRepresentation.base64EncodedString()
        )
    }

    public static func keyPairFromSeedB64(_ seedB64: String) throws -> KeyPair {
        guard let seed = Data(base64Encoded: seedB64) else {
            throw ProtocolError.invalidBase64
        }
        return try keyPairFromSeed(seed)
    }

    public static func keyPairFromSeed(_ seed: Data) throws -> KeyPair {
        guard seed.count == 32 else {
            throw ProtocolError.invalidSeedLength
        }
        let priv = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return KeyPair(
            privateSeedB64: seed.base64EncodedString(),
            publicKeyB64: priv.publicKey.rawRepresentation.base64EncodedString()
        )
    }

    public static func authMessage(deviceId: String, nonce: String) -> String {
        "commandcore-agent-auth-v1\n\(deviceId)\n\(nonce)"
    }

    public static func keyRotationPrepareMessage(
        deviceId: String,
        nonce: String,
        newPublicKeyB64: String
    ) -> String {
        "commandcore-key-rotation-prepare-v1\n\(deviceId)\n\(nonce)\n\(newPublicKeyB64)"
    }

    public static func keyRotationConfirmMessage(deviceId: String, rotationId: String) -> String {
        "commandcore-key-rotation-confirm-v1\n\(deviceId)\n\(rotationId)"
    }

    public static func enrollInitMessage(metadataJson: String) -> String {
        "commandcore-enroll-init-v1\n\(metadataJson)"
    }

    public static func enrollClaimMessage(enrollmentId: String, pollToken: String) -> String {
        "commandcore-enroll-claim-v1\n\(enrollmentId)\n\(pollToken)"
    }

    /// Deterministic JSON string encoder matching Python's
    /// `json.dumps(s, ensure_ascii=False)` — never escapes `/`.
    public static func quoteJsonString(_ value: String) -> String {
        var out = "\""
        out.reserveCapacity(value.count + 2)
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 0x22: out += "\\\""
            case 0x5C: out += "\\\\"
            case 0x08: out += "\\b"
            case 0x0C: out += "\\f"
            case 0x0A: out += "\\n"
            case 0x0D: out += "\\r"
            case 0x09: out += "\\t"
            case 0x00..<0x20:
                out += String(format: "\\u%04x", scalar.value)
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out += "\""
        return out
    }

    /// Deterministic JSON serialization matching Python's
    /// `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
    public static func canonicalJson(_ value: Any?) -> String {
        guard let value = value, !(value is NSNull) else {
            return "null"
        }
        if let b = value as? Bool {
            return b ? "true" : "false"
        }
        if let num = value as? NSNumber {
            // Distinguish CFBoolean from numeric NSNumber when bridged from Obj-C/Foundation
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return num.boolValue ? "true" : "false"
            }
            return num.stringValue
        }
        if let s = value as? String {
            return quoteJsonString(s)
        }
        if let dict = value as? [String: Any] {
            let sortedKeys = dict.keys.sorted()
            let parts = sortedKeys.map { k in
                "\(quoteJsonString(k)):\(canonicalJson(dict[k]))"
            }
            return "{\(parts.joined(separator: ","))}"
        }
        if let arr = value as? [Any] {
            return "[\(arr.map { canonicalJson($0) }.joined(separator: ","))]"
        }
        return quoteJsonString(String(describing: value))
    }

    public static func signB64(privateSeedB64: String, messageUtf8: String) throws -> String {
        guard let seed = Data(base64Encoded: privateSeedB64) else {
            throw ProtocolError.invalidBase64
        }
        guard seed.count == 32 else {
            throw ProtocolError.invalidSeedLength
        }
        let priv = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let sig = try priv.signature(for: Data(messageUtf8.utf8))
        return sig.base64EncodedString()
    }

    public static func verifyB64(
        publicKeyB64: String,
        signatureB64: String,
        messageUtf8: String
    ) -> Bool {
        guard
            let pubData = Data(base64Encoded: publicKeyB64),
            let sigData = Data(base64Encoded: signatureB64),
            pubData.count == 32,
            sigData.count == 64,
            let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubData)
        else {
            return false
        }
        return pubKey.isValidSignature(sigData, for: Data(messageUtf8.utf8))
    }
}
