import Foundation
import XCTest
@testable import CommandCoreAgentCore

final class ProtocolV1Tests: XCTestCase {
    private func loadVectors() throws -> [String: Any] {
        // Locate packages/protocol/agent-protocol-v1-vectors.json relative to agent/ios
        let fm = FileManager.default
        let candidates = [
            URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent() // CommandCoreAgentCoreTests
                .deletingLastPathComponent() // Tests
                .deletingLastPathComponent() // ios
                .deletingLastPathComponent() // agent
                .deletingLastPathComponent() // repo root
                .appendingPathComponent("packages/protocol/agent-protocol-v1-vectors.json"),
            URL(fileURLWithPath: fm.currentDirectoryPath)
                .appendingPathComponent("../../packages/protocol/agent-protocol-v1-vectors.json"),
        ]
        for url in candidates where fm.fileExists(atPath: url.path) {
            let data = try Data(contentsOf: url)
            if let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                return obj
            }
        }
        XCTFail("Could not locate packages/protocol/agent-protocol-v1-vectors.json")
        return [:]
    }

    func testProtocolV1VectorsMatchByteForByte() throws {
        let vectors = try loadVectors()
        let deviceId = vectors["device_id"] as! String

        let keys = vectors["keys"] as! [String: Any]
        let currentPair = try ProtocolV1.keyPairFromSeedB64(keys["old_private_seed_b64"] as! String)
        XCTAssertEqual(keys["old_public_key_b64"] as? String, currentPair.publicKeyB64)

        let nextPair = try ProtocolV1.keyPairFromSeedB64(keys["new_private_seed_b64"] as! String)
        XCTAssertEqual(keys["new_public_key_b64"] as? String, nextPair.publicKeyB64)

        let auth = vectors["auth"] as! [String: Any]
        let authMsg = ProtocolV1.authMessage(deviceId: deviceId, nonce: auth["nonce"] as! String)
        XCTAssertEqual(auth["message_utf8"] as? String, authMsg)
        // Verify reference deterministic Ed25519 signature from vector
        XCTAssertTrue(ProtocolV1.verifyB64(
            publicKeyB64: currentPair.publicKeyB64,
            signatureB64: auth["signature_b64"] as! String,
            messageUtf8: authMsg
        ))
        // CryptoKit may emit hedged RFC 8032 Ed25519 signatures; verify newly generated signature
        let authSig = try ProtocolV1.signB64(privateSeedB64: currentPair.privateSeedB64, messageUtf8: authMsg)
        XCTAssertTrue(ProtocolV1.verifyB64(publicKeyB64: currentPair.publicKeyB64, signatureB64: authSig, messageUtf8: authMsg))
        XCTAssertFalse(ProtocolV1.verifyB64(publicKeyB64: currentPair.publicKeyB64, signatureB64: authSig, messageUtf8: authMsg + "x"))

        let prepare = vectors["key_rotation_prepare"] as! [String: Any]
        let prepareMsg = ProtocolV1.keyRotationPrepareMessage(
            deviceId: deviceId,
            nonce: prepare["nonce"] as! String,
            newPublicKeyB64: nextPair.publicKeyB64
        )
        XCTAssertEqual(prepare["message_utf8"] as? String, prepareMsg)
        XCTAssertTrue(ProtocolV1.verifyB64(
            publicKeyB64: currentPair.publicKeyB64,
            signatureB64: prepare["old_signature_b64"] as! String,
            messageUtf8: prepareMsg
        ))
        XCTAssertTrue(ProtocolV1.verifyB64(
            publicKeyB64: nextPair.publicKeyB64,
            signatureB64: prepare["new_signature_b64"] as! String,
            messageUtf8: prepareMsg
        ))
        let prepOldSig = try ProtocolV1.signB64(privateSeedB64: currentPair.privateSeedB64, messageUtf8: prepareMsg)
        let prepNewSig = try ProtocolV1.signB64(privateSeedB64: nextPair.privateSeedB64, messageUtf8: prepareMsg)
        XCTAssertTrue(ProtocolV1.verifyB64(publicKeyB64: currentPair.publicKeyB64, signatureB64: prepOldSig, messageUtf8: prepareMsg))
        XCTAssertTrue(ProtocolV1.verifyB64(publicKeyB64: nextPair.publicKeyB64, signatureB64: prepNewSig, messageUtf8: prepareMsg))

        let confirm = vectors["key_rotation_confirm"] as! [String: Any]
        let confirmMsg = ProtocolV1.keyRotationConfirmMessage(
            deviceId: deviceId,
            rotationId: confirm["rotation_id"] as! String
        )
        XCTAssertEqual(confirm["message_utf8"] as? String, confirmMsg)
        XCTAssertTrue(ProtocolV1.verifyB64(
            publicKeyB64: nextPair.publicKeyB64,
            signatureB64: confirm["new_signature_b64"] as! String,
            messageUtf8: confirmMsg
        ))
        let confirmSig = try ProtocolV1.signB64(privateSeedB64: nextPair.privateSeedB64, messageUtf8: confirmMsg)
        XCTAssertTrue(ProtocolV1.verifyB64(publicKeyB64: nextPair.publicKeyB64, signatureB64: confirmSig, messageUtf8: confirmMsg))
    }

    func testCanonicalJsonMatchesPythonWithoutEscapingSlashes() {
        let obj: [String: Any] = [
            "z": 1,
            "public_key_b64": "ab/cd+ef/gh==",
            "a": ["d": true, "b": "ok/path"] as [String: Any],
        ]
        let expected = #"{"a":{"b":"ok/path","d":true},"public_key_b64":"ab/cd+ef/gh==","z":1}"#
        let actual = ProtocolV1.canonicalJson(obj)
        XCTAssertEqual(expected, actual)
        XCTAssertFalse(actual.contains("\\/"))
        XCTAssertEqual("commandcore-enroll-init-v1\n\(expected)", ProtocolV1.enrollInitMessage(metadataJson: actual))
        XCTAssertEqual("commandcore-enroll-claim-v1\nenr-1\npoll-1", ProtocolV1.enrollClaimMessage(enrollmentId: "enr-1", pollToken: "poll-1"))
    }

    func testSandboxFsCrudAndTraversalBoundary() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("cc-ios-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let fs = try SandboxFs(rootDirectory: tmp)

        let written = try fs.write(path: "notes/hello.txt", data: "ios-sandbox-ok")
        XCTAssertEqual(written["bytes_written"] as? Int, 14)

        let read = try fs.read(path: "notes/hello.txt")
        XCTAssertEqual(read["data"] as? String, "ios-sandbox-ok")

        let listed = try fs.list(path: "notes")
        let entries = listed["entries"] as? [[String: Any]]
        XCTAssertEqual(entries?.count, 1)

        XCTAssertThrowsError(try fs.read(path: "../outside.txt"))
        XCTAssertThrowsError(try fs.read(path: "/etc/passwd"))
    }

    func testAgentSocketClientEnforcesCapabilitiesAndReadOnlyCeiling() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("cc-ios-agent-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let fs = try SandboxFs(rootDirectory: tmp)
        let kp = ProtocolV1.generateKeyPair()
        let telemetry = IosTelemetry(sandboxRoot: tmp)

        let client = AgentSocketClient(
            identity: DeviceIdentity(
                deviceId: "dev-ios-1",
                deviceToken: "tok-1",
                privateSeedB64: kp.privateSeedB64,
                publicKeyB64: kp.publicKeyB64,
                agentWsUrl: "wss://commandcore.app/agent",
                localMaxProfile: "READ_ONLY"
            ),
            sandboxFs: fs,
            telemetry: telemetry
        )

        let caps = client.capabilities()
        XCTAssertEqual(caps["agent_implementation"] as? String, "ios-swift")
        XCTAssertEqual(caps["system"] as? Bool, true)
        XCTAssertEqual(caps["filesystem"] as? Bool, true)
        XCTAssertEqual(caps["shell"] as? Bool, false)
        XCTAssertEqual(caps["local_max_permission_profile"] as? String, "READ_ONLY")

        let info = client.executeJob(["execution_id": "e1", "tool": "system.info"])
        XCTAssertEqual(info["status"] as? String, "ok")

        let writeDenied = client.executeJob([
            "execution_id": "e2",
            "tool": "fs.write",
            "arguments": ["path": "a.txt", "data": "hi"],
        ])
        XCTAssertEqual(writeDenied["status"] as? String, "error")
        XCTAssertTrue((writeDenied["error"] as? String)?.contains("permission_denied") == true)

        let shellDenied = client.executeJob(["execution_id": "e3", "tool": "shell.exec"])
        XCTAssertEqual(shellDenied["status"] as? String, "error")
        XCTAssertTrue((shellDenied["error"] as? String)?.contains("unsupported_capability") == true)
    }

    func testEnrollmentClientOriginNormalization() throws {
        let ec = EnrollmentClient()
        XCTAssertEqual(try ec.normalizeOrigin(" https://commandcore.app/ "), "https://commandcore.app")
        XCTAssertEqual(try ec.toWebSocketUrl("https://commandcore.app"), "wss://commandcore.app/agent")
        XCTAssertEqual(try ec.toWebSocketUrl("http://127.0.0.1:8787"), "ws://127.0.0.1:8787/agent")
        XCTAssertThrowsError(try ec.normalizeOrigin("http://example.com"))
    }
}
