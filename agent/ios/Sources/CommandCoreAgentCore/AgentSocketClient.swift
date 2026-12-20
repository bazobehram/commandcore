import Foundation

public struct DeviceIdentity: Equatable, Sendable {
    public let deviceId: String
    public let deviceToken: String
    public let privateSeedB64: String
    public let publicKeyB64: String
    public let agentWsUrl: String
    public let localMaxProfile: String

    public init(
        deviceId: String,
        deviceToken: String,
        privateSeedB64: String,
        publicKeyB64: String,
        agentWsUrl: String,
        localMaxProfile: String = "STANDARD"
    ) {
        self.deviceId = deviceId
        self.deviceToken = deviceToken
        self.privateSeedB64 = privateSeedB64
        self.publicKeyB64 = publicKeyB64
        self.agentWsUrl = agentWsUrl
        self.localMaxProfile = localMaxProfile == "READ_ONLY" ? "READ_ONLY" : "STANDARD"
    }
}

/// Pure-Swift CommandCore Agent Protocol v1 executor & capability boundary for iOS/iPadOS.
/// Enforces local permission ceiling (`READ_ONLY` or `STANDARD`) and app-sandboxed
/// filesystem isolation; never advertises `shell`, `docker`, `services`, or `privileged_helper`.
public final class AgentSocketClient {
    public let identity: DeviceIdentity
    private let sandboxFs: SandboxFs
    private let telemetry: DeviceTelemetryProvider

    public init(
        identity: DeviceIdentity,
        sandboxFs: SandboxFs,
        telemetry: DeviceTelemetryProvider
    ) {
        self.identity = identity
        self.sandboxFs = sandboxFs
        self.telemetry = telemetry
    }

    public static func defaultCapabilities(localMaxProfile: String = "STANDARD") -> [String: Any] {
        let ceiling = localMaxProfile == "READ_ONLY" ? "READ_ONLY" : "STANDARD"
        return [
            "agent_implementation": ProtocolV1.agentImplementation,
            "filesystem": true,
            "shell": false,
            "process": false,
            "system": true,
            "transfer": false,
            "git": false,
            "docker": false,
            "services": false,
            "packages": false,
            "system_power": false,
            "desktop": false,
            "screen": false,
            "keyboard": false,
            "mouse": false,
            "clipboard": false,
            "privileged_helper": false,
            "agent_update": false,
            "configured_max_permission_profile": ceiling,
            "local_max_permission_profile": ceiling,
            "remote_jobs_enabled": true,
        ]
    }

    public func capabilities() -> [String: Any] {
        Self.defaultCapabilities(localMaxProfile: identity.localMaxProfile)
    }

    public func buildAuthResponse(nonce: String) throws -> [String: Any] {
        let msg = ProtocolV1.authMessage(deviceId: identity.deviceId, nonce: nonce)
        let sig = try ProtocolV1.signB64(privateSeedB64: identity.privateSeedB64, messageUtf8: msg)
        return [
            "type": "auth_response",
            "device_id": identity.deviceId,
            "device_token": identity.deviceToken,
            "public_key_b64": identity.publicKeyB64,
            "signature_b64": sig,
            "protocol_version": ProtocolV1.protocolVersion,
            "agent_version": ProtocolV1.agentVersion,
            "capabilities": capabilities(),
        ]
    }

    public func executeJob(_ frame: [String: Any]) -> [String: Any] {
        let executionId = frame["execution_id"] as? String ?? ""
        let tool = frame["tool"] as? String ?? ""
        let args = frame["arguments"] as? [String: Any] ?? [:]

        func ok(_ result: [String: Any]) -> [String: Any] {
            ["type": "job_result", "execution_id": executionId, "status": "ok", "result": result]
        }

        func fail(_ error: String) -> [String: Any] {
            ["type": "job_result", "execution_id": executionId, "status": "error", "error": error]
        }

        let isWriteTool = tool == "fs.write" || tool == "fs.delete"
        if isWriteTool && identity.localMaxProfile == "READ_ONLY" {
            return fail("permission_denied: local device ceiling is READ_ONLY")
        }

        do {
            switch tool {
            case "system.info":
                return ok(telemetry.systemInfo())
            case "system.metrics":
                return ok(telemetry.systemMetrics())
            case "fs.list":
                return ok(try sandboxFs.list(path: args["path"] as? String))
            case "fs.read":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return fail("invalid_argument: path is required")
                }
                return ok(try sandboxFs.read(path: path))
            case "fs.stat":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return fail("invalid_argument: path is required")
                }
                return ok(try sandboxFs.stat(path: path))
            case "fs.write":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return fail("invalid_argument: path is required")
                }
                let data = args["data"] as? String ?? ""
                return ok(try sandboxFs.write(path: path, data: data))
            case "fs.delete":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return fail("invalid_argument: path is required")
                }
                return ok(try sandboxFs.delete(path: path))
            default:
                return fail("unsupported_capability: tool '\(tool)' is not supported on iOS")
            }
        } catch {
            return fail(error.localizedDescription)
        }
    }
}
