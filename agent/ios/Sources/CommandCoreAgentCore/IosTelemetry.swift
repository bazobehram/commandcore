import Foundation
#if canImport(UIKit)
import UIKit
#endif

public protocol DeviceTelemetryProvider {
    func systemInfo() -> [String: Any]
    func systemMetrics() -> [String: Any]
}

public final class IosTelemetry: DeviceTelemetryProvider {
    private let sandboxRoot: URL

    public init(sandboxRoot: URL) {
        self.sandboxRoot = sandboxRoot
    }

    public func systemInfo() -> [String: Any] {
        let info = ProcessInfo.processInfo
        #if canImport(UIKit)
        let deviceName = UIDevice.current.name
        let osVersion = "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)"
        let platformName = "iOS"
        #else
        let deviceName = info.hostName
        let osVersion = info.operatingSystemVersionString
        let platformName = "iOS"
        #endif

        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif

        return [
            "hostname": deviceName,
            "platform": platformName,
            "platform_release": osVersion,
            "architecture": arch,
            "cpu_count": info.processorCount,
            "memory_total": Int64(info.physicalMemory),
            "agent_version": ProtocolV1.agentVersion,
            "agent_implementation": ProtocolV1.agentImplementation,
            "protocol_version": ProtocolV1.protocolVersion,
        ]
    }

    public func systemMetrics() -> [String: Any] {
        let info = ProcessInfo.processInfo
        var diskTotal: Int64 = 0
        var diskFree: Int64 = 0
        if let attrs = try? FileManager.default.attributesOfFileSystem(forPath: sandboxRoot.path) {
            diskTotal = (attrs[.systemSize] as? NSNumber)?.int64Value ?? 0
            diskFree = (attrs[.systemFreeSize] as? NSNumber)?.int64Value ?? 0
        }
        let diskUsed = max(0, diskTotal - diskFree)
        let diskPct = diskTotal > 0 ? (Double(diskUsed) * 100.0 / Double(diskTotal)) : 0.0

        var metrics: [String: Any] = [
            "uptime_seconds": Int(info.systemUptime),
            "disk": [
                "path": sandboxRoot.path,
                "total": diskTotal,
                "used": diskUsed,
                "available": diskFree,
                "percent": diskPct,
            ],
            "memory": [
                "total": Int64(info.physicalMemory),
            ],
        ]

        #if canImport(UIKit)
        UIDevice.current.isBatteryMonitoringEnabled = true
        let level = UIDevice.current.batteryLevel
        if level >= 0 {
            metrics["battery_percent"] = Int(level * 100)
        }
        #endif

        return metrics
    }
}
