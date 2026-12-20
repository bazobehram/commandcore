import Foundation

/// App-sandboxed filesystem executor for iOS/iPadOS.
/// All paths are strictly confined inside `rootDirectory` (canonicalized) and
/// cannot escape the app container.
public final class SandboxFs {
    public enum FsError: Error, LocalizedError {
        case pathTraversal
        case notFound
        case isDirectory
        case payloadTooLarge

        public var errorDescription: String? {
            switch self {
            case .pathTraversal: return "permission_denied: path escapes sandbox root"
            case .notFound: return "not_found: path does not exist"
            case .isDirectory: return "invalid_argument: path is a directory"
            case .payloadTooLarge: return "payload_too_large: exceeds maximum allowed file size"
            }
        }
    }

    public let rootDirectory: URL
    public let maxReadBytes: Int
    public let maxWriteBytes: Int
    private let fm = FileManager.default

    public init(rootDirectory: URL, maxReadBytes: Int = 2 * 1024 * 1024, maxWriteBytes: Int = 2 * 1024 * 1024) throws {
        try FileManager.default.createDirectory(at: rootDirectory, withIntermediateDirectories: true)
        self.rootDirectory = rootDirectory.resolvingSymlinksInPath().standardizedFileURL
        self.maxReadBytes = maxReadBytes
        self.maxWriteBytes = maxWriteBytes
    }

    public func resolve(_ relativePath: String?) throws -> URL {
        let cleaned = (relativePath ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.isEmpty || cleaned == "." || cleaned == "/" {
            return rootDirectory
        }
        if cleaned.hasPrefix("/") {
            throw FsError.pathTraversal
        }
        let candidate = rootDirectory.appendingPathComponent(cleaned).resolvingSymlinksInPath().standardizedFileURL
        let rootPath = rootDirectory.path
        let candPath = candidate.path
        if candPath != rootPath && !candPath.hasPrefix(rootPath + "/") {
            throw FsError.pathTraversal
        }
        return candidate
    }

    public func list(path: String? = nil) throws -> [String: Any] {
        let dir = try resolve(path)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else {
            throw FsError.notFound
        }
        let items = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey])
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        let entries: [[String: Any]] = items.map { url in
            let vals = try? url.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey])
            let dirFlag = vals?.isDirectory ?? false
            return [
                "name": url.lastPathComponent,
                "type": dirFlag ? "dir" : "file",
                "size": vals?.fileSize ?? 0,
            ]
        }
        return ["path": path ?? ".", "entries": entries]
    }

    public func read(path: String) throws -> [String: Any] {
        let file = try resolve(path)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: file.path, isDirectory: &isDir) else {
            throw FsError.notFound
        }
        if isDir.boolValue {
            throw FsError.isDirectory
        }
        let data = try Data(contentsOf: file)
        if data.count > maxReadBytes {
            throw FsError.payloadTooLarge
        }
        return [
            "path": path,
            "data": String(decoding: data, as: UTF8.self),
            "bytes": data.count,
        ]
    }

    public func write(path: String, data: String) throws -> [String: Any] {
        let file = try resolve(path)
        let raw = Data(data.utf8)
        if raw.count > maxWriteBytes {
            throw FsError.payloadTooLarge
        }
        try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try raw.write(to: file, options: .atomic)
        return [
            "path": path,
            "bytes_written": raw.count,
        ]
    }

    public func stat(path: String) throws -> [String: Any] {
        let target = try resolve(path)
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: target.path, isDirectory: &isDir) else {
            throw FsError.notFound
        }
        let attrs = try fm.attributesOfItem(atPath: target.path)
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        return [
            "path": path,
            "type": isDir.boolValue ? "dir" : "file",
            "size": size,
        ]
    }

    public func delete(path: String) throws -> [String: Any] {
        let target = try resolve(path)
        if target.path == rootDirectory.path {
            throw FsError.pathTraversal
        }
        guard fm.fileExists(atPath: target.path) else {
            throw FsError.notFound
        }
        try fm.removeItem(at: target)
        return ["path": path, "deleted": true]
    }
}
