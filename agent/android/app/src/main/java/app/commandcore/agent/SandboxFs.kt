package app.commandcore.agent

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Strictly sandboxed filesystem operations scoped to an app-private root
 * directory. Rejects path traversal (`..`), absolute paths outside the root,
 * and symbolic-link escapes.
 */
class SandboxFs(private val rootDir: File) {
    private val canonicalRoot: File = rootDir.canonicalFile.also { it.mkdirs() }

    fun resolveSafe(relativePath: String): File {
        val cleaned = relativePath.trim().removePrefix("/")
        val target = if (cleaned.isEmpty() || cleaned == ".") {
            canonicalRoot
        } else {
            File(canonicalRoot, cleaned).canonicalFile
        }
        val rootPath = canonicalRoot.path
        val targetPath = target.path
        if (targetPath != rootPath && !targetPath.startsWith(rootPath + File.separator)) {
            throw SecurityException("Path escapes Android agent sandbox: $relativePath")
        }
        return target
    }

    fun list(relativePath: String = "."): JSONObject {
        val dir = resolveSafe(relativePath)
        require(dir.exists() && dir.isDirectory) { "Directory not found: $relativePath" }
        val entries = JSONArray()
        (dir.listFiles() ?: emptyArray())
            .sortedBy { it.name }
            .forEach { child ->
                entries.put(
                    JSONObject()
                        .put("name", child.name)
                        .put("type", if (child.isDirectory) "directory" else "file")
                        .put("size", if (child.isFile) child.length() else 0L)
                )
            }
        return JSONObject()
            .put("path", relativePath.ifBlank { "." })
            .put("entries", entries)
    }

    fun read(relativePath: String, maxBytes: Int = 512 * 1024): JSONObject {
        val file = resolveSafe(relativePath)
        require(file.exists() && file.isFile) { "File not found: $relativePath" }
        require(file.length() <= maxBytes) { "File exceeds sandbox read limit ($maxBytes bytes)" }
        val content = file.readText(Charsets.UTF_8)
        return JSONObject()
            .put("path", relativePath)
            .put("data", content)
            .put("bytes", content.toByteArray(Charsets.UTF_8).size)
    }

    fun write(relativePath: String, data: String, maxBytes: Int = 512 * 1024): JSONObject {
        val bytes = data.toByteArray(Charsets.UTF_8)
        require(bytes.size <= maxBytes) { "Payload exceeds sandbox write limit ($maxBytes bytes)" }
        val file = resolveSafe(relativePath)
        file.parentFile?.mkdirs()
        file.writeBytes(bytes)
        return JSONObject()
            .put("path", relativePath)
            .put("bytes_written", bytes.size)
    }
}
