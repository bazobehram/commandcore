package app.commandcore.agent

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

interface DeviceControlProvider {
    fun isAccessibilityEnabled(): Boolean
    fun isSharedStorageGranted(): Boolean
    fun clipboardRead(): JSONObject
    fun clipboardWrite(text: String): JSONObject
    fun listProcessesOrApps(): JSONObject
    fun shellExec(command: String, cwd: String?, timeoutMs: Long): JSONObject
    fun desktopStatus(): JSONObject
    fun mouseClick(x: Float, y: Float): JSONObject
    fun keyboardType(text: String): JSONObject
    fun keyboardPress(key: String): JSONObject
}

class AndroidDeviceController(private val context: Context) : DeviceControlProvider {
    override fun isAccessibilityEnabled(): Boolean =
        CommandCoreAccessibilityService.instance != null

    override fun isSharedStorageGranted(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.WRITE_EXTERNAL_STORAGE,
            ) == PackageManager.PERMISSION_GRANTED
        }
    }

    override fun clipboardRead(): JSONObject {
        var text = ""
        val latch = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            try {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val clip = cm.primaryClip
                if (clip != null && clip.itemCount > 0) {
                    text = clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
                }
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return JSONObject().put("text", text.take(16_384))
    }

    override fun clipboardWrite(text: String): JSONObject {
        val latch = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            try {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("CommandCore", text))
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return JSONObject().put("written", true).put("bytes", text.toByteArray().size)
    }

    override fun listProcessesOrApps(): JSONObject {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN, null).addCategory(Intent.CATEGORY_LAUNCHER)
        val activities = pm.queryIntentActivities(intent, 0)
        val items = JSONArray()
        for (info in activities.take(120)) {
            val pkg = info.activityInfo?.packageName ?: continue
            val label = info.loadLabel(pm)?.toString().orEmpty()
            items.put(
                JSONObject()
                    .put("name", label.ifEmpty { pkg })
                    .put("package", pkg)
            )
        }
        return JSONObject().put("apps", items).put("count", items.length())
    }

    override fun shellExec(command: String, cwd: String?, timeoutMs: Long): JSONObject {
        val boundedMs = timeoutMs.coerceIn(100L, 30_000L)
        val pb = ProcessBuilder("/system/bin/sh", "-c", command)
        val dir = if (!cwd.isNullOrBlank()) File(cwd) else context.filesDir
        if (dir.exists() && dir.isDirectory) {
            pb.directory(dir)
        }
        pb.redirectErrorStream(false)
        val start = System.currentTimeMillis()
        val proc = pb.start()
        val finished = proc.waitFor(boundedMs, TimeUnit.MILLISECONDS)
        if (!finished) {
            proc.destroyForcibly()
            return JSONObject()
                .put("exit_code", -1)
                .put("timed_out", true)
                .put("stdout", "")
                .put("stderr", "Command timed out after ${boundedMs}ms")
        }
        val stdout = proc.inputStream.bufferedReader().use { it.readText() }.take(65_536)
        val stderr = proc.errorStream.bufferedReader().use { it.readText() }.take(16_384)
        return JSONObject()
            .put("exit_code", proc.exitValue())
            .put("duration_ms", System.currentTimeMillis() - start)
            .put("stdout", stdout)
            .put("stderr", stderr)
    }

    override fun desktopStatus(): JSONObject {
        val svc = CommandCoreAccessibilityService.instance
            ?: return JSONObject()
                .put("accessibility_connected", false)
                .put("note", "Enable CommandCore Agent in Android Settings → Accessibility for screen control.")
        return svc.inspectScreen()
    }

    override fun mouseClick(x: Float, y: Float): JSONObject {
        val svc = CommandCoreAccessibilityService.instance
            ?: throw IllegalStateException("accessibility_not_enabled")
        val ok = svc.tap(x, y)
        return JSONObject().put("clicked", ok).put("x", x).put("y", y)
    }

    override fun keyboardType(text: String): JSONObject {
        val svc = CommandCoreAccessibilityService.instance
            ?: throw IllegalStateException("accessibility_not_enabled")
        val ok = svc.typeText(text)
        return JSONObject().put("typed", ok).put("length", text.length)
    }

    override fun keyboardPress(key: String): JSONObject {
        val svc = CommandCoreAccessibilityService.instance
            ?: throw IllegalStateException("accessibility_not_enabled")
        val ok = svc.pressSystemKey(key)
        return JSONObject().put("pressed", ok).put("key", key)
    }
}
