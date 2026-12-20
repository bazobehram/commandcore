package app.commandcore.agent

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.StatFs
import org.json.JSONObject

class AndroidTelemetry(private val context: Context) : DeviceTelemetryProvider {
    override fun systemInfo(): JSONObject {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)

        val stat = StatFs(context.filesDir.absolutePath)
        val diskTotal = stat.blockCountLong * stat.blockSizeLong

        return JSONObject()
            .put("hostname", "${Build.MANUFACTURER}-${Build.MODEL}".replace(" ", "-"))
            .put("platform", "Android")
            .put("platform_release", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            .put("architecture", Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown")
            .put("cpu_count", Runtime.getRuntime().availableProcessors())
            .put("memory_total", memInfo.totalMem)
            .put("disk_total", diskTotal)
            .put("agent_version", ProtocolV1.AGENT_VERSION)
            .put("agent_implementation", ProtocolV1.AGENT_IMPLEMENTATION)
            .put("protocol_version", ProtocolV1.PROTOCOL_VERSION)
    }

    override fun systemMetrics(): JSONObject {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)
        val memTotal = memInfo.totalMem.coerceAtLeast(1L)
        val memUsed = (memInfo.totalMem - memInfo.availMem).coerceAtLeast(0L)
        val memPct = 100.0 * memUsed.toDouble() / memTotal.toDouble()

        val stat = StatFs(context.filesDir.absolutePath)
        val diskTotal = (stat.blockCountLong * stat.blockSizeLong).coerceAtLeast(1L)
        val diskFree = stat.availableBlocksLong * stat.blockSizeLong
        val diskUsed = (diskTotal - diskFree).coerceAtLeast(0L)
        val diskPct = 100.0 * diskUsed.toDouble() / diskTotal.toDouble()

        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (level >= 0 && scale > 0) (level * 100) / scale else -1

        return JSONObject()
            .put(
                "memory",
                JSONObject()
                    .put("total", memInfo.totalMem)
                    .put("used", memUsed)
                    .put("available", memInfo.availMem)
                    .put("percent", memPct)
            )
            .put(
                "disk",
                JSONObject()
                    .put("path", context.filesDir.absolutePath)
                    .put("total", diskTotal)
                    .put("used", diskUsed)
                    .put("available", diskFree)
                    .put("percent", diskPct)
            )
            .put("battery_percent", batteryPct)
    }
}
