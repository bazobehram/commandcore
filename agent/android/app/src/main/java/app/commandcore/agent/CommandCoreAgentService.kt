package app.commandcore.agent

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import java.io.File

class CommandCoreAgentService : Service() {
    companion object {
        const val CHANNEL_ID = "commandcore_agent_channel"
        const val NOTIFICATION_ID = 1001
        const val ACTION_START = "app.commandcore.agent.START"
        const val ACTION_STOP = "app.commandcore.agent.STOP"
        const val EXTRA_DEVICE_ID = "device_id"
        const val EXTRA_DEVICE_TOKEN = "device_token"
        const val EXTRA_PRIVATE_SEED = "private_seed"
        const val EXTRA_PUBLIC_KEY = "public_key"
        const val EXTRA_WS_URL = "ws_url"
        const val EXTRA_CEILING = "ceiling"

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var lastStatus: String = "Stopped"
            private set
    }

    private var socketClient: AgentSocketClient? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            socketClient?.disconnect()
            socketClient = null
            isRunning = false
            lastStatus = "Stopped"
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("CommandCore Agent")
            .setContentText("Connected to CommandCore control plane")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
        startForeground(NOTIFICATION_ID, notification)

        val deviceId = intent?.getStringExtra(EXTRA_DEVICE_ID).orEmpty()
        val token = intent?.getStringExtra(EXTRA_DEVICE_TOKEN).orEmpty()
        val seed = intent?.getStringExtra(EXTRA_PRIVATE_SEED).orEmpty()
        val pub = intent?.getStringExtra(EXTRA_PUBLIC_KEY).orEmpty()
        val wsUrl = intent?.getStringExtra(EXTRA_WS_URL).orEmpty()
        val ceiling = intent?.getStringExtra(EXTRA_CEILING) ?: "STANDARD"

        if (deviceId.isNotBlank() && token.isNotBlank() && seed.isNotBlank() && wsUrl.isNotBlank()) {
            socketClient?.disconnect()
            val controller = AndroidDeviceController(applicationContext)
            val rootDir = if (ceiling == "FULL_CONTROL" && controller.isSharedStorageGranted()) {
                android.os.Environment.getExternalStorageDirectory()
            } else {
                File(filesDir, "sandbox")
            }
            val sandbox = SandboxFs(rootDir)
            val client = AgentSocketClient(
                identity = DeviceIdentity(
                    deviceId = deviceId,
                    deviceToken = token,
                    privateSeedB64 = seed,
                    publicKeyB64 = pub,
                    agentWsUrl = wsUrl,
                    localMaxProfile = ceiling,
                ),
                sandboxFs = sandbox,
                telemetry = AndroidTelemetry(applicationContext),
                controller = controller,
                onStatus = { status -> lastStatus = status },
            )
            socketClient = client
            isRunning = true
            lastStatus = "Connecting…"
            client.connect()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        isRunning = false
        lastStatus = "Stopped"
        socketClient?.disconnect()
        socketClient = null
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "CommandCore Agent",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm?.createNotificationChannel(channel)
        }
    }
}
