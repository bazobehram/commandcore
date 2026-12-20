package app.commandcore.agent

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class DeviceIdentity(
    val deviceId: String,
    val deviceToken: String,
    val privateSeedB64: String,
    val publicKeyB64: String,
    val agentWsUrl: String,
    val localMaxProfile: String = "STANDARD",
)

interface DeviceTelemetryProvider {
    fun systemInfo(): JSONObject
    fun systemMetrics(): JSONObject
}

/**
 * Outbound Agent Protocol v1 WebSocket client for Android.
 * Enforces local ceiling (`READ_ONLY` or `STANDARD`), authenticates via
 * Ed25519 challenge-response, and executes only advertised Android capabilities.
 */
class AgentSocketClient(
    private val identity: DeviceIdentity,
    private val sandboxFs: SandboxFs,
    private val telemetry: DeviceTelemetryProvider,
    private val onStatus: (String) -> Unit = {},
) {
    private val client = OkHttpClient.Builder()
        .pingInterval(25, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private val running = AtomicBoolean(false)
    private val shouldReconnect = AtomicBoolean(false)
    private val reconnectAttempt = AtomicInteger(0)
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    @Volatile
    private var heartbeatTask: ScheduledFuture<*>? = null
    @Volatile
    private var socket: WebSocket? = null

    fun capabilities(): JSONObject = defaultCapabilities(identity.localMaxProfile)

    companion object {
        fun defaultCapabilities(localMaxProfile: String = "STANDARD"): JSONObject {
            val ceiling = if (localMaxProfile == "READ_ONLY") "READ_ONLY" else "STANDARD"
            return JSONObject()
                .put("agent_implementation", ProtocolV1.AGENT_IMPLEMENTATION)
                .put("filesystem", true)
                .put("shell", false)
                .put("process", false)
                .put("system", true)
                .put("transfer", false)
                .put("git", false)
                .put("docker", false)
                .put("services", false)
                .put("packages", false)
                .put("system_power", false)
                .put("desktop", false)
                .put("screen", false)
                .put("keyboard", false)
                .put("mouse", false)
                .put("clipboard", false)
                .put("privileged_helper", false)
                .put("agent_update", false)
                .put("configured_max_permission_profile", ceiling)
                .put("local_max_permission_profile", ceiling)
                .put("remote_jobs_enabled", true)
        }
    }

    fun connect() {
        shouldReconnect.set(true)
        openSocket()
    }

    private fun openSocket() {
        if (!shouldReconnect.get() || !running.compareAndSet(false, true)) return
        onStatus("Connecting…")
        val request = Request.Builder()
            .url(identity.agentWsUrl)
            .header("Authorization", "Device ${identity.deviceId}:${identity.deviceToken}")
            .build()

        socket = client.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    onStatus("Authenticating…")
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    handleMessage(webSocket, text)
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    stopHeartbeat()
                    running.set(false)
                    onStatus("Disconnected ($code)")
                    if (code != 4403 && shouldReconnect.get()) {
                        scheduleReconnect()
                    }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    stopHeartbeat()
                    running.set(false)
                    onStatus("Connection error: ${t.message ?: "unreachable"}")
                    if (shouldReconnect.get()) {
                        scheduleReconnect()
                    }
                }
            }
        )
    }

    private fun startHeartbeat(webSocket: WebSocket) {
        stopHeartbeat()
        heartbeatTask = scheduler.scheduleAtFixedRate({
            try {
                val hb = JSONObject()
                    .put("type", "heartbeat")
                    .put("capabilities", capabilities())
                webSocket.send(hb.toString())
            } catch (_: Exception) {
                // Socket close/failure callback will trigger reconnect.
            }
        }, 20, 20, TimeUnit.SECONDS)
    }

    private fun stopHeartbeat() {
        heartbeatTask?.cancel(false)
        heartbeatTask = null
    }

    private fun scheduleReconnect() {
        val attempt = reconnectAttempt.incrementAndGet().coerceAtMost(5)
        val delaySec = (1L shl attempt).coerceAtMost(30L)
        onStatus("Reconnecting in ${delaySec}s…")
        try {
            scheduler.schedule({ openSocket() }, delaySec, TimeUnit.SECONDS)
        } catch (_: Exception) {
            // Executor shut down.
        }
    }

    fun disconnect() {
        shouldReconnect.set(false)
        stopHeartbeat()
        running.set(false)
        socket?.close(1000, "user_disconnect")
        socket = null
        onStatus("Disconnected")
    }

    internal fun handleMessage(webSocket: WebSocket, text: String) {
        val msg = try {
            JSONObject(text)
        } catch (_: Exception) {
            return
        }
        when (msg.optString("type")) {
            "challenge" -> {
                val nonce = msg.optString("nonce")
                val authMsg = ProtocolV1.authMessage(identity.deviceId, nonce)
                val sig = ProtocolV1.signB64(identity.privateSeedB64, authMsg)
                val hello = JSONObject()
                    .put("type", "hello")
                    .put("device_id", identity.deviceId)
                    .put("protocol_version", ProtocolV1.PROTOCOL_VERSION)
                    .put("agent_version", ProtocolV1.AGENT_VERSION)
                    .put("signature", sig)
                    .put("capabilities", capabilities())
                webSocket.send(hello.toString())
            }

            "hello.ack" -> {
                reconnectAttempt.set(0)
                startHeartbeat(webSocket)
                onStatus("Connected (Online)")
            }

            "revoked" -> {
                shouldReconnect.set(false)
                onStatus("Device revoked by control plane")
                disconnect()
            }

            "job.request" -> {
                val response = executeJob(msg)
                webSocket.send(response.toString())
            }
        }
    }

    internal fun executeJob(request: JSONObject): JSONObject {
        val executionId = request.optString("execution_id")
        val tool = request.optString("tool")
        val profile = request.optString("permission_profile", "READ_ONLY")
        val args = request.optJSONObject("arguments") ?: JSONObject()

        return try {
            val allowWrite = identity.localMaxProfile != "READ_ONLY" &&
                (profile == "STANDARD" || profile == "FULL_CONTROL")

            val result: JSONObject = when (tool) {
                "system.info" -> telemetry.systemInfo()
                "system.metrics" -> telemetry.systemMetrics()
                "fs.list" -> sandboxFs.list(args.optString("path", "."))
                "fs.read" -> sandboxFs.read(args.optString("path", ""))
                "fs.write" -> {
                    if (!allowWrite) {
                        return jobError(executionId, "permission_denied", "fs.write requires STANDARD permission")
                    }
                    sandboxFs.write(args.optString("path", ""), args.optString("data", ""))
                }
                else -> return jobError(
                    executionId,
                    "unsupported_capability",
                    "Tool '$tool' is not supported by the Android agent"
                )
            }
            JSONObject()
                .put("type", "job.result")
                .put("execution_id", executionId)
                .put("status", "ok")
                .put("result", result)
        } catch (e: SecurityException) {
            jobError(executionId, "permission_denied", e.message ?: "Access denied")
        } catch (e: Exception) {
            jobError(executionId, "execution_error", e.message ?: "Android tool execution failed")
        }
    }

    private fun jobError(executionId: String, code: String, message: String): JSONObject =
        JSONObject()
            .put("type", "job.result")
            .put("execution_id", executionId)
            .put("status", "error")
            .put("error", "$code: $message")
}
