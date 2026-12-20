package app.commandcore.agent

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {
    private val prefs by lazy { getSharedPreferences("commandcore_agent", MODE_PRIVATE) }
    private val enrollmentClient by lazy { EnrollmentClient() }
    private val worker = Executors.newSingleThreadExecutor()
    private val polling = AtomicBoolean(false)

    private lateinit var statusView: TextView
    private lateinit var serverInput: EditText
    private lateinit var nameInput: EditText
    private lateinit var ceilingGroup: RadioGroup
    private lateinit var standardRadio: RadioButton
    private lateinit var readOnlyRadio: RadioButton
    private lateinit var enrollButton: Button
    private lateinit var openLinkButton: Button
    private lateinit var codeView: TextView
    private lateinit var startButton: Button
    private lateinit var stopButton: Button
    private lateinit var resetButton: Button

    @Volatile
    private var activeVerificationUri: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val keyPair = ensureKeyPair()
        val defaultName = "${Build.MANUFACTURER}-${Build.MODEL}".replace(" ", "-")

        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 64)
        }
        scroll.addView(root)

        val title = TextView(this).apply {
            text = "CommandCore Android Agent"
            textSize = 22f
        }
        val subtitle = TextView(this).apply {
            text = "Protocol v${ProtocolV1.PROTOCOL_VERSION} · ${ProtocolV1.AGENT_IMPLEMENTATION} · Key ${keyPair.publicKeyB64.take(14)}…"
            setPadding(0, 8, 0, 24)
        }
        statusView = TextView(this).apply {
            textSize = 15f
            setPadding(0, 8, 0, 24)
        }

        val serverLabel = TextView(this).apply { text = "Control plane URL" }
        serverInput = EditText(this).apply {
            setText(prefs.getString("server_origin", "https://commandcore.app"))
            setSingleLine()
        }

        val nameLabel = TextView(this).apply {
            text = "Device name"
            setPadding(0, 20, 0, 0)
        }
        nameInput = EditText(this).apply {
            setText(prefs.getString("display_name", defaultName))
            setSingleLine()
        }

        val ceilingLabel = TextView(this).apply {
            text = "Local permission ceiling"
            setPadding(0, 20, 0, 4)
        }
        standardRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = "STANDARD (telemetry + sandboxed files read/write)"
        }
        readOnlyRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = "READ_ONLY (telemetry + sandboxed files read)"
        }
        ceilingGroup = RadioGroup(this).apply {
            addView(standardRadio)
            addView(readOnlyRadio)
            if (prefs.getString("ceiling", "STANDARD") == "READ_ONLY") {
                check(readOnlyRadio.id)
            } else {
                check(standardRadio.id)
            }
        }

        enrollButton = Button(this).apply {
            text = "Enroll & Connect"
            setOnClickListener { beginEnrollment() }
        }
        codeView = TextView(this).apply {
            textSize = 20f
            setPadding(0, 20, 0, 8)
            visibility = View.GONE
        }
        openLinkButton = Button(this).apply {
            text = "Open Approval Link"
            visibility = View.GONE
            setOnClickListener {
                activeVerificationUri?.let { uri ->
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)))
                }
            }
        }

        startButton = Button(this).apply {
            text = "Start Agent Service"
            setOnClickListener { startAgentFromPrefs() }
        }
        stopButton = Button(this).apply {
            text = "Stop Agent Service"
            setOnClickListener { stopAgentService() }
        }
        resetButton = Button(this).apply {
            text = "Reset Local Identity"
            setOnClickListener { resetIdentity() }
        }

        root.addView(title)
        root.addView(subtitle)
        root.addView(statusView)
        root.addView(serverLabel)
        root.addView(serverInput)
        root.addView(nameLabel)
        root.addView(nameInput)
        root.addView(ceilingLabel)
        root.addView(ceilingGroup)
        root.addView(enrollButton)
        root.addView(codeView)
        root.addView(openLinkButton)
        root.addView(startButton)
        root.addView(stopButton)
        root.addView(resetButton)

        setContentView(scroll)
        refreshUiState()
    }

    override fun onDestroy() {
        polling.set(false)
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun ensureKeyPair(): ProtocolV1.KeyPair {
        val seed = prefs.getString("private_seed_b64", null)
        val pub = prefs.getString("public_key_b64", null)
        if (!seed.isNullOrBlank() && !pub.isNullOrBlank()) {
            return ProtocolV1.KeyPair(seed, pub)
        }
        return ProtocolV1.generateKeyPair().also { kp ->
            prefs.edit()
                .putString("private_seed_b64", kp.privateSeedB64)
                .putString("public_key_b64", kp.publicKeyB64)
                .apply()
        }
    }

    private fun selectedCeiling(): String =
        if (ceilingGroup.checkedRadioButtonId == readOnlyRadio.id) "READ_ONLY" else "STANDARD"

    private fun isEnrolled(): Boolean =
        !prefs.getString("device_id", null).isNullOrBlank() &&
            !prefs.getString("device_token", null).isNullOrBlank()

    private fun refreshUiState() {
        val enrolled = isEnrolled()
        if (enrolled) {
            val id = prefs.getString("device_id", "").orEmpty()
            val ceiling = prefs.getString("ceiling", "STANDARD").orEmpty()
            statusView.text = "Status: Enrolled ($ceiling)\nDevice ID: $id"
            enrollButton.visibility = View.GONE
            startButton.visibility = View.VISIBLE
            stopButton.visibility = View.VISIBLE
            resetButton.visibility = View.VISIBLE
        } else {
            statusView.text = "Status: Not enrolled yet. Enter your control plane URL and tap Enroll & Connect."
            enrollButton.visibility = View.VISIBLE
            startButton.visibility = View.GONE
            stopButton.visibility = View.GONE
            resetButton.visibility = View.GONE
        }
    }

    private fun beginEnrollment() {
        if (polling.get()) return
        val origin = serverInput.text.toString().trim()
        val displayName = nameInput.text.toString().trim().ifEmpty { "${Build.MANUFACTURER}-${Build.MODEL}" }
        val ceiling = selectedCeiling()
        val keyPair = ensureKeyPair()

        enrollButton.isEnabled = false
        statusView.text = "Starting enrollment with $origin…"

        worker.execute {
            try {
                val normalized = enrollmentClient.normalizeOrigin(origin)
                prefs.edit()
                    .putString("server_origin", normalized)
                    .putString("display_name", displayName)
                    .putString("ceiling", ceiling)
                    .apply()

                val arch = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
                val session = enrollmentClient.startEnrollment(
                    serverOrigin = normalized,
                    displayName = displayName,
                    hostname = displayName.replace(" ", "-"),
                    architecture = arch,
                    localCeiling = ceiling,
                    keyPair = keyPair,
                    capabilities = AgentSocketClient.defaultCapabilities(ceiling),
                )

                activeVerificationUri = session.verificationUri
                polling.set(true)

                runOnUiThread {
                    codeView.text = "Verification code: ${session.verificationCode}"
                    codeView.visibility = View.VISIBLE
                    openLinkButton.visibility = View.VISIBLE
                    statusView.text = "Waiting for browser approval… Tap Open Approval Link and confirm the code."
                }

                while (polling.get()) {
                    Thread.sleep(2500)
                    when (val res = enrollmentClient.pollEnrollment(normalized, session, keyPair)) {
                        is EnrollmentPollResult.Approved -> {
                            polling.set(false)
                            prefs.edit()
                                .putString("device_id", res.deviceId)
                                .putString("device_token", res.deviceToken)
                                .apply()
                            runOnUiThread {
                                codeView.visibility = View.GONE
                                openLinkButton.visibility = View.GONE
                                enrollButton.isEnabled = true
                                refreshUiState()
                                startAgentFromPrefs()
                            }
                            return@execute
                        }
                        is EnrollmentPollResult.Rejected -> {
                            polling.set(false)
                            runOnUiThread {
                                statusView.text = "Enrollment ${res.status}. You can try again."
                                codeView.visibility = View.GONE
                                openLinkButton.visibility = View.GONE
                                enrollButton.isEnabled = true
                            }
                            return@execute
                        }
                        is EnrollmentPollResult.Pending -> Unit
                    }
                }
            } catch (e: Exception) {
                polling.set(false)
                runOnUiThread {
                    statusView.text = "Enrollment error: ${e.message ?: "unknown"}"
                    enrollButton.isEnabled = true
                }
            }
        }
    }

    private fun startAgentFromPrefs() {
        val origin = prefs.getString("server_origin", "https://commandcore.app").orEmpty()
        val wsUrl = enrollmentClient.toWebSocketUrl(enrollmentClient.normalizeOrigin(origin))
        val intent = Intent(this, CommandCoreAgentService::class.java).apply {
            action = CommandCoreAgentService.ACTION_START
            putExtra(CommandCoreAgentService.EXTRA_DEVICE_ID, prefs.getString("device_id", ""))
            putExtra(CommandCoreAgentService.EXTRA_DEVICE_TOKEN, prefs.getString("device_token", ""))
            putExtra(CommandCoreAgentService.EXTRA_PRIVATE_SEED, prefs.getString("private_seed_b64", ""))
            putExtra(CommandCoreAgentService.EXTRA_PUBLIC_KEY, prefs.getString("public_key_b64", ""))
            putExtra(CommandCoreAgentService.EXTRA_WS_URL, wsUrl)
            putExtra(CommandCoreAgentService.EXTRA_CEILING, prefs.getString("ceiling", "STANDARD"))
        }
        ContextCompat.startForegroundService(this, intent)
        statusView.text = "Agent service started.\nConnected target: $wsUrl"
    }

    private fun stopAgentService() {
        val intent = Intent(this, CommandCoreAgentService::class.java).apply {
            action = CommandCoreAgentService.ACTION_STOP
        }
        startService(intent)
        statusView.text = "Agent service stopped."
    }

    private fun resetIdentity() {
        polling.set(false)
        stopAgentService()
        prefs.edit().clear().apply()
        ensureKeyPair()
        activeVerificationUri = null
        codeView.visibility = View.GONE
        openLinkButton.visibility = View.GONE
        enrollButton.isEnabled = true
        refreshUiState()
    }
}
