package app.commandcore.agent

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {
    private val prefs by lazy { getSharedPreferences("commandcore_agent", MODE_PRIVATE) }
    private val enrollmentClient by lazy { EnrollmentClient() }
    private val worker = Executors.newSingleThreadExecutor()
    private val polling = AtomicBoolean(false)

    private lateinit var statusBadge: TextView
    private lateinit var statusView: TextView
    private lateinit var serverInput: EditText
    private lateinit var nameInput: EditText
    private lateinit var ceilingGroup: RadioGroup
    private lateinit var fullControlRadio: RadioButton
    private lateinit var standardRadio: RadioButton
    private lateinit var readOnlyRadio: RadioButton
    private lateinit var storagePermButton: Button
    private lateinit var accessibilityPermButton: Button
    private val deviceController by lazy { AndroidDeviceController(applicationContext) }
    private lateinit var enrollButton: Button
    private lateinit var verificationCard: LinearLayout
    private lateinit var codeView: TextView
    private lateinit var copyCodeButton: Button
    private lateinit var copyLinkButton: Button
    private lateinit var openLinkButton: Button
    private lateinit var serviceActionsRow: LinearLayout
    private lateinit var startButton: Button
    private lateinit var stopButton: Button
    private lateinit var resetButton: Button

    @Volatile
    private var activeVerificationUri: String? = null

    @Volatile
    private var activeVerificationCode: String? = null

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun roundedBg(fillHex: String, strokeHex: String? = null, radiusDp: Int = 14): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(radiusDp).toFloat()
            setColor(Color.parseColor(fillHex))
            if (strokeHex != null) {
                setStroke(dp(1), Color.parseColor(strokeHex))
            }
        }

    private fun styledButton(label: String, fillHex: String, textHex: String, strokeHex: String? = null): Button =
        Button(this).apply {
            text = label
            isAllCaps = false
            setTextColor(Color.parseColor(textHex))
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            background = roundedBg(fillHex, strokeHex, radiusDp = 10)
            setPadding(dp(16), dp(12), dp(16), dp(12))
            minHeight = dp(44)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val keyPair = ensureKeyPair()
        val defaultName = "${Build.MANUFACTURER}-${Build.MODEL}".replace(" ", "-")

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1220"))
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(32))
        }
        scroll.addView(root)

        // Branded Header
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(18))
        }
        val logoBadge = ImageView(this).apply {
            setImageResource(R.drawable.ic_commandcore_logo)
            scaleType = ImageView.ScaleType.FIT_CENTER
            background = roundedBg("#0E1A2B", "#1E3A5F", radiusDp = 14)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            layoutParams = LinearLayout.LayoutParams(dp(52), dp(52)).apply {
                marginEnd = dp(14)
            }
        }
        val brandText = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val title = TextView(this).apply {
            text = "CommandCore Agent"
            textSize = 21f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#F1F5F9"))
        }
        val subtitle = TextView(this).apply {
            text = "Android · Protocol v${ProtocolV1.PROTOCOL_VERSION} · Key ${keyPair.publicKeyB64.take(12)}…"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, dp(2), 0, 0)
        }
        brandText.addView(title)
        brandText.addView(subtitle)
        header.addView(logoBadge)
        header.addView(brandText)
        root.addView(header)

        // Status Card
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg("#131F33", "#23334F", radiusDp = 14)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(16) }
        }
        statusBadge = TextView(this).apply {
            text = "READY TO ENROLL"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#00E5BE"))
            letterSpacing = 0.08f
        }
        statusView = TextView(this).apply {
            textSize = 14f
            setTextColor(Color.parseColor("#E2E8F0"))
            setPadding(0, dp(6), 0, 0)
        }
        statusCard.addView(statusBadge)
        statusCard.addView(statusView)
        root.addView(statusCard)

        // Verification Code Card (shown while awaiting approval)
        verificationCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg("#0F2933", "#00E5BE", radiusDp = 14)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(16) }
        }
        val verifyLabel = TextView(this).apply {
            text = "VERIFICATION CODE"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#00E5BE"))
            letterSpacing = 0.08f
        }
        codeView = TextView(this).apply {
            textSize = 26f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#FFFFFF"))
            setPadding(0, dp(6), 0, dp(12))
            setOnClickListener { copyVerificationCode() }
        }
        val verifyActions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        copyCodeButton = styledButton("Copy Code", "#00E5BE", "#082026").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            setOnClickListener { copyVerificationCode() }
        }
        copyLinkButton = styledButton("Copy Link", "#1E293B", "#F1F5F9", "#334155").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { copyVerificationLink() }
        }
        verifyActions.addView(copyCodeButton)
        verifyActions.addView(copyLinkButton)

        openLinkButton = styledButton("Open Approval Link in Browser", "#1E293B", "#00E5BE", "#2B4C59").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) }
            setOnClickListener {
                activeVerificationUri?.let { uri ->
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri)))
                }
            }
        }
        verificationCard.addView(verifyLabel)
        verificationCard.addView(codeView)
        verificationCard.addView(verifyActions)
        verificationCard.addView(openLinkButton)
        root.addView(verificationCard)

        // Configuration Card
        val configCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg("#131F33", "#23334F", radiusDp = 14)
            setPadding(dp(16), dp(16), dp(16), dp(16))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(16) }
        }
        fun fieldLabel(text: String, topMarginDp: Int = 0) = TextView(this).apply {
            this.text = text
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, dp(topMarginDp), 0, dp(6))
        }
        fun styledInput(initial: String) = EditText(this).apply {
            setText(initial)
            setSingleLine()
            setTextColor(Color.parseColor("#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            textSize = 14f
            background = roundedBg("#0B1220", "#2A3C5A", radiusDp = 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }

        serverInput = styledInput(prefs.getString("server_origin", "https://commandcore.app").orEmpty())
        nameInput = styledInput(prefs.getString("display_name", defaultName).orEmpty())

        fullControlRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = "FULL_CONTROL (shared storage + shell + clipboard + screen control)"
            setTextColor(Color.parseColor("#00E5BE"))
            textSize = 13f
        }
        standardRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = "STANDARD (telemetry + sandbox files + shell + clipboard)"
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 13f
        }
        readOnlyRadio = RadioButton(this).apply {
            id = View.generateViewId()
            text = "READ_ONLY (telemetry + read-only files)"
            setTextColor(Color.parseColor("#E2E8F0"))
            textSize = 13f
        }
        ceilingGroup = RadioGroup(this).apply {
            addView(fullControlRadio)
            addView(standardRadio)
            addView(readOnlyRadio)
            when (prefs.getString("ceiling", "STANDARD")) {
                "READ_ONLY" -> check(readOnlyRadio.id)
                "FULL_CONTROL" -> check(fullControlRadio.id)
                else -> check(standardRadio.id)
            }
            setOnCheckedChangeListener { _, _ ->
                prefs.edit().putString("ceiling", selectedCeiling()).apply()
                if (isEnrolled()) {
                    startAgentFromPrefs()
                }
            }
        }

        val permButtonsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(10), 0, 0)
        }
        storagePermButton = styledButton("Storage Access", "#1E293B", "#F1F5F9", "#334155").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            setOnClickListener { requestSharedStoragePermission() }
        }
        accessibilityPermButton = styledButton("Screen Control", "#1E293B", "#F1F5F9", "#334155").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        }
        permButtonsRow.addView(storagePermButton)
        permButtonsRow.addView(accessibilityPermButton)

        configCard.addView(fieldLabel("Control plane URL"))
        configCard.addView(serverInput)
        configCard.addView(fieldLabel("Device name", topMarginDp = 14))
        configCard.addView(nameInput)
        configCard.addView(fieldLabel("Local permission ceiling", topMarginDp = 14))
        configCard.addView(ceilingGroup)
        configCard.addView(fieldLabel("Optional Full Control permissions", topMarginDp = 12))
        configCard.addView(permButtonsRow)
        root.addView(configCard)

        // Primary Actions
        enrollButton = styledButton("Enroll & Connect", "#00E5BE", "#082026").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(10) }
            setOnClickListener { beginEnrollment() }
        }
        root.addView(enrollButton)

        serviceActionsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(10) }
        }
        startButton = styledButton("Start Service", "#00E5BE", "#082026").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            setOnClickListener { startAgentFromPrefs() }
        }
        stopButton = styledButton("Stop Service", "#1E293B", "#F1F5F9", "#334155").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { stopAgentService() }
        }
        serviceActionsRow.addView(startButton)
        serviceActionsRow.addView(stopButton)
        root.addView(serviceActionsRow)

        resetButton = styledButton("Reset Local Identity", "#2A161C", "#FCA5A5", "#7F1D1D").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
            setOnClickListener { resetIdentity() }
        }
        root.addView(resetButton)

        setContentView(scroll)
        refreshUiState()
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionButtons()
        refreshUiState()
    }

    override fun onDestroy() {
        polling.set(false)
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun refreshPermissionButtons() {
        val storageOk = deviceController.isSharedStorageGranted()
        val a11yOk = deviceController.isAccessibilityEnabled()
        storagePermButton.text = if (storageOk) "Storage: Granted ✓" else "Grant Storage"
        accessibilityPermButton.text = if (a11yOk) "Screen: Enabled ✓" else "Enable Screen Control"
    }

    private fun requestSharedStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE,
                ),
                101,
            )
        }
    }

    private fun copyVerificationCode() {
        val code = activeVerificationCode?.trim().orEmpty()
        if (code.isEmpty()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("CommandCore Verification Code", code))
        Toast.makeText(this, "Verification code copied: $code", Toast.LENGTH_SHORT).show()
    }

    private fun copyVerificationLink() {
        val uri = activeVerificationUri?.trim().orEmpty()
        if (uri.isEmpty()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("CommandCore Approval Link", uri))
        Toast.makeText(this, "Approval link copied to clipboard", Toast.LENGTH_SHORT).show()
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

    private fun selectedCeiling(): String = when (ceilingGroup.checkedRadioButtonId) {
        readOnlyRadio.id -> "READ_ONLY"
        fullControlRadio.id -> "FULL_CONTROL"
        else -> "STANDARD"
    }

    private fun isEnrolled(): Boolean =
        !prefs.getString("device_id", null).isNullOrBlank() &&
            !prefs.getString("device_token", null).isNullOrBlank()

    private fun refreshUiState() {
        val enrolled = isEnrolled()
        if (enrolled) {
            val id = prefs.getString("device_id", "").orEmpty()
            val ceiling = prefs.getString("ceiling", "STANDARD").orEmpty()
            val running = CommandCoreAgentService.isRunning
            if (running) {
                statusBadge.text = "RUNNING · ${CommandCoreAgentService.lastStatus.uppercase()} · $ceiling"
                statusBadge.setTextColor(Color.parseColor("#00E5BE"))
                startButton.visibility = View.GONE
                stopButton.visibility = View.VISIBLE
            } else {
                statusBadge.text = "STOPPED · $ceiling"
                statusBadge.setTextColor(Color.parseColor("#94A3B8"))
                startButton.visibility = View.VISIBLE
                stopButton.visibility = View.GONE
            }
            statusView.text = "Device ID: $id\nLive status: ${CommandCoreAgentService.lastStatus}"
            enrollButton.visibility = View.GONE
            serviceActionsRow.visibility = View.VISIBLE
            resetButton.visibility = View.VISIBLE
        } else {
            statusBadge.text = "NOT ENROLLED"
            statusBadge.setTextColor(Color.parseColor("#94A3B8"))
            statusView.text = "Enter your control plane URL and tap Enroll & Connect."
            enrollButton.visibility = View.VISIBLE
            serviceActionsRow.visibility = View.GONE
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
        statusBadge.text = "CONNECTING"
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
                val enrollCeiling = if (ceiling == "READ_ONLY") "READ_ONLY" else "STANDARD"
                val session = enrollmentClient.startEnrollment(
                    serverOrigin = normalized,
                    displayName = displayName,
                    hostname = displayName.replace(" ", "-"),
                    architecture = arch,
                    localCeiling = enrollCeiling,
                    keyPair = keyPair,
                    capabilities = AgentSocketClient.defaultCapabilities(
                        localMaxProfile = ceiling,
                        accessibilityEnabled = deviceController.isAccessibilityEnabled(),
                        sharedStorageEnabled = deviceController.isSharedStorageGranted(),
                    ),
                )

                activeVerificationUri = session.verificationUri
                activeVerificationCode = session.verificationCode
                polling.set(true)

                runOnUiThread {
                    codeView.text = session.verificationCode
                    verificationCard.visibility = View.VISIBLE
                    statusBadge.text = "AWAITING APPROVAL"
                    statusView.text = "Copy the code or tap Open Approval Link to approve this device in Workspace."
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
                                verificationCard.visibility = View.GONE
                                enrollButton.isEnabled = true
                                refreshUiState()
                                startAgentFromPrefs()
                            }
                            return@execute
                        }
                        is EnrollmentPollResult.Rejected -> {
                            polling.set(false)
                            runOnUiThread {
                                statusBadge.text = "ENROLLMENT ${res.status.uppercase()}"
                                statusView.text = "Enrollment ${res.status}. You can try again."
                                verificationCard.visibility = View.GONE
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
                    statusBadge.text = "ERROR"
                    statusBadge.setTextColor(Color.parseColor("#FCA5A5"))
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
        startButton.visibility = View.GONE
        stopButton.visibility = View.VISIBLE
        statusBadge.text = "CONNECTED · FOREGROUND SERVICE"
        statusBadge.setTextColor(Color.parseColor("#00E5BE"))
        statusView.text = "Target: $wsUrl\nDevice ID: ${prefs.getString("device_id", "")}"
    }

    private fun stopAgentService() {
        val intent = Intent(this, CommandCoreAgentService::class.java).apply {
            action = CommandCoreAgentService.ACTION_STOP
        }
        startService(intent)
        startButton.visibility = View.VISIBLE
        stopButton.visibility = View.GONE
        statusBadge.text = "STOPPED"
        statusBadge.setTextColor(Color.parseColor("#94A3B8"))
        statusView.text = "Agent service stopped."
    }

    private fun resetIdentity() {
        polling.set(false)
        stopAgentService()
        prefs.edit().clear().apply()
        ensureKeyPair()
        verificationCard.visibility = View.GONE
        activeVerificationCode = null
        activeVerificationUri = null
        refreshUiState()
    }
}
