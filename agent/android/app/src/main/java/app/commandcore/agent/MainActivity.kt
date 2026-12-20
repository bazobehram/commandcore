package app.commandcore.agent

import android.os.Bundle
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = getSharedPreferences("commandcore_agent", MODE_PRIVATE)
        val publicKey = prefs.getString("public_key_b64", null) ?: run {
            val generated = ProtocolV1.generateKeyPair()
            prefs.edit()
                .putString("private_seed_b64", generated.privateSeedB64)
                .putString("public_key_b64", generated.publicKeyB64)
                .apply()
            generated.publicKeyB64
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 72, 48, 48)
        }

        val title = TextView(this).apply {
            text = "CommandCore Android Agent (Preview)"
            textSize = 20f
        }
        val subtitle = TextView(this).apply {
            text = buildString {
                appendLine("Protocol v${ProtocolV1.PROTOCOL_VERSION} · ${ProtocolV1.AGENT_IMPLEMENTATION}")
                appendLine("Permission ceiling: STANDARD (sandboxed filesystem + telemetry)")
                appendLine("Public key: ${publicKey.take(18)}…")
            }
            setPadding(0, 24, 0, 0)
        }

        root.addView(title)
        root.addView(subtitle)
        setContentView(root)
    }
}
