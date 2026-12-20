package app.commandcore.agent

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class ProtocolV1Test {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun loadVectors(): JSONObject {
        val candidates = listOf(
            File("../../packages/protocol/agent-protocol-v1-vectors.json"),
            File("../../../packages/protocol/agent-protocol-v1-vectors.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate packages/protocol/agent-protocol-v1-vectors.json")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    @Test
    fun ed25519MatchesCanonicalProtocolV1Vectors() {
        val vectors = loadVectors()
        val deviceId = vectors.getString("device_id")
        val keys = vectors.getJSONObject("keys")

        val oldPair = ProtocolV1.keyPairFromSeedB64(keys.getString("old_private_seed_b64"))
        assertEquals(keys.getString("old_public_key_b64"), oldPair.publicKeyB64)

        val newPair = ProtocolV1.keyPairFromSeedB64(keys.getString("new_private_seed_b64"))
        assertEquals(keys.getString("new_public_key_b64"), newPair.publicKeyB64)

        val auth = vectors.getJSONObject("auth")
        val authMsg = ProtocolV1.authMessage(deviceId, auth.getString("nonce"))
        assertEquals(auth.getString("message_utf8"), authMsg)
        val authSig = ProtocolV1.signB64(oldPair.privateSeedB64, authMsg)
        assertEquals(auth.getString("signature_b64"), authSig)
        assertTrue(ProtocolV1.verifyB64(oldPair.publicKeyB64, authSig, authMsg))

        val prepare = vectors.getJSONObject("key_rotation_prepare")
        val prepMsg = ProtocolV1.keyRotationPrepareMessage(
            deviceId,
            prepare.getString("nonce"),
            newPair.publicKeyB64,
        )
        assertEquals(prepare.getString("message_utf8"), prepMsg)
        assertEquals(prepare.getString("old_signature_b64"), ProtocolV1.signB64(oldPair.privateSeedB64, prepMsg))
        assertEquals(prepare.getString("new_signature_b64"), ProtocolV1.signB64(newPair.privateSeedB64, prepMsg))

        val confirm = vectors.getJSONObject("key_rotation_confirm")
        val confirmMsg = ProtocolV1.keyRotationConfirmMessage(deviceId, confirm.getString("rotation_id"))
        assertEquals(confirm.getString("message_utf8"), confirmMsg)
        assertEquals(confirm.getString("new_signature_b64"), ProtocolV1.signB64(newPair.privateSeedB64, confirmMsg))
    }

    @Test
    fun sandboxFsEnforcesRootBoundaryAndSupportsCrud() {
        val fs = SandboxFs(tempFolder.newFolder("sandbox"))
        val written = fs.write("notes/hello.txt", "android-sandbox-ok")
        assertEquals(18, written.getInt("bytes_written"))

        val read = fs.read("notes/hello.txt")
        assertEquals("android-sandbox-ok", read.getString("data"))

        val listed = fs.list("notes")
        assertEquals(1, listed.getJSONArray("entries").length())

        var escaped = false
        try {
            fs.read("../outside.txt")
        } catch (_: SecurityException) {
            escaped = true
        }
        assertTrue("Path traversal must throw SecurityException", escaped)
    }

    @Test
    fun agentSocketClientEnforcesCapabilitiesAndReadOnlyCeiling() {
        val kp = ProtocolV1.generateKeyPair()
        val fs = SandboxFs(tempFolder.newFolder("agent-sandbox"))
        val telemetry = object : DeviceTelemetryProvider {
            override fun systemInfo() = JSONObject().put("platform", "Android")
            override fun systemMetrics() = JSONObject().put("battery_percent", 85)
        }
        val client = AgentSocketClient(
            identity = DeviceIdentity(
                deviceId = "dev-android-1",
                deviceToken = "tok-1",
                privateSeedB64 = kp.privateSeedB64,
                publicKeyB64 = kp.publicKeyB64,
                agentWsUrl = "wss://commandcore.app/agent",
                localMaxProfile = "READ_ONLY",
            ),
            sandboxFs = fs,
            telemetry = telemetry,
        )

        val caps = client.capabilities()
        assertEquals("android-kotlin", caps.getString("agent_implementation"))
        assertTrue(caps.getBoolean("system"))
        assertTrue(caps.getBoolean("filesystem"))
        assertFalse(caps.getBoolean("shell"))
        assertFalse(caps.getBoolean("privileged_helper"))
        assertEquals("READ_ONLY", caps.getString("local_max_permission_profile"))

        val infoRes = client.executeJob(
            JSONObject()
                .put("execution_id", "exec-1")
                .put("tool", "system.info")
                .put("permission_profile", "READ_ONLY")
        )
        assertEquals("ok", infoRes.getString("status"))
        assertEquals("Android", infoRes.getJSONObject("result").getString("platform"))

        val writeDenied = client.executeJob(
            JSONObject()
                .put("execution_id", "exec-2")
                .put("tool", "fs.write")
                .put("permission_profile", "STANDARD")
                .put("arguments", JSONObject().put("path", "a.txt").put("data", "hi"))
        )
        assertEquals("error", writeDenied.getString("status"))
        assertTrue(writeDenied.getString("error").contains("permission_denied"))

        val shellDenied = client.executeJob(
            JSONObject()
                .put("execution_id", "exec-3")
                .put("tool", "shell.exec")
                .put("permission_profile", "FULL_CONTROL")
                .put("arguments", JSONObject().put("command", "id"))
        )
        assertEquals("error", shellDenied.getString("status"))
        assertTrue(shellDenied.getString("error").contains("permission_denied"))

        // FULL_CONTROL client advertises privileged_helper & screen control when enabled
        val fakeController = object : DeviceControlProvider {
            override fun isAccessibilityEnabled() = true
            override fun isSharedStorageGranted() = true
            override fun clipboardRead() = JSONObject().put("text", "hello")
            override fun clipboardWrite(text: String) = JSONObject().put("written", true)
            override fun listProcessesOrApps() = JSONObject().put("count", 1)
            override fun shellExec(command: String, cwd: String?, timeoutMs: Long) =
                JSONObject().put("exit_code", 0).put("stdout", "ok")
            override fun desktopStatus() = JSONObject().put("accessibility_connected", true)
            override fun mouseClick(x: Float, y: Float) = JSONObject().put("clicked", true)
            override fun keyboardType(text: String) = JSONObject().put("typed", true)
            override fun keyboardPress(key: String) = JSONObject().put("pressed", true)
        }
        val fullClient = AgentSocketClient(
            identity = DeviceIdentity(
                deviceId = "dev-android-full",
                deviceToken = "tok-2",
                privateSeedB64 = kp.privateSeedB64,
                publicKeyB64 = kp.publicKeyB64,
                agentWsUrl = "wss://commandcore.app/agent",
                localMaxProfile = "FULL_CONTROL",
            ),
            sandboxFs = fs,
            telemetry = telemetry,
            controller = fakeController,
        )
        val fullCaps = fullClient.capabilities()
        assertEquals("FULL_CONTROL", fullCaps.getString("local_max_permission_profile"))
        assertTrue(fullCaps.getBoolean("privileged_helper"))
        assertTrue(fullCaps.getBoolean("shell"))
        assertTrue(fullCaps.getBoolean("clipboard"))
        assertTrue(fullCaps.getBoolean("desktop"))
        assertTrue(fullCaps.getBoolean("shared_storage"))

        val clickOk = fullClient.executeJob(
            JSONObject()
                .put("execution_id", "exec-4")
                .put("tool", "mouse.click")
                .put("permission_profile", "FULL_CONTROL")
                .put("arguments", JSONObject().put("x", 100).put("y", 200))
        )
        assertEquals("ok", clickOk.getString("status"))
        assertTrue(clickOk.getJSONObject("result").getBoolean("clicked"))
    }

    @Test
    fun canonicalJsonMatchesSortedCompactPythonFormat() {
        val nested = JSONObject()
            .put("z", 1)
            .put("public_key_b64", "ab/cd+ef/gh==")
            .put("a", JSONObject().put("d", true).put("b", "ok/path"))
        val expected = """{"a":{"b":"ok/path","d":true},"public_key_b64":"ab/cd+ef/gh==","z":1}"""
        assertEquals(expected, ProtocolV1.canonicalJson(nested))
        assertFalse("Forward slashes must not be escaped", ProtocolV1.canonicalJson(nested).contains("\\/"))
        assertEquals(
            "commandcore-enroll-init-v1\n$expected",
            ProtocolV1.enrollInitMessage(ProtocolV1.canonicalJson(nested)),
        )
        assertEquals(
            "commandcore-enroll-claim-v1\nenr-1\npoll-1",
            ProtocolV1.enrollClaimMessage("enr-1", "poll-1"),
        )
    }

    @Test
    fun enrollmentClientNormalizesOriginAndBuildsWsUrl() {
        val ec = EnrollmentClient()
        assertEquals("https://commandcore.app", ec.normalizeOrigin(" https://commandcore.app/ "))
        assertEquals("wss://commandcore.app/agent", ec.toWebSocketUrl("https://commandcore.app"))
        assertEquals("ws://127.0.0.1:8787/agent", ec.toWebSocketUrl("http://127.0.0.1:8787"))
    }
}
