package app.commandcore.agent

import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class RevokedIdentityTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun handshakeScenario(
        handshakeCode: Int,
        statusCode: Int,
        statusBody: String,
        expectRevoked: Boolean,
        expectProbe: Boolean = true,
    ) {
        val attempts = AtomicInteger()
        val probes = AtomicInteger()
        val authHeaders = CopyOnWriteArrayList<String>()
        val statuses = CopyOnWriteArrayList<String>()
        val decided = CountDownLatch(1)
        val retry = CountDownLatch(2)
        val redirects = AtomicInteger()
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                return when (request.path) {
                    "/agent" -> {
                        attempts.incrementAndGet()
                        retry.countDown()
                        MockResponse().setResponseCode(handshakeCode)
                    }
                    "/api/agent/identity-status" -> {
                        probes.incrementAndGet()
                        authHeaders.add(request.getHeader("Authorization").orEmpty())
                        val response = MockResponse().setResponseCode(statusCode).setBody(statusBody)
                        if (statusCode == 302) response.setHeader("Location", "/redirected")
                        response
                    }
                    "/redirected" -> {
                        redirects.incrementAndGet()
                        MockResponse().setResponseCode(500)
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        val kp = ProtocolV1.generateKeyPair()
        val client = AgentSocketClient(
            DeviceIdentity(
                "fixture-device", "fixture-credential", kp.privateSeedB64,
                kp.publicKeyB64, "ws://127.0.0.1:${server.port}/agent",
            ),
            SandboxFs(tempFolder.newFolder()),
            object : DeviceTelemetryProvider {
                override fun systemInfo() = JSONObject()
                override fun systemMetrics() = JSONObject()
            },
            onStatus = { status ->
                statuses.add(status)
                if (status == "Device revoked by control plane" || status.startsWith("Reconnecting")) {
                    decided.countDown()
                }
            },
        )
        try {
            client.connect()
            assertTrue("Agent did not decide after handshake denial", decided.await(8, TimeUnit.SECONDS))
            if (expectRevoked) {
                assertTrue(statuses.contains("Device revoked by control plane"))
                assertFalse("Revoked identity retried", retry.await(3, TimeUnit.SECONDS))
                assertEquals(1, attempts.get())
            } else {
                assertFalse(statuses.contains("Device revoked by control plane"))
                assertTrue("Temporary or unconfirmed failure did not retry", retry.await(6, TimeUnit.SECONDS))
            }
            assertEquals(expectProbe, probes.get() > 0)
            assertTrue(authHeaders.all { it == "Device fixture-device:fixture-credential" })
            assertEquals("Identity-status redirects must never be followed", 0, redirects.get())
        } finally {
            client.disconnect()
            server.shutdown()
        }
    }

    @Test fun revokedCredentialStopsAfterPreUpgrade403() =
        handshakeScenario(403, 200, """{"status":"revoked","device_id":"fixture-device"}""", true)

    @Test fun wrongDeviceIdDoesNotDeclareRevocation() =
        handshakeScenario(403, 200, """{"status":"revoked","device_id":"other-device"}""", false)

    @Test fun unauthorizedStatusDoesNotDeclareRevocation() =
        handshakeScenario(403, 401, """{"status":"revoked","device_id":"fixture-device"}""", false)

    @Test fun temporaryGatewayFailureStillRetries() =
        handshakeScenario(503, 500, "", false, expectProbe = false)

    @Test fun identityStatusRedirectDoesNotDeclareRevocation() =
        handshakeScenario(403, 302, """{"status":"revoked","device_id":"fixture-device"}""", false)

    @Test fun activeIdentityStillRetries() =
        handshakeScenario(403, 200, """{"status":"active","device_id":"fixture-device"}""", false)
}
