package app.commandcore.agent

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.net.InetSocketAddress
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
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/agent") { ex ->
            attempts.incrementAndGet()
            ex.sendResponseHeaders(handshakeCode, -1)
            ex.close()
            retry.countDown()
        }
        server.createContext("/api/agent/identity-status") { ex ->
            probes.incrementAndGet()
            authHeaders.add(ex.requestHeaders.getFirst("Authorization").orEmpty())
            if (statusCode == 302) {
                ex.responseHeaders.add("Location", "/redirected")
            }
            val bytes = statusBody.toByteArray(Charsets.UTF_8)
            ex.sendResponseHeaders(statusCode, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        val redirects = AtomicInteger()
        server.createContext("/redirected") { ex ->
            redirects.incrementAndGet()
            ex.sendResponseHeaders(500, -1)
            ex.close()
        }
        server.start()
        val kp = ProtocolV1.generateKeyPair()
        val client = AgentSocketClient(
            DeviceIdentity(
                "fixture-device", "fixture-credential", kp.privateSeedB64,
                kp.publicKeyB64, "ws://127.0.0.1:${server.address.port}/agent",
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
            server.stop(0)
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
