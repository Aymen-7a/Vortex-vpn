package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Full Java SOCKS5 + authenticated HTTPS probe over an actual private OpenVPN TUN. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class OpenVpnVerifierIntegrationTest {
    private static Field field(String name) throws ReflectiveOperationException {
        Field field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    @Test public void proofRequiresCorrectTlsIdentityStatusAndBidirectionalTraffic() throws Exception {
        ProcessBuilder builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"),
                "-test.run=^TestOpenVPNVerifiedSocksRoute$", "-test.timeout=45s");
        builder.environment().clear();
        builder.environment().put("VORTEX_OPENVPN_SERVER", System.getenv("VORTEX_OPENVPN_SERVER"));
        builder.environment().put("VORTEX_TEST_VERIFIER", "1");
        Process peer = builder.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                     peer.getInputStream(), StandardCharsets.US_ASCII));
             OutputStream writer = peer.getOutputStream()) {
            verifySession(reader, writer);
            assertTrue(peer.waitFor(5, TimeUnit.SECONDS));
            assertEquals(0, peer.exitValue());
        } finally {
            if (!peer.waitFor(5, TimeUnit.SECONDS)) peer.destroyForcibly();
        }
    }

    static void verifySession(BufferedReader reader, OutputStream writer) throws Exception {
        VortexVpnService service = new VortexVpnService();
        try {
            String welcome = reader.readLine();
            assertTrue("Loopback peer started", welcome != null && welcome.startsWith("{"));
            JsonObject info = JsonParser.parseString(welcome).getAsJsonObject();
            int port = info.get("port").getAsInt();
            field("currentVerifierPort").setInt(service, port);
            field("verifierToken").set(service, info.get("token").getAsString());
            // Each server generates its own CA. Keep its trust scoped to this
            // probe while the service still verifies the certificate and name.
            field("verifierTls").set(service, LoopbackTls.factory(
                    info.get("ca").getAsString().getBytes(StandardCharsets.US_ASCII)));
            assertFalse(service.probeViaLocalSocks5(port, "server.test", 443, "/generate_204", false, 5000));
            assertTrue("Verified 204 over OpenVPN", service.probeViaLocalSocks5(
                    port, "server.test", 443, "/generate_204", true, 12000));
            String event = reader.readLine();
            assertEquals("ovpn_event 1 CONNECTED", event);
            OpenVpnTunnelEngine state = new OpenVpnTunnelEngine();
            state.acceptEvent(event.split(" ")[2]);
            assertTrue(state.isSessionReady());
            writer.write("stats\n".getBytes(StandardCharsets.US_ASCII));
            writer.flush();
            String[] stats = reader.readLine().split(" ");
            assertEquals("stats_resp", stats[0]);
            assertEquals(5, stats.length);
            assertTrue(Long.parseLong(stats[3]) > 0 && Long.parseLong(stats[4]) > 0);
            assertEquals(stats[1], stats[3]);
            assertEquals(stats[2], stats[4]);
            assertFalse("200 is not a valid proof", service.probeViaLocalSocks5(
                    port, "server.test", 443, "/unexpected", true, 5000));
            assertFalse("TLS name mismatch", service.probeViaLocalSocks5(
                    port, "echo.test", 443, "/generate_204", true, 5000));
            writer.write("stop\n".getBytes(StandardCharsets.US_ASCII));
            writer.flush();
        } finally {
            ((ScheduledExecutorService) field("probeTimeouts").get(service)).shutdownNow();
        }
    }
}
