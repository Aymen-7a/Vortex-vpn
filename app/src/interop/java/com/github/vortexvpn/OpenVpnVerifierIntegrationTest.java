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
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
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

    private static void restore(String name, String oldValue) {
        if (oldValue == null) System.clearProperty(name);
        else System.setProperty(name, oldValue);
    }

    @Test public void proofRequiresCorrectTlsIdentityStatusAndBidirectionalTraffic() throws Exception {
        ProcessBuilder builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"),
                "-test.run=^TestOpenVPNVerifiedSocksRoute$", "-test.timeout=45s");
        builder.environment().clear();
        builder.environment().put("VORTEX_OPENVPN_SERVER", System.getenv("VORTEX_OPENVPN_SERVER"));
        builder.environment().put("VORTEX_TEST_VERIFIER", "1");
        VortexVpnService service = new VortexVpnService();
        String trust = "javax.net.ssl.trustStore";
        String prior = System.getProperty(trust), priorType = System.getProperty(trust + "Type");
        Path root = Files.createTempFile("vortex-public-test-ca", ".jks");
        Process peer = builder.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                     peer.getInputStream(), StandardCharsets.US_ASCII));
             OutputStream writer = peer.getOutputStream()) {
            String welcome = reader.readLine();
            assertTrue("Loopback peer started", welcome != null && welcome.startsWith("{"));
            JsonObject info = JsonParser.parseString(welcome).getAsJsonObject();
            int port = info.get("port").getAsInt();
            field("currentVerifierPort").setInt(service, port);
            field("verifierToken").set(service, info.get("token").getAsString());
            // Install only the public, per-run CA in this JVM. Keep the actual service
            // hostname/certificate check and restore JSSE defaults on every exit.
            KeyStore roots = KeyStore.getInstance("JKS");
            roots.load(null, null);
            roots.setCertificateEntry("loopback", CertificateFactory.getInstance("X.509").generateCertificate(
                    new ByteArrayInputStream(info.get("ca").getAsString().getBytes(StandardCharsets.US_ASCII))));
            try (OutputStream out = Files.newOutputStream(root)) {
                roots.store(out, new char[0]);
            }
            System.setProperty(trust, root.toAbsolutePath().toString());
            System.setProperty(trust + "Type", "JKS");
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
            assertTrue(peer.waitFor(5, TimeUnit.SECONDS));
            assertEquals(0, peer.exitValue());
        } finally {
            restore(trust, prior);
            restore(trust + "Type", priorType);
            Files.deleteIfExists(root);
            ((ScheduledExecutorService) field("probeTimeouts").get(service)).shutdownNow();
            peer.destroyForcibly();
        }
    }
}
