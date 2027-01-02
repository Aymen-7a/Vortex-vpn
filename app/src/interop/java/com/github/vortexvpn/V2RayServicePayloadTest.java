package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.HeartbeatChecks;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.RelayNoticeFilter;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.*;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.ConscryptMode;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Exercise the real service configuration and actual Xray endpoints on loopback. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class V2RayServicePayloadTest {
    private static final String CUSTOM = "GET /prelude [protocol][crlf]Host: outer.test[crlf]"
            + "Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]"
            + "[split]GET /never-on-the-wire [protocol][crlf*2]";

    @Test public void customTextSurvivesServiceRouting() throws Exception {
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "tcp"}) {
            exercise("vless", transport, true, true, CUSTOM, false);
            exercise("vmess", transport, false, false, CUSTOM, false);
        }
    }

    @Test public void downloadHasItsOwnPayloadAndNativeSession() throws Exception {
        for (boolean tls : new boolean[]{true, false}) {
            exercise("trojan", "splithttp", tls, false, CUSTOM, true);
            exercise("vless", "xhttp", tls, true, CUSTOM, true);
        }
    }

    @Test public void literalEndpointsDoNotRequireSpecialMacros() throws Exception {
        String header = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf]"
                + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "tcp"}) {
            exercise("vless", transport, true, false, header, false, false);
            exercise("trojan", transport, false, true, header, false, false);
        }
    }

    // The desktop Conscrypt shim drops SSLParameters ALPN under Robolectric.
    // Run these with JSSE so the Go peer can enforce both SNI and HTTP/1.1.
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void twoStagesCarryRealTrafficWithOrWithoutOuterTls() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: outer.test[crlf*2]" + CUSTOM;
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc"}) {
            for (boolean listenerTls : new boolean[]{false, true}) {
                for (String response : new String[]{"staged-409", "staged-200"}) {
                    exercise("vless", transport, false, true, text, false, false, listenerTls, response);
                }
            }
        }
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void samePathChunkedNotFoundThenUpgradeStillRequiresVerifiedTraffic() throws Exception {
        String text = "GET /prelude HTTP/1.1[crlf]Host: inner.test[crlf*2]"
                + CUSTOM.replace("outer.test", "inner.test");
        for (String transport : new String[]{"ws", "httpupgrade", "grpc", "xhttp", "splithttp"}) {
            for (boolean listenerTls : new boolean[]{false, true}) {
                exercise("vless", transport, true, true, text, transport.equals("splithttp"),
                        false, listenerTls, "chunked-not-found", "success");
            }
        }
        // TCP uses the native encrypted echo exchange, not the HTTP startup verifier.
        exercise("vless", "tcp", true, true, text, false, false, false, "chunked-not-found");
        exercise("vmess", "ws", false, true, text, false, false, false, "chunked-not-found", "no-stats");
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void multiPortReplyMustNotEnterXrayTransport() throws Exception {
        for (String transport : new String[]{"ws", "httpupgrade", "grpc", "xhttp"}) {
            exercise("trojan", transport, true, true, CUSTOM, false, false, true, "multi-port", "success");
        }
        // Xray's own HTTP upgrade must survive the outer acknowledgement.
        exercise("vless", "ws", false, true, CUSTOM, false, false, false, "multi-port", "success");
        exercise("vless", "tcp", true, true, CUSTOM, false, false, false, "multi-port");
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void independentResourcesStillRequireNativeTrafficAndAuthenticatedHttps() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: [proxy_host][crlf*2]"
                + CUSTOM.replace("outer.test", "[proxy_host]");
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "splithttp"}) {
            for (boolean listenerTls : new boolean[]{true, false}) {
                exercise("vless", transport, true, true, text, transport.equals("splithttp"),
                        false, listenerTls, "separate-resources", "success");
            }
        }
        for (String proof : new String[]{"unexpected", "mismatch", "no-stats"}) {
            exercise("vless", "ws", false, true, text, false, false, true, "separate-resources", proof);
        }
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void independentStaticPageRequiresNativeTrafficAndAuthenticatedHttps() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: [proxy_host][crlf*2]"
                + CUSTOM.replace("outer.test", "[proxy_host]");
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "splithttp"}) {
            for (boolean listenerTls : new boolean[]{true, false}) {
                exercise("vless", transport, true, true, text, transport.equals("splithttp"),
                        false, listenerTls, "resource-page", "success");
            }
        }
        for (String proof : new String[]{"unexpected", "mismatch", "no-stats"}) {
            exercise("vless", "ws", false, true, text, false, false, true, "resource-page", proof);
        }
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void independentAuthorityPreservesNativeTlsAndTrafficVerification() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: info.test[crlf*2]"
                + CUSTOM.replace("outer.test", "[proxy_host]");
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "splithttp"}) {
            for (boolean listenerTls : new boolean[]{true, false}) {
                for (String response : new String[]{"directory-page", "directory-redirect"}) {
                    exercise("vless", transport, true, true, text, transport.equals("splithttp"),
                            false, listenerTls, response, "success");
                }
            }
        }
        for (String proof : new String[]{"unexpected", "mismatch", "no-stats"}) {
            exercise("vless", "ws", false, true, text, false, false, true, "directory-page", proof);
        }
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void listenerAndNativeServerUseSeparateVerifiedTlsSessions() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: [sni][crlf*2]" + CUSTOM;
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc", "splithttp"}) {
            exercise("vmess", transport, true, true, text, transport.equals("splithttp"),
                    false, true, "staged-409");
        }
        exercise("trojan", "xhttp", false, true, text, true, false, true, "staged-200");
    }

    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void verificationUsesRealSocksHttpsAndXrayCounters() throws Exception {
        String text = "GET /first HTTP/1.1[crlf]Host: outer.test[crlf*2]" + CUSTOM;
        for (String check : new String[]{"success", "unexpected", "mismatch", "no-stats", "fallback"}) {
            exercise("vless", "ws", true, true, text, false, false, true, "staged-409", check);
        }
        exercise("trojan", "xhttp", false, true, text, true, false, true, "staged-200", "success");
    }

    static void exercise(String protocol, String network, boolean tls, boolean proxy,
                         String text, boolean separate) throws Exception {
        exercise(protocol, network, tls, proxy, text, separate, true);
    }

    static void exercise(String protocol, String network, boolean tls, boolean proxy,
                         String text, boolean separate, boolean dynamic) throws Exception {
        exercise(protocol, network, tls, proxy, text, separate, dynamic, false, "accept");
    }

    static void exercise(String protocol, String network, boolean tls, boolean proxy, String text,
                         boolean separate, boolean dynamic, boolean listenerTls, String outer) throws Exception {
        exercise(protocol, network, tls, proxy, text, separate, dynamic, listenerTls, outer, "");
    }

    private static void exercise(String protocol, String network, boolean tls, boolean proxy, String text,
                                 boolean separate, boolean dynamic, boolean listenerTls,
                                 String outer, String proof) throws Exception {
        String executable = System.getenv("VORTEX_XRAY_PEER");
        assertNotNull(executable);
        ProcessBuilder builder = new ProcessBuilder(executable);
        builder.environment().clear();
        if (listenerTls) builder.environment().put("VORTEX_TEST_PROXY_TLS", "1");
        Process peer = builder.start();
        VortexVpnService service = new VortexVpnService() {
            @Override public void protectSocket(java.net.Socket socket) { /* loopback */ }
        };
        try (BufferedReader response = new BufferedReader(new InputStreamReader(
                peer.getInputStream(), StandardCharsets.UTF_8))) {
            String[] ports = response.readLine().split(" ");
            int port = proxy && !separate ? 443 : Integer.parseInt(ports[0]);
            String server = proxy ? (dynamic ? "[sni_host]" : "inner.test") : "127.0.0.1";
            Outbound<Object> ob = new Outbound<>();
            ob.protocol = protocol;
            Gson gson = new Gson();
            String endpoint = "{'address':'" + server + "','port':" + port + "}";
            ob.settings = switch (protocol) {
                case "vless" -> gson.fromJson("{'vnext':[" + endpoint + "]}", VlessSettings.class);
                case "vmess" -> gson.fromJson("{'vnext':[" + endpoint + "]}", VmessSettings.class);
                case "trojan" -> gson.fromJson("{'servers':[" + endpoint + "]}", TrojanSettings.class);
                default -> throw new AssertionError(protocol);
            };
            VortexTunnelSettings vt = new VortexTunnelSettings();
            ob.vortexTunnel = vt;
            vt.usePayload = true;
            vt.customPayload = text;
            if (network.equals("tcp") || network.equals("raw")) vt.payloadMode = V2RayPayload.TEMPLATE_FORMAT;
            vt.useProxy = proxy;
            vt.proxyEnabled = proxy;
            vt.remoteProxy = proxy ? (dynamic ? "[rotate=127.0.0.1;localhost]:" : "127.0.0.1:") + ports[0] : "";
            if (proxy && separate) vt.remoteProxy = "127.0.0.1:[port]";
            vt.sni = dynamic ? "[rotate=inner.test;unused.invalid]" : "inner.test";
            if (listenerTls) {
                vt.useTls = true;
                vt.sni = "outer.test";
                vt.tlsVersion = tls ? "TLSv1.2" : "TLSv1.3";
            }
            String authority = dynamic ? "[sni]" : "inner.test";
            vt.allowInsecure = false;
            StreamSettings stream = new StreamSettings();
            ob.streamSettings = stream;
            stream.network = network;
            stream.security = tls ? "tls" : "none";
            if (tls) {
                stream.tlsSettings = new TLSSettings();
                stream.tlsSettings.allowInsecure = false;
                if (listenerTls) stream.tlsSettings.serverName = "inner.test";
            }
            switch (network) {
                case "ws", "websocket" -> {
                    stream.wsSettings = new WsSettings();
                    stream.wsSettings.host = authority;
                    stream.wsSettings.path = "/inner";
                }
                case "httpupgrade" -> {
                    stream.httpupgradeSettings = new HttpUpgradeSettings();
                    stream.httpupgradeSettings.host = authority;
                    stream.httpupgradeSettings.path = "/inner";
                }
                case "xhttp", "splithttp" -> {
                    stream.xHttpSettings = new XHttpSettings();
                    stream.xHttpSettings.host = authority;
                    stream.xHttpSettings.path = "/inner";
                    stream.xHttpSettings.mode = "packet-up";
                    if (tls) stream.tlsSettings.alpn = new String[]{"h2"};
                    if (separate) {
                        JsonObject down = new JsonObject();
                        down.addProperty("address", "127.0.0.1");
                        down.addProperty("port", Integer.parseInt(ports[1]));
                        down.addProperty("security", stream.security);
                        if (tls) {
                            JsonObject security = gson.toJsonTree(stream.tlsSettings).getAsJsonObject();
                            security.addProperty("serverName", "inner.test");
                            down.add("tlsSettings", security);
                        }
                        JsonObject http = new JsonObject();
                        http.addProperty("host", "inner.test");
                        http.addProperty("path", "/inner");
                        down.add("xhttpSettings", http);
                        stream.xHttpSettings.downloadSettings = down;
                    }
                }
                case "grpc" -> {
                    stream.grpcSettings = new GRPCSettings();
                    stream.grpcSettings.serviceName = "Tunnel";
                    stream.grpcSettings.authority = authority;
                }
            }

            var configure = VortexVpnService.class.getDeclaredMethod("configureOutboundWithTunnelOrResolve",
                    Outbound.class, String.class, XrayDNS.class, boolean.class);
            configure.setAccessible(true);
            configure.invoke(service, ob, protocol, null, !proof.isEmpty());
            var active = VortexVpnService.class.getDeclaredField("activeTunnelEngines");
            active.setAccessible(true);
            List<?> relays = (List<?>) active.get(service);
            assertEquals(separate ? 2 : 1, relays.size());
            if (listenerTls) {
                for (Object relay : relays) {
                    LoopbackTls.trust((LocalTunnelEngine) relay, java.util.Base64.getDecoder().decode(ports[2]));
                }
            }
            var target = VortexVpnService.extractEndpointFromOutbound(ob, protocol);
            assertNotNull(target);
            assertEquals("127.0.0.1", target.first);
            assertNotEquals(Integer.parseInt(ports[0]), (int) target.second);
            assertNull(ob.vortexTunnel);
            assertEquals(text, vt.customPayload);
            assertEquals(network.equals("splithttp") ? "xhttp" : network, stream.network);
            if ("xhttp".equals(stream.network)) {
                assertEquals(Boolean.TRUE, stream.xHttpSettings.vortexPayloadRelay);
            }
            assertEquals(tls ? "tls" : "none", stream.security);
            if (tls) assertEquals("inner.test", stream.tlsSettings.serverName);
            assertFalse(gson.toJson(stream).contains("[sni]"));

            JsonObject command = new JsonObject();
            command.addProperty("outer", outer);
            if (!proof.isEmpty()) command.addProperty("proof", proof);
            command.addProperty("port", target.second);
            command.addProperty("protocol", protocol);
            command.addProperty("separate", separate);
            command.add("stream", gson.toJsonTree(stream));
            String label = protocol + "/" + network + " TLS=" + tls + " proxy=" + proxy
                    + " listenerTls=" + listenerTls + " mode=" + outer;
            try (var stdin = peer.getOutputStream()) {
                stdin.write(command.toString().getBytes(StandardCharsets.UTF_8));
                stdin.flush();
                if (!proof.isEmpty()) {
                    verify(service, peer, response, stdin, relays, proof, protocol, label);
                }
            }
            assertTrue(label, peer.waitFor(20, TimeUnit.SECONDS));
            assertEquals(label, 0, peer.exitValue());
            assertTrue(label, response.lines().anyMatch(line -> line.matches("OK [1-9][0-9]*")));
            for (Object relay : relays) {
                LocalTunnelEngine engine = (LocalTunnelEngine) relay;
                assertTrue(engine.hasPayloadHandoff());
                if (outer.startsWith("staged-")) assertTrue(engine.getPayloadMilestone() >= 3);
                assertTrue(engine.getTotalBytesUplink() > 0);
                assertTrue(engine.getTotalBytesDownlink() > 0);
                boolean verified = proof.equals("success") || proof.equals("fallback");
                assertEquals(verified, engine.isTunnelVerified());
                assertEquals(verified, engine.isKeyExchangeVerified());
                if ("resource-page".equals(outer)) {
                    assertEquals(verified ? "Payload" : "", engine.getVerifiedProxyNotice());
                    assertEquals(verified ? "Payload" : "",
                            engine.getVerifiedRelayGreeting(RelayNoticeFilter.forSettings(ob.settings)).toString());
                }
            }
        } finally {
            peer.destroyForcibly();
            var stop = VortexVpnService.class.getDeclaredMethod("stopAllTunnelEngines");
            stop.setAccessible(true);
            stop.invoke(service);
            ((ScheduledExecutorService) field("probeTimeouts").get(service)).shutdownNow();
        }
    }

    private static Field field(String name) throws ReflectiveOperationException {
        var field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static String[] readPeerEvent(BufferedReader reader, String tag) throws IOException {
        for (String line; (line = reader.readLine()) != null;) {
            if (line.startsWith(tag + " ")) return line.split(" ");
            if (line.contains("[Error]")) fail("Xray error before " + tag);
            if (line.contains("[Warning]")) {
                System.err.println(com.github.vortexvpn.tunnel.VortexLogManager.redactSensitive(line));
            }
        }
        throw new IOException("Missing " + tag + " event");
    }

    private static void verify(VortexVpnService service, Process process, BufferedReader reader, OutputStream writer,
                               List<?> relays, String mode, String protocol, String label) throws Exception {
        var details = readPeerEvent(reader, "local");
        assertEquals(4, details.length);
        assertEquals("local", details[0]);
        int port = Integer.parseInt(details[1]);
        field("currentCatchAllProtocol").set(service, protocol);
        field("currentVerifierPort").setInt(service, port);
        field("verifierToken").set(service, details[2]);
        field("vortexCoreProcess").set(service, process);
        field("selectedRelays").set(service, relays);
        // Carry the actual inbound counters across the test process boundary.
        var up = field("verifierUp");
        var down = field("verifierDown");
        var holdSnapshot = new java.util.concurrent.atomic.AtomicBoolean();
        field("ipcWriter").set(service, new OutputStream() {
            @Override public void write(int b) throws IOException { writer.write(b); }
            @Override public void flush() throws IOException {
                writer.flush();
                String[] stats = readPeerEvent(reader, "stats");
                assertEquals("stats", stats[0]);
                if (holdSnapshot.getAndSet(false)) return;
                try {
                    up.setLong(service, Long.parseLong(stats[1]));
                    down.setLong(service, Long.parseLong(stats[2]));
                } catch (IllegalAccessException failed) {
                    throw new AssertionError(failed);
                }
            }
        });
        if (mode.equals("no-stats")) field("ipcWriter").set(service, null);
        String name = "javax.net.ssl.trustStore";
        String old = System.getProperty(name), type = System.getProperty(name + "Type");
        var root = Files.createTempFile("vortex-public-proof", ".jks");
        try {
            KeyStore roots = KeyStore.getInstance("JKS");
            roots.load(null, null);
            roots.setCertificateEntry("proof", CertificateFactory.getInstance("X.509").generateCertificate(
                    new ByteArrayInputStream(java.util.Base64.getDecoder().decode(details[3]))));
            try (var stream = Files.newOutputStream(root)) {
                roots.store(stream, new char[0]);
            }
            System.setProperty(name, root.toAbsolutePath().toString());
            System.setProperty(name + "Type", "JKS");
            var select = VortexVpnService.class.getDeclaredMethod("selectedPayloadStartup");
            select.setAccessible(true);
            Object selected = select.invoke(service);
            assertNotNull(label, selected);
            var check = VortexVpnService.class.getDeclaredMethod("verifyPayloadConnectivity",
                    int.class, long.class, selected.getClass(), String[].class);
            check.setAccessible(true);
            String[] targets = switch (mode) {
                case "mismatch" -> new String[]{"other.test"};
                case "fallback" -> new String[]{"other.test", "proof.test"};
                default -> new String[]{"proof.test"};
            };
            boolean ok = (boolean) check.invoke(service, port, 0L, selected, targets);
            assertEquals(label + " proof=" + mode, mode.equals("success") || mode.equals("fallback"), ok);
            for (Object relay : relays) assertFalse(((LocalTunnelEngine) relay).isTunnelVerified());
            if (ok) {
                assertTrue(up.getLong(service) > 0 && down.getLong(service) > 0);
                var mark = VortexVpnService.class.getDeclaredMethod("markSelectedRelaysVerified");
                mark.setAccessible(true);
                mark.invoke(service);

                // Run the live heartbeat after startup. Reusing the startup
                // counters, a stale generation or a closed check must fail.
                long beforeUp = up.getLong(service), beforeDown = down.getLong(service);
                var active = new HeartbeatChecks(Runnable::run, ignored -> fail("unexpected queued check"));
                field("heartbeatChecks").set(service, active);
                field("vpnState").set(service, VortexVpnService.VPNState.CONNECTED);
                var pulse = VortexVpnService.class.getDeclaredMethod("heartbeatProbe",
                        int.class, long.class, String[].class);
                pulse.setAccessible(true);
                assertFalse((boolean) pulse.invoke(service, port, 1L, targets));
                assertEquals(beforeUp, up.getLong(service));
                assertEquals(beforeDown, down.getLong(service));
                assertTrue((boolean) pulse.invoke(service, port, 0L, targets));
                assertTrue(up.getLong(service) > beforeUp && down.getLong(service) > beforeDown);
                Object channel = field("heartbeatRoute").get(service);
                assertNotNull(channel);
                beforeUp = up.getLong(service);
                beforeDown = down.getLong(service);
                // Drop only the first counter update after a complete response.
                // The next snapshot must prove both directions on the same connection.
                holdSnapshot.set(true);
                assertTrue((boolean) pulse.invoke(service, port, 0L, new String[]{"proof.test"}));
                assertFalse(holdSnapshot.get());
                assertSame(channel, field("heartbeatRoute").get(service));
                assertTrue(up.getLong(service) > beforeUp && down.getLong(service) > beforeDown);
                // Simulate the peer retiring keep-alive. A new authenticated
                // route is required, with fresh counters on the same core.
                var wire = channel.getClass().getDeclaredField("wire");
                wire.setAccessible(true);
                ((java.net.Socket) wire.get(channel)).close();
                assertTrue((boolean) pulse.invoke(service, port, 0L, new String[]{"proof.test"}));
                assertNotSame(channel, field("heartbeatRoute").get(service));
                if (mode.equals("fallback")) {
                    // A valid 204 on the live TLS stream with only old counters
                    // must fail even when the Android test clock is paused.
                    field("ipcWriter").set(service, null);
                    long staleUp = up.getLong(service), staleDown = down.getLong(service);
                    assertFalse((boolean) pulse.invoke(service, port, 0L, new String[]{"proof.test"}));
                    assertEquals(staleUp, up.getLong(service));
                    assertEquals(staleDown, down.getLong(service));
                    assertNull(field("heartbeatRoute").get(service));
                }
                active.close();
                assertFalse((boolean) pulse.invoke(service, port, 0L, targets));
                var stop = VortexVpnService.class.getDeclaredMethod("stopKeepAliveHeartbeat");
                stop.setAccessible(true);
                stop.invoke(service);
                assertNull(field("heartbeatRoute").get(service));
            }
            writer.write("stop\n".getBytes(StandardCharsets.US_ASCII));
            writer.flush();
        } finally {
            if (old == null) System.clearProperty(name); else System.setProperty(name, old);
            if (type == null) System.clearProperty(name + "Type"); else System.setProperty(name + "Type", type);
            Files.deleteIfExists(root);
        }
    }
}
