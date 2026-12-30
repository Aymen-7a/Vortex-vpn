package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.GRPCSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class XrayAcceptPayloadsIntegrationTest {
    @Test public void vlessPlain() throws Exception { matrix("vless", false); }
    @Test public void vlessTls() throws Exception { matrix("vless", true); }
    @Test public void vmessPlain() throws Exception { matrix("vmess", false); }
    @Test public void vmessTls() throws Exception { matrix("vmess", true); }
    @Test public void trojanPlain() throws Exception { matrix("trojan", false); }
    @Test public void trojanTls() throws Exception { matrix("trojan", true); }

    private static void matrix(String protocol, boolean tls) throws Exception {
        for (String transport : new String[]{"tcp", "ws", "httpupgrade", "xhttp", "grpc"}) {
            for (boolean standalone : new boolean[]{true, false}) {
                exercise(protocol, transport, tls, standalone, null);
            }
        }
    }

    @Test public void xhttpModes() throws Exception {
        for (String mode : new String[]{"packet-up", "stream-up", "stream-one"}) {
            exercise("vless", "xhttp", true, true, mode);
        }
    }

    @Test public void legacyRawTcpReplies() throws Exception {
        for (String protocol : new String[]{"vless", "vmess", "trojan"}) {
            exercise(protocol, "tcp", false, true, null, "legacy", false);
        }
    }

    @Test public void standardNativeRoutes() throws Exception {
        for (String protocol : new String[]{"vless", "vmess", "trojan"}) {
            for (String network : new String[]{"tcp", "ws", "httpupgrade", "xhttp", "grpc"}) {
                exercise(protocol, network, false, false, null, "standard", false);
                exercise(protocol, network, true, false, null, "standard", false);
            }
        }
    }

    @Test public void explicitProxyNegotiationPrecedesTheHeader() throws Exception {
        for (String proxy : new String[]{"http", "socks5"}) {
            exercise("vless", "ws", true, true, null, proxy, false);
            exercise("vmess", "httpupgrade", false, true, null, proxy, false);
            exercise("trojan", "xhttp", true, true, "packet-up", proxy, false);
        }
    }

    @Test public void tlsSelectedOnPayloadCardRunsOnlyOnce() throws Exception {
        exercise("vless", "tcp", true, true, null, "card-tls12", false);
        exercise("vmess", "ws", true, false, null, "card-tls13", false);
    }

    @Test public void separateXhttpDownload() throws Exception {
        exercise("vless", "xhttp", false, false, "packet-up", "accept", true);
        exercise("vless", "xhttp", true, false, "stream-up", "accept", true);
    }

    @Test public void rawAlias() throws Exception {
        exercise("vless", "raw", false, false, null);
        exercise("vless", "raw", true, true, null);
    }

    private static void exercise(String protocol, String network, boolean tls, boolean standalone,
                                 String mode) throws Exception {
        exercise(protocol, network, tls, standalone, mode, "accept", false);
    }

    private static void exercise(String protocol, String network, boolean tls, boolean standalone,
                                 String mode, String outer, boolean separate) throws Exception {
        boolean standard = outer.equals("standard"), legacy = outer.equals("legacy");
        String test = outer + "/" + protocol + "/" + network + "/" + (tls ? "tls" : "plain")
                + "/" + (standalone ? "proxy" : "integrated") + "/" + mode;
        String executable = System.getenv("VORTEX_XRAY_PEER");
        assertNotNull("Build the loopback peer with native/core/test.sh", executable);
        ProcessBuilder builder = new ProcessBuilder(executable);
        builder.environment().clear();
        // Published 1083 delegates Standard TCP, WS and HTTPUpgrade TLS to
        // the Java engine. gRPC and XHTTP use Xray's native HTTP/2 session.
        boolean standardJavaTls = standard && tls && !network.equals("grpc") && !network.equals("xhttp");
        if (standardJavaTls) builder.environment().put("VORTEX_TEST_JAVA_TLS", "1");
        Process peer = builder.start();
        LocalTunnelEngine engine = null;
        VortexVpnService service = separate ? new VortexVpnService() {
            @Override public void protectSocket(java.net.Socket socket) {
                // Both peers are loopback-only. No Android TUN exists in this JVM.
            }
        } : null;
        try (BufferedReader result = new BufferedReader(new InputStreamReader(
                peer.getInputStream(), StandardCharsets.UTF_8))) {
            String[] ports = result.readLine().split(" ");
            int outerPort = Integer.parseInt(ports[0]);
            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            // The peer checks the exact first header. Any following text sent
            // after its 101 will corrupt native TLS or the transport handshake.
            vt.customPayload = "GET /pre[splitNoDelay]lude [protocol][crlf]Host: outer.test[crlf]"
                    + "Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]"
                    + "[delay]GET /unsent HTTP/1.1[crlf*2]";
            if (legacy) {
                vt.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
                vt.customPayload = "GET /first HTTP/1.1[crlf]Host: outer.test[crlf][crlf]"
                        + "[split]GET / HTTP/1.1[crlf]Host: outer.test[crlf]"
                        + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
            }
            if (standard) vt = new VortexTunnelSettings();
            vt.useProxy = standalone;
            vt.remoteProxy = standalone ? "127.0.0.1:" + outerPort : "";
            if (outer.equals("http") || outer.equals("socks5")) {
                vt.remoteProxy = outer + "://" + vt.remoteProxy;
            }
            vt.allowInsecure = false;
            Outbound<?> outbound = new Outbound<>();
            outbound.protocol = protocol;
            outbound.vortexTunnel = vt;
            StreamSettings stream = new StreamSettings();
            outbound.streamSettings = stream;
            stream.network = network;
            stream.security = tls ? "tls" : "none";
            if (outer.startsWith("card-tls")) {
                stream.security = "none";
                vt.useTls = true;
                vt.sni = "inner.test";
                vt.tlsVersion = outer.endsWith("13") ? "TLSv1.3" : "TLSv1.2";
            } else if (tls) {
                stream.tlsSettings = new TLSSettings();
                stream.tlsSettings.serverName = "inner.test";
                stream.tlsSettings.allowInsecure = false;
                if ("xhttp".equals(network)) stream.tlsSettings.alpn = new String[]{"h2"};
            }
            if ("grpc".equals(network)) {
                stream.grpcSettings = new GRPCSettings();
                stream.grpcSettings.serviceName = "Tunnel";
            }
            if ("xhttp".equals(network)) {
                stream.xHttpSettings = new XHttpSettings();
                stream.xHttpSettings.mode = mode;
            }
            String target = standalone ? "inner.test" : "127.0.0.1";
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                    protocol, network, stream.security, vt);
            VortexTunnelSettings effective = VortexVpnService.prepareEffectiveTunnelSettings(outbound, plan);
            V2RayPayload payload = null;
            if (!standard || standardJavaTls) {
                int targetPort = standalone ? 443 : outerPort;
                if (!legacy && !standard) {
                    assertEquals(LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE, plan.payloadKind);
                    assertFalse(plan.engineOwnsWebSocket);
                    assertFalse(plan.engineOwnsHttpUpgrade);
                    payload = V2RayPayload.create(target, targetPort, effective, effective.sni, tls, 0, null);
                }
                engine = new LocalTunnelEngine(null, effective, target, targetPort,
                        network, "inner.test", legacy ? "/outlet/" : "/inner", payload);
                if (standardJavaTls) {
                    assertEquals(LocalTunnelEngine.ConnectionMode.TLS_ONLY, plan.mode);
                    assertEquals(3, ports.length);
                    LoopbackTls.trust(engine, java.util.Base64.getDecoder().decode(ports[2]));
                }
            } else {
                assertEquals(LocalTunnelEngine.ConnectionMode.DIRECT, plan.mode);
            }
            VortexVpnService.applyLayerPlanToOutboundStreamSettings(outbound, target, "inner.test", "/inner", plan);
            assertEquals(test, network, stream.network);
            if (network.equals("xhttp")) {
                assertEquals(standard ? null : Boolean.TRUE, stream.xHttpSettings.vortexPayloadRelay);
            }
            assertEquals(test, standardJavaTls, effective.useTls);
            if (outer.startsWith("card-tls")) {
                assertEquals("tls", stream.security);
                assertEquals(vt.tlsVersion.substring(4), stream.tlsSettings.minVersion);
                assertEquals(vt.tlsVersion.substring(4), stream.tlsSettings.maxVersion);
            }
            if (separate) {
                JsonObject down = new JsonObject();
                down.addProperty("address", "127.0.0.1");
                down.addProperty("port", Integer.parseInt(ports[1]));
                down.addProperty("security", tls ? "tls" : "none");
                if (tls) down.add("tlsSettings", new Gson().toJsonTree(stream.tlsSettings));
                JsonObject download = new JsonObject();
                download.addProperty("path", "/inner");
                download.addProperty("host", "inner.test");
                down.add("xhttpSettings", download);
                if (tls) {
                    stream.xHttpSettings.extra = new JsonObject();
                    stream.xHttpSettings.extra.add("downloadSettings", down);
                } else {
                    stream.xHttpSettings.downloadSettings = down;
                }
                var route = VortexVpnService.class.getDeclaredMethod("routeXHttpDownload",
                        StreamSettings.class, VortexTunnelSettings.class, String.class, int.class, boolean.class, V2RayPayload.class);
                route.setAccessible(true);
                route.invoke(service, stream, effective, target, outerPort, true, payload);
                assertNotEquals(Integer.parseInt(ports[1]), down.get("port").getAsInt());
                assertEquals("xhttp", down.get("network").getAsString());
                assertEquals("inner.test", down.getAsJsonObject("xhttpSettings").get("host").getAsString());
            }
            JsonObject command = new JsonObject();
            command.addProperty("outer", outer);
            command.addProperty("separate", separate);
            command.addProperty("port", engine == null ? outerPort : engine.start());
            command.addProperty("protocol", protocol);
            command.add("stream", new Gson().toJsonTree(stream));
            try (OutputStream stdin = peer.getOutputStream()) {
                stdin.write(command.toString().getBytes(StandardCharsets.UTF_8));
            }
            assertTrue(test, peer.waitFor(20, TimeUnit.SECONDS));
            if (peer.exitValue() != 0) {
                fail(test + " " + new String(peer.getErrorStream().readNBytes(2048), StandardCharsets.UTF_8));
            }
            assertTrue(test, result.lines().anyMatch(line -> line.matches("OK [1-9][0-9]*")));
            // Only the service's independently authenticated verifier can mark this ready.
            if (engine != null) {
                assertFalse(test, engine.isTunnelVerified());
                assertFalse(test, engine.isKeyExchangeVerified());
            }
        } finally {
            if (engine != null) engine.stop();
            peer.destroyForcibly();
            if (service != null) {
                var stop = VortexVpnService.class.getDeclaredMethod("stopAllTunnelEngines");
                stop.setAccessible(true);
                stop.invoke(service);
            }
        }
    }
}
