package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.*;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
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

    static void exercise(String protocol, String network, boolean tls, boolean proxy,
                         String text, boolean separate) throws Exception {
        exercise(protocol, network, tls, proxy, text, separate, true);
    }

    static void exercise(String protocol, String network, boolean tls, boolean proxy,
                         String text, boolean separate, boolean dynamic) throws Exception {
        String executable = System.getenv("VORTEX_XRAY_PEER");
        assertNotNull(executable);
        ProcessBuilder builder = new ProcessBuilder(executable);
        builder.environment().clear();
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
            String authority = dynamic ? "[sni]" : "inner.test";
            vt.allowInsecure = false;
            StreamSettings stream = new StreamSettings();
            ob.streamSettings = stream;
            stream.network = network;
            stream.security = tls ? "tls" : "none";
            if (tls) {
                stream.tlsSettings = new TLSSettings();
                stream.tlsSettings.allowInsecure = false;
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
            configure.invoke(service, ob, protocol, null, false);
            var active = VortexVpnService.class.getDeclaredField("activeTunnelEngines");
            active.setAccessible(true);
            List<?> relays = (List<?>) active.get(service);
            assertEquals(separate ? 2 : 1, relays.size());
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
            command.addProperty("outer", "accept");
            command.addProperty("port", target.second);
            command.addProperty("protocol", protocol);
            command.addProperty("separate", separate);
            command.add("stream", gson.toJsonTree(stream));
            try (var stdin = peer.getOutputStream()) {
                stdin.write(command.toString().getBytes(StandardCharsets.UTF_8));
            }
            String label = protocol + "/" + network + " TLS=" + tls + " proxy=" + proxy;
            assertTrue(label, peer.waitFor(20, TimeUnit.SECONDS));
            assertEquals(label, 0, peer.exitValue());
            assertTrue(label, response.lines().anyMatch(line -> line.matches("OK [1-9][0-9]*")));
            for (Object relay : relays) {
                LocalTunnelEngine engine = (LocalTunnelEngine) relay;
                assertTrue(engine.getTotalBytesUplink() > 0);
                assertTrue(engine.getTotalBytesDownlink() > 0);
                assertFalse(engine.isTunnelVerified());
                assertFalse(engine.isKeyExchangeVerified());
            }
        } finally {
            peer.destroyForcibly();
            var stop = VortexVpnService.class.getDeclaredMethod("stopAllTunnelEngines");
            stop.setAccessible(true);
            stop.invoke(service);
        }
    }
}
