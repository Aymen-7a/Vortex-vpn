package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
import com.github.vortexvpn.tunnel.TunnelVerifier;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelStabilityTest {
    private static final String OUTER = "GET / HTTP/1.1[crlf]Host: proxy.example[crlf]"
            + "Upgrade: websocket[crlf]Connection: keep-alive[crlf][crlf]";

    static VortexTunnelSettings settings(int port) {
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.proxyEnabled = true;
        vt.remoteProxy = "127.0.0.1:" + port;
        vt.usePayload = true;
        vt.customPayload = OUTER;
        return vt;
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static String header(InputStream in) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        while (data.size() < 4096) {
            int b = in.read();
            if (b < 0) break;
            data.write(b);
            if (b == '\n' && data.toString("US-ASCII").endsWith("\r\n\r\n")) {
                return data.toString("US-ASCII");
            }
        }
        throw new IOException("Incomplete test header");
    }

    @Test
    public void proxyPayloadLeavesTheInnerTransportAndSecurityIntact() throws Exception {
        for (String protocol : new String[]{"vmess", "vless", "trojan"}) {
            for (String network : new String[]{"ws", "httpupgrade", "xhttp"}) {
                VortexTunnelSettings vt = settings(19080);
                for (String security : new String[]{"none", "tls"}) {
                    LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(protocol, network, security, vt);
                    assertFalse(plan.engineOwnsWebSocket);
                    assertFalse(plan.engineOwnsHttpUpgrade);
                    assertEquals(network, plan.effectiveXrayNetwork);
                    assertEquals(security, plan.effectiveXraySecurity);
                    Outbound<Object> outbound = new Outbound<>();
                    outbound.streamSettings = new StreamSettings();
                    outbound.streamSettings.tlsSettings = new TLSSettings();
                    outbound.streamSettings.tlsSettings.serverName = "tls.example";
                    if ("xhttp".equals(network)) {
                        outbound.streamSettings.xHttpSettings = new XHttpSettings();
                        outbound.streamSettings.xHttpSettings.mode = "packet-up";
                        outbound.streamSettings.xHttpSettings.extra = new JsonObject();
                        outbound.streamSettings.xHttpSettings.extra.addProperty("noSSEHeader", true);
                    }
                    VortexVpnService.applyLayerPlanToOutboundStreamSettings(
                            outbound, "origin.example", "virtual.example", "/inner", plan);
                    StreamSettings ss = outbound.streamSettings;
                    if ("tls".equals(security)) assertEquals("tls.example", ss.tlsSettings.serverName);
                    if ("ws".equals(network)) {
                        assertEquals("/inner", ss.wsSettings.path);
                        assertEquals("virtual.example", ss.wsSettings.host);
                    } else if ("httpupgrade".equals(network)) {
                        assertEquals("/inner", ss.httpupgradeSettings.path);
                        assertEquals("virtual.example", ss.httpupgradeSettings.host);
                    } else {
                        assertEquals("/inner", ss.xHttpSettings.path);
                        assertEquals("virtual.example", ss.xHttpSettings.host);
                        assertEquals("packet-up", ss.xHttpSettings.mode);
                        assertTrue(ss.xHttpSettings.extra.get("noSSEHeader").getAsBoolean());
                    }
                }
            }
        }
    }

    @Test
    public void proxyResponsesAndInnerHttpStayOnSeparateLayers() throws Exception {
        for (String network : new String[]{"ws", "httpupgrade", "xhttp"}) {
            String inner = "GET /inner HTTP/1.1\r\nHost: virtual.example\r\n\r\n";
            String reply = "xhttp".equals(network) ? "HTTP/1.1 200 OK\r\n\r\n" :
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
            try (ServerSocket server = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
                server.setSoTimeout(5000);
                FutureTask<String> wire = new FutureTask<>(() -> {
                    try (Socket upstream = server.accept()) {
                        upstream.setSoTimeout(5000);
                        String outer = header(upstream.getInputStream());
                        upstream.getOutputStream().write(ascii("HTTP/1.1 103 Early Hints\r\n\r\nHT"));
                        upstream.getOutputStream().write(ascii("TP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
                        assertEquals(inner, header(upstream.getInputStream()));
                        upstream.getOutputStream().write(ascii(reply + "opaque-data"));
                        return outer;
                    }
                });
                new Thread(wire).start();
                LocalTunnelEngine engine = new LocalTunnelEngine(null, settings(server.getLocalPort()),
                        "origin.example", 443, network, "virtual.example", "/inner");
                try (Socket client = new Socket("127.0.0.1", engine.start())) {
                    client.setSoTimeout(5000);
                    client.getOutputStream().write(ascii(inner));
                    byte[] data = new byte[ascii(reply + "opaque-data").length];
                    new DataInputStream(client.getInputStream()).readFully(data);
                    assertArrayEquals(ascii(reply + "opaque-data"), data);
                    assertEquals(OUTER.replace("[crlf]", "\r\n"), wire.get(5, TimeUnit.SECONDS));
                    assertFalse(engine.isTunnelVerified());
                    assertFalse(engine.isKeyExchangeVerified());
                } finally {
                    engine.stop();
                }
            }
        }
    }

    @Test
    public void overreadBytesAreNeverConsumedAsExtraProxyResponses() throws Exception {
        VortexTunnelSettings vt = settings(19080);
        vt.customPayload = "CONNECT [host_port] HTTP/1.1[crlf][crlf]";
        for (String network : new String[]{"ws", "httpupgrade", "xhttp"}) {
            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "origin.example", 443, network, "", "/");
            LocalTunnelEngine.FormattedPayloadResult fp = engine.buildFormattedPayload(
                    vt.customPayload, "origin.example", 443, "", null, LocalTunnelEngine.PayloadFinalKind.HTTP_CONNECT);
            String inner = "HTTP/1.1 101 Switching Protocols\r\n\r\nfirst bytes";
            PushbackInputStream stream = new PushbackInputStream(new ByteArrayInputStream(
                    ascii("HTTP/1.1 200 Established\r\n\r\n" + inner)), 65536);
            assertEquals(200, engine.consumeHttpHandshakeResponses(stream, fp, false).finalStatusCode);
            byte[] data = new byte[inner.length()];
            new DataInputStream(stream).readFully(data);
            assertArrayEquals(ascii(inner), data);
        }
    }

    @Test
    public void twoOuter404sAreNeitherAnUpgradeNorProofOfAuthentication() throws Exception {
        VortexTunnelSettings vt = settings(19080);
        vt.customPayload = "POST / HTTP/1.1[crlf]Host: proxy.example[crlf][crlf]" + OUTER;
        for (String network : new String[]{"ws", "httpupgrade", "xhttp"}) {
            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "origin.example", 443, network, "", "/");
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("vmess", network, "none", vt);
            LocalTunnelEngine.FormattedPayloadResult fp = engine.buildFormattedPayload(
                    vt.customPayload, "origin.example", 443, "", null, plan.payloadKind);
            assertEquals(2, fp.expectedResponses);
            String outer = "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nerr"
                    + "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nerr\r\n0\r\n\r\n";
            String next = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
            PushbackInputStream input = new PushbackInputStream(new ByteArrayInputStream(ascii(outer + next)), 65536);
            LocalTunnelEngine.HandshakeResult result = engine.consumeHttpHandshakeResponses(input, fp, false);
            assertEquals(404, result.finalStatusCode);
            assertEquals("PAYLOAD", result.responseLayer);
            assertFalse(result.isWebSocketFramed);
            assertFalse(engine.isTunnelVerified());
            assertFalse(engine.isKeyExchangeVerified());
            assertEquals(next, header(input));
        }
    }

    @Test
    public void openVpnCannotFallBackToDirectSocketsOrOtherProtocols() throws Exception {
        OpenVpnSettings settings = new OpenVpnSettings();
        settings.remoteHostPort = "127.0.0.1:1194";
        assertThrows(IOException.class, () -> OpenVpnProfile.prepare(settings));
        settings.remoteHostPort = "";
        settings.ovpnConfig = "remote [2001:db8::1] 443 tcp-client\nproto udp\n<ca>\nfixture\n</ca>\n";
        settings.customOptionsEnabled = true;
        settings.customOptions = "keepalive 12 75\n";
        OpenVpnProfile profile = OpenVpnProfile.prepare(settings);
        assertEquals("2001:db8::1", profile.host);
        assertEquals("tcp", profile.proto);
        assertEquals("openvpn", profile.outbound("selected").protocol);
        assertTrue(profile.profile.contains("remote-cert-tls server"));
        assertTrue(profile.profile.contains("keepalive 12 75"));
        assertFalse(profile.profile.contains("ping-restart"));
    }

    @Test
    public void verificationRequiresAnExactCompleteResponse() throws Exception {
        for (String line : new String[]{"HTTP/1.1 204 No Content\r\n\r\n", "HTTP/1.0 204\r\nContent-Length: 0\r\n\r\n"}) {
            assertTrue(TunnelVerifier.isNoContent(new ByteArrayInputStream(ascii(line))));
        }
        for (String line : new String[]{"HTTP/1.1 204evil\r\n\r\n", "HTTP/1.1 204", "HTTP/1.1 204\r\n",
                "HTTP/1.1 204\r\nContent-Length: 5\r\n\r\nhello", "HTTP/1.1 407 Proxy Auth\r\n\r\n",
                "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 204\r\nTransfer-Encoding: chunked\r\n\r\n"}) {
            assertFalse(TunnelVerifier.isNoContent(new ByteArrayInputStream(ascii(line))));
        }
        VortexVpnService service = new VortexVpnService();
        long generation = sessionGeneration(service).get();
        assertFalse((Boolean) verifyTunnelMethod().invoke(service, 0, generation));
        assertStaleVerifierIsRejected();
    }

    private static void assertStaleVerifierIsRejected() throws Exception {
        VortexVpnService service = new VortexVpnService();
        java.util.concurrent.atomic.AtomicLong generation = sessionGeneration(service);
        long previous = generation.incrementAndGet();
        setVerifierFixtureField(service, "verifierToken", "local-verifier-fixture");
        setVerifierFixtureField(service, "currentVerifierPort", 1);
        java.util.concurrent.atomic.AtomicBoolean forbidProbe = new java.util.concurrent.atomic.AtomicBoolean();
        setVerifierFixtureField(service, "vortexCoreProcess", new Process() {
            @Override public boolean isAlive() {
                if (forbidProbe.get()) throw new AssertionError("Invalid verification must not touch the live core");
                return true;
            }
            @Override public java.io.OutputStream getOutputStream() { return java.io.OutputStream.nullOutputStream(); }
            @Override public java.io.InputStream getInputStream() { return java.io.InputStream.nullInputStream(); }
            @Override public java.io.InputStream getErrorStream() { return java.io.InputStream.nullInputStream(); }
            @Override public int waitFor() { throw new AssertionError("Fixture must not wait on a process"); }
            @Override public int exitValue() { throw new IllegalThreadStateException("Fixture is live"); }
            @Override public void destroy() { }
        });
        java.lang.reflect.Method canVerify = VortexVpnService.class.getDeclaredMethod("canVerify", long.class);
        canVerify.setAccessible(true);
        assertTrue("The fixture must represent a live session", (Boolean) canVerify.invoke(service, previous));
        long current = generation.incrementAndGet();
        assertTrue("The replacement session must also be live", (Boolean) canVerify.invoke(service, current));
        forbidProbe.set(true);
        assertFalse("A stale session cannot begin verification", (Boolean) verifyTunnelMethod().invoke(service, 1, previous));
        assertFalse("A live session still needs a nonzero verifier port", (Boolean) verifyTunnelMethod().invoke(service, 0, current));
    }

    private static java.util.concurrent.atomic.AtomicLong sessionGeneration(VortexVpnService service) throws Exception {
        java.lang.reflect.Field field = VortexVpnService.class.getDeclaredField("sessionGeneration");
        field.setAccessible(true);
        return (java.util.concurrent.atomic.AtomicLong) field.get(service);
    }

    private static java.lang.reflect.Method verifyTunnelMethod() throws Exception {
        java.lang.reflect.Method method = VortexVpnService.class.getDeclaredMethod("verifyTunnelConnectivity", int.class, long.class);
        method.setAccessible(true);
        return method;
    }

    private static void setVerifierFixtureField(VortexVpnService service, String name, Object value) throws Exception {
        java.lang.reflect.Field field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(service, value);
    }
}
