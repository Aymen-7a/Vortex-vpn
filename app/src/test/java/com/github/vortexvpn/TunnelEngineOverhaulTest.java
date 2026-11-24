package com.github.vortexvpn;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.gson.Gson;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.ConnectionMode;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.PayloadFinalKind;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelLayerPlan;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.WsSettings;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelEngineOverhaulTest {

    @Test
    public void testVortexTunnelSettingsRoundTripAndDisablePayloadProxy() throws Exception {
        Gson gson = new Gson();

        // 1. Verify allowInsecure defaults to true in both VortexTunnelSettings and TLSSettings
        VortexTunnelSettings vt = new VortexTunnelSettings();
        assertTrue("allowInsecure must default to true", vt.allowInsecure);
        TLSSettings tls = new TLSSettings();
        assertTrue("TLSSettings.allowInsecure must default to true", Boolean.TRUE.equals(tls.allowInsecure));

        // Enable Payload, Proxy, TLS, Fragmentation and verify round-trip (and user toggling allowInsecure=false)
        vt.usePayload = true;
        vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "10.0.0.1:8080";
        vt.useTls = true;
        vt.sni = "cdn.example.com";
        vt.tlsVersion = "TLSv1.3";
        vt.allowInsecure = false;
        vt.fragmentEnabled = true;
        vt.fragmentPackets = "tlshello";
        vt.fragmentLength = "10-50";
        vt.fragmentInterval = "5-15";

        String json = gson.toJson(vt);
        VortexTunnelSettings loaded = gson.fromJson(json, VortexTunnelSettings.class);
        loaded.normalizeAndMigrate();

        assertTrue(loaded.isPayloadActive());
        assertTrue(loaded.isProxyActive());
        assertTrue(loaded.isTlsActive());
        assertTrue(loaded.isFragmentActive());
        assertFalse("User-toggled allowInsecure=false must be preserved", loaded.allowInsecure);

        // 2. Now disable Payload, Proxy, TLS, and Fragmentation while keeping draft text in customPayload & remoteProxy
        loaded.usePayload = false;
        loaded.useProxy = false;
        loaded.proxyEnabled = false;
        loaded.useTls = false;
        loaded.fragmentEnabled = false;

        String disabledJson = gson.toJson(loaded);
        VortexTunnelSettings reloaded = gson.fromJson(disabledJson, VortexTunnelSettings.class);
        reloaded.normalizeAndMigrate();

        assertFalse("Payload must be inactive when usePayload=false", reloaded.isPayloadActive());
        assertFalse("Proxy must be inactive when useProxy=false even if remoteProxy text is saved", reloaded.isProxyActive());
        assertFalse("TLS must be inactive when useTls=false", reloaded.isTlsActive());
        assertFalse("Tunnel must be completely inactive", reloaded.isActive());
        assertEquals("10.0.0.1:8080", reloaded.remoteProxy);

        TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", reloaded);
        assertEquals(ConnectionMode.DIRECT, plan.mode);
        assertFalse(plan.usePayload);
        assertFalse(plan.useProxy);
        assertFalse(plan.useTls);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);
    }

    @Test
    public void testBuildLayerPlanAllEightModesAndSingleHandshakeOwner() throws Exception {
        // Mode 1: DIRECT (security=none)
        VortexTunnelSettings vt = new VortexTunnelSettings();
        TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", vt);
        assertEquals(ConnectionMode.DIRECT, plan.mode);
        assertFalse(plan.engineOwnsWebSocket);
        assertEquals("ws", plan.effectiveXrayNetwork);

        // Mode 1b: security="tls" even with default/null VortexTunnelSettings -> Engine owns TLS (honoring allowInsecure)
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", null);
        assertEquals(ConnectionMode.TLS_ONLY, plan.mode);
        assertTrue(plan.engineOwnsTls);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 2: PAYLOAD_ONLY (with WS Upgrade payload) -> Engine owns WS, Xray network becomes "tcp"
        vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", vt);
        assertEquals(ConnectionMode.PAYLOAD_ONLY, plan.mode);
        assertTrue(plan.engineOwnsWebSocket);
        assertEquals("tcp", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 3: PROXY_ONLY over WS -> Engine does NOT own WS; Xray retains "ws" over the proxy tunnel
        vt = new VortexTunnelSettings();
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "127.0.0.1:8080";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", vt);
        assertEquals(ConnectionMode.PROXY_ONLY, plan.mode);
        assertFalse(plan.engineOwnsWebSocket);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 4: TLS_ONLY over WS -> Engine owns TLS, Xray retains "ws" with security="none" (no double TLS)
        vt = new VortexTunnelSettings();
        vt.useTls = true;
        vt.sni = "sni.example.com";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", vt);
        assertEquals(ConnectionMode.TLS_ONLY, plan.mode);
        assertTrue(plan.engineOwnsTls);
        assertFalse(plan.engineOwnsWebSocket);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 5: PROXY_PAYLOAD with pure CONNECT payload over WS -> Engine does CONNECT, Xray retains "ws"
        vt = new VortexTunnelSettings();
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "127.0.0.1:8080";
        vt.usePayload = true;
        vt.customPayload = "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", vt);
        assertEquals(ConnectionMode.PROXY_PAYLOAD, plan.mode);
        assertEquals(PayloadFinalKind.HTTP_CONNECT, plan.payloadKind);
        assertFalse(plan.engineOwnsWebSocket);
        assertEquals("ws", plan.effectiveXrayNetwork);

        // Mode 6: TLS_PAYLOAD with WS Upgrade -> Engine owns both TLS and WS, Xray gets tcp + none
        vt = new VortexTunnelSettings();
        vt.useTls = true;
        vt.sni = "sni.example.com";
        vt.usePayload = true;
        vt.customPayload = "GET [path] HTTP/1.1[crlf]Host: [ws_host][crlf]Upgrade: websocket[crlf][crlf]";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", vt);
        assertEquals(ConnectionMode.TLS_PAYLOAD, plan.mode);
        assertTrue(plan.engineOwnsTls);
        assertTrue(plan.engineOwnsWebSocket);
        assertEquals("tcp", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 7: PROXY_TLS over WS -> Engine does Proxy + TLS, Xray retains "ws" with security="none"
        vt = new VortexTunnelSettings();
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "127.0.0.1:8080";
        vt.useTls = true;
        vt.sni = "sni.example.com";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", vt);
        assertEquals(ConnectionMode.PROXY_TLS, plan.mode);
        assertTrue(plan.engineOwnsTls);
        assertFalse(plan.engineOwnsWebSocket);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // Mode 8: PROXY_TLS_PAYLOAD with WS Upgrade
        vt.usePayload = true;
        vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";
        plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", vt);
        assertEquals(ConnectionMode.PROXY_TLS_PAYLOAD, plan.mode);
        assertTrue(plan.engineOwnsTls);
        assertTrue(plan.engineOwnsWebSocket);
        assertEquals("tcp", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);
    }

    @Test
    public void testUnsupportedProtocolCombinationsRejected() {
        // 1. OpenVPN UDP + Payload
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf][crlf]";
        try {
            LocalTunnelEngine.buildLayerPlan("openvpn", "udp", "none", vt);
            fail("Expected UNSUPPORTED_COMBINATION for UDP + Payload");
        } catch (TunnelException e) {
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, e.errorCode);
        }

        // 2. OpenVpnTunnelEngine.start() with UDP + Proxy enabled
        OpenVpnSettings ovpnUdp = new OpenVpnSettings();
        ovpnUdp.proto = "udp";
        ovpnUdp.remoteHostPort = "127.0.0.1:1194";
        VortexTunnelSettings vtProxy = new VortexTunnelSettings();
        vtProxy.useProxy = true;
        vtProxy.proxyEnabled = true;
        vtProxy.remoteProxy = "127.0.0.1:8080";
        OpenVpnTunnelEngine ovpnEngine = new OpenVpnTunnelEngine(null, ovpnUdp, vtProxy, "127.0.0.1", 1194);
        try {
            ovpnEngine.start();
            fail("Expected UNSUPPORTED_COMBINATION when starting OpenVPN UDP with Proxy");
        } catch (Exception e) {
            assertTrue(e instanceof TunnelException);
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, ((TunnelException) e).errorCode);
        }

        // 3. WireGuard + Payload
        try {
            LocalTunnelEngine.buildLayerPlan("wireguard", "tcp", "none", vt);
            fail("Expected UNSUPPORTED_COMBINATION for WireGuard + Payload");
        } catch (TunnelException e) {
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, e.errorCode);
        }

        // 4. REALITY + Vortex TLS
        VortexTunnelSettings vtTls = new VortexTunnelSettings();
        vtTls.useTls = true;
        vtTls.sni = "example.com";
        try {
            LocalTunnelEngine.buildLayerPlan("vless", "tcp", "reality", vtTls);
            fail("Expected UNSUPPORTED_COMBINATION for REALITY + Vortex TLS");
        } catch (TunnelException e) {
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, e.errorCode);
        }
    }

    @Test
    public void testStandardDirectWebSocketLinkPreservesDomainHostAndPath() throws Exception {
        String uri = "vless://test@3smarty.uk.myclaude.co.uk:80?type=ws&host=smarty.uk&path=%2F44504%2Fntls&security=none#test";
        Proxy proxy = ShareLinkRegistry.parse(uri);
        assertNotNull(proxy);
        assertEquals("vless", proxy.protocol);
        assertEquals("test", proxy.label);

        Gson gson = new Gson();
        @SuppressWarnings("unchecked")
        Outbound<VlessSettings> outbound = (Outbound<VlessSettings>) VortexVpnService.parseTypedOutbound(gson, proxy.protocol, proxy.config);
        assertEquals("3smarty.uk.myclaude.co.uk", outbound.settings.vnext.get(0).address);
        assertEquals(80, outbound.settings.vnext.get(0).port);
        assertEquals("ws", outbound.streamSettings.network);
        assertEquals("smarty.uk", outbound.streamSettings.wsSettings.host);
        assertEquals("/44504/ntls", outbound.streamSettings.wsSettings.path);
        assertEquals("none", outbound.streamSettings.security);

        VortexVpnService.preserveHostAndSniBeforeResolve(outbound, "3smarty.uk.myclaude.co.uk");
        assertEquals("3smarty.uk.myclaude.co.uk", outbound.settings.vnext.get(0).address);
        assertEquals("smarty.uk", outbound.streamSettings.wsSettings.host);
        assertEquals("/44504/ntls", outbound.streamSettings.wsSettings.path);
    }

    @Test
    public void testSniWsHostAndProxyHostremainIndependent() throws Exception {
        Outbound<VlessSettings> outbound = new Outbound<>();
        outbound.protocol = "vless";
        outbound.streamSettings = new StreamSettings();
        outbound.streamSettings.network = "ws";
        outbound.streamSettings.security = "tls";
        outbound.streamSettings.wsSettings = new WsSettings();
        outbound.streamSettings.wsSettings.host = "ws-cdn.example.net";
        outbound.streamSettings.wsSettings.path = "/v2ray";
        outbound.streamSettings.tlsSettings = new TLSSettings();
        outbound.streamSettings.tlsSettings.serverName = "tls-sni.example.org";

        outbound.vortexTunnel = new VortexTunnelSettings();
        outbound.vortexTunnel.useProxy = true;
        outbound.vortexTunnel.proxyEnabled = true;
        outbound.vortexTunnel.remoteProxy = "198.51.100.10:8080";
        outbound.vortexTunnel.useTls = true;
        outbound.vortexTunnel.sni = "custom-sni.example.org";

        TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", outbound.vortexTunnel);
        VortexTunnelSettings effectiveVt = VortexVpnService.prepareEffectiveTunnelSettings(outbound, plan);
        VortexVpnService.applyLayerPlanToOutboundStreamSettings(
                outbound, "server.example.com", "ws-cdn.example.net", "/v2ray", plan);

        assertEquals("custom-sni.example.org", effectiveVt.sni);
        assertEquals("198.51.100.10:8080", effectiveVt.remoteProxy);
        assertEquals("ws", outbound.streamSettings.network);
        assertEquals("ws-cdn.example.net", outbound.streamSettings.wsSettings.host);
        assertEquals("/v2ray", outbound.streamSettings.wsSettings.path);
        assertEquals("none", outbound.streamSettings.security);
        assertNull("tlsSettings on Xray must be cleared when LocalTunnelEngine owns TLS", outbound.streamSettings.tlsSettings);
    }

    @Test
    public void testPayloadValidationAndConnectVsWebSocketFormatting() throws Exception {
        try {
            LocalTunnelEngine.validatePayloadTemplate("   ");
            fail("Empty payload should fail validation");
        } catch (TunnelException e) {
            assertEquals(ErrorCode.PAYLOAD_INVALID, e.errorCode);
        }

        try {
            LocalTunnelEngine.validatePayloadTemplate("GET / HTTP/1.1[crlfHost: [host]");
            fail("Unbalanced bracket should fail validation");
        } catch (TunnelException e) {
            assertEquals(ErrorCode.PAYLOAD_INVALID, e.errorCode);
        }

        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.sni = "sni.host.org";
        LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "target.server.com", 443, "ws", "ws.host.com", "/custom/path");

        // 1. Pure CONNECT payload must NOT be rewritten to /custom/path or have Upgrade: websocket injected
        String connectRaw = "CONNECT [host_port] HTTP/1.1[crlf]Host: [server_host][crlf][crlf]";
        PayloadFinalKind connectKind = LocalTunnelEngine.classifyFinalPayloadRequest(connectRaw, "ws");
        assertEquals(PayloadFinalKind.HTTP_CONNECT, connectKind);
        LocalTunnelEngine.FormattedPayloadResult fpConnect = engine.buildFormattedPayload(
                connectRaw, "target.server.com", 443, "sni.host.org", "Basic dXNlcjpwYXNz", connectKind);
        assertTrue(fpConnect.payload.startsWith("CONNECT target.server.com:443 HTTP/1.1\r\n"));
        assertTrue(fpConnect.payload.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assertFalse(fpConnect.payload.contains("Upgrade: websocket"));
        assertTrue(fpConnect.payload.endsWith("\r\n\r\n"));

        // 2. Custom WebSocket payload must replace [host] with serverHost, [ws_host] with wsHost, [path] with wsPath,
        // and preserve [crlf][split][crlf] without injecting unrequested headers
        String wsRaw = "GET / HTTP/1.1[crlf]Host: [sni][crlf][split][crlf]GET [path] HTTP/1.1[crlf]Host: [host][crlf]X-WS: [ws_host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
        PayloadFinalKind wsKind = LocalTunnelEngine.classifyFinalPayloadRequest(wsRaw, "ws");
        assertEquals(PayloadFinalKind.WEBSOCKET_UPGRADE, wsKind);
        LocalTunnelEngine.FormattedPayloadResult fpWs = engine.buildFormattedPayload(
                wsRaw, "target.server.com", 443, "sni.host.org", null, wsKind);
        assertTrue("Must preserve \\r\\n[split]\\r\\n", fpWs.payload.contains("Host: sni.host.org\r\n[split]\r\nGET /custom/path HTTP/1.1\r\n"));
        assertTrue("[host] must resolve to target.server.com", fpWs.payload.contains("Host: target.server.com\r\n"));
        assertTrue("[ws_host] must resolve to ws.host.com", fpWs.payload.contains("X-WS: ws.host.com\r\n"));
        assertEquals("Split payload must count 2 expected HTTP responses", 2, fpWs.expectedResponses);
    }

    @Test
    public void testHttpConnectProxySuccessAnd407AndTrailingBytes() throws Exception {
        // 1. Test 200 Connection established + immediate trailing server bytes after \r\n\r\n
        try (ServerSocket proxyServer = new ServerSocket()) {
            proxyServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int proxyPort = proxyServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = proxyServer.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    ByteArrayOutputStream req = new ByteArrayOutputStream();
                    int b;
                    while ((b = in.read()) != -1) {
                        req.write(b);
                        byte[] arr = req.toByteArray();
                        int n = arr.length;
                        if (n >= 4 && arr[n - 4] == '\r' && arr[n - 3] == '\n' && arr[n - 2] == '\r' && arr[n - 1] == '\n') {
                            break;
                        }
                    }

                    // Send 200 OK AND trailing server greeting in the exact same write
                    byte[] respWithTrailing = "HTTP/1.1 200 Connection established\r\n\r\nSERVER_GREETING_123".getBytes(StandardCharsets.US_ASCII);
                    out.write(respWithTrailing);
                    out.flush();

                    byte[] clientBytes = new byte[11];
                    new DataInputStream(in).readFully(clientBytes);
                    out.write(clientBytes);
                    out.flush();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "http://user:pass@127.0.0.1:" + proxyPort;
            vt.usePayload = true;
            vt.customPayload = "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "target.example.com", 443, "tcp", "", "/");
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(5000);
                DataInputStream clientIn = new DataInputStream(client.getInputStream());
                byte[] greeting = new byte["SERVER_GREETING_123".length()];
                clientIn.readFully(greeting);
                assertEquals("SERVER_GREETING_123", new String(greeting, StandardCharsets.US_ASCII));

                byte[] ping = "CLIENT_PING".getBytes(StandardCharsets.US_ASCII);
                client.getOutputStream().write(ping);
                client.getOutputStream().flush();

                byte[] pong = new byte[ping.length];
                clientIn.readFully(pong);
                assertArrayEquals(ping, pong);
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }

        // 2. Test 407 Proxy Authentication Required -> classified as ErrorCode.PROXY_AUTH_REQUIRED (non-retryable)
        try (ServerSocket proxyServer407 = new ServerSocket()) {
            proxyServer407.bind(new InetSocketAddress("127.0.0.1", 0));
            int proxyPort = proxyServer407.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = proxyServer407.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();
                    byte[] buf = new byte[512];
                    in.read(buf);
                    out.write("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Proxy\"\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {
                }
            });
            serverThread.start();

            CountDownLatch failLatch = new CountDownLatch(1);
            AtomicReference<ErrorCode> capturedCode = new AtomicReference<>();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "127.0.0.1:" + proxyPort;

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "target.example.com", 443, "tcp", "", "/");
            engine.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                @Override
                public void onHandshakeFailure(ErrorCode errorCode, String message) {
                    capturedCode.set(errorCode);
                    failLatch.countDown();
                }
            });
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(3000);
                assertTrue(failLatch.await(3, TimeUnit.SECONDS));
                assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, capturedCode.get());
                assertFalse(ErrorCode.PROXY_AUTH_REQUIRED.isRetryable());
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testSocks5ProxyWithAuthenticationAndRelay() throws Exception {
        VortexLogManager.clear();
        org.robolectric.shadows.ShadowLog.clear();
        try (ServerSocket socksServer = new ServerSocket()) {
            socksServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int socksPort = socksServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = socksServer.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    OutputStream out = s.getOutputStream();

                    // Greeting: 0x05, nmethods=2, 0x00, 0x02
                    int ver = in.readUnsignedByte();
                    int nmethods = in.readUnsignedByte();
                    byte[] methods = new byte[nmethods];
                    in.readFully(methods);
                    assertEquals(0x05, ver);

                    // Select Username/Password auth (0x02)
                    out.write(new byte[]{0x05, 0x02});
                    out.flush();

                    // Read RFC 1929 subnegotiation
                    int authVer = in.readUnsignedByte();
                    int ulen = in.readUnsignedByte();
                    byte[] ubytes = new byte[ulen];
                    in.readFully(ubytes);
                    int plen = in.readUnsignedByte();
                    byte[] pbytes = new byte[plen];
                    in.readFully(pbytes);
                    assertEquals(0x01, authVer);
                    assertEquals("socksuser", new String(ubytes, StandardCharsets.UTF_8));
                    assertEquals("sockspass", new String(pbytes, StandardCharsets.UTF_8));

                    // Auth success
                    out.write(new byte[]{0x01, 0x00});
                    out.flush();

                    // Read CONNECT request
                    byte[] hdr = new byte[4];
                    in.readFully(hdr);
                    assertEquals(0x03, hdr[3]); // Domain ATYP
                    int dlen = in.readUnsignedByte();
                    byte[] domain = new byte[dlen];
                    in.readFully(domain);
                    int port = in.readUnsignedShort();
                    assertEquals("backend.internal", new String(domain, StandardCharsets.US_ASCII));
                    assertEquals(8443, port);

                    // Reply success
                    out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x20, (byte) 0xFB});
                    out.flush();

                    // Echo data
                    byte[] data = new byte[12];
                    in.readFully(data);
                    out.write(data);
                    out.flush();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "socks5://socksuser:sockspass@127.0.0.1:" + socksPort;

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "backend.internal", 8443, "tcp", "", "/");
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(5000);
                byte[] msg = "SOCKS5_WORKS".getBytes(StandardCharsets.UTF_8);
                client.getOutputStream().write(msg);
                client.getOutputStream().flush();

                byte[] reply = new byte[msg.length];
                new DataInputStream(client.getInputStream()).readFully(reply);
                assertArrayEquals(msg, reply);
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
            String logs = VortexLogManager.getAllLogsAsText();
            assertTrue(logs.contains("Connecting through proxy"));
            assertFalse(logs.contains("127.0.0.1:" + socksPort));
            assertFalse(logs.contains("backend.internal"));
            assertFalse(logs.contains("sockspass"));
            for (org.robolectric.shadows.ShadowLog.LogItem item : org.robolectric.shadows.ShadowLog.getLogs()) {
                if ("LocalTunnelEngine".equals(item.tag) || "VortexLog".equals(item.tag)) {
                    assertFalse(item.msg.contains("backend.internal"));
                    assertFalse(item.msg.contains("127.0.0.1:" + socksPort));
                }
            }
        }
    }

    @Test
    public void testSplitPayloadIntermediate409ConflictThen101SwitchingProtocolsAndRelay() throws Exception {
        // Exact reproduction of real-world CDN split-payload handshake:
        // Response [1/2]: HTTP/1.1 409 Conflict (with HTML body)
        // Response [2/2]: HTTP/1.1 101 Switching Protocols
        // Followed by bidirectional tunnel relay
        try (ServerSocket cdnServer = new ServerSocket()) {
            cdnServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int cdnPort = cdnServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = cdnServer.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    // Read until the second request's "\r\n\r\n" arrives
                    ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();
                    int b;
                    while ((b = in.read()) != -1) {
                        reqBuf.write(b);
                        String str = reqBuf.toString(StandardCharsets.ISO_8859_1.name());
                        int firstEnd = str.indexOf("\r\n\r\n");
                        if (firstEnd >= 0 && str.indexOf("\r\n\r\n", firstEnd + 4) >= 0) {
                            break;
                        }
                    }

                    String body409 = "<html><body>409 Conflict: Direct IP access not allowed</body></html>";
                    String resp1 = "HTTP/1.1 409 Conflict\r\n"
                            + "Server: cloudflare\r\n"
                            + "Content-Length: " + body409.length() + "\r\n"
                            + "Connection: keep-alive\r\n\r\n"
                            + body409;
                    String resp2 = "HTTP/1.1 101 Switching Protocols\r\n"
                            + "Upgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n\r\n";

                    out.write((resp1 + resp2).getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();

                    // Echo tunnel data after 101 Switching Protocols
                    byte[] payload = new byte[16];
                    new DataInputStream(in).readFully(payload);
                    out.write(payload);
                    out.flush();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "127.0.0.1:" + cdnPort;
            vt.usePayload = true;
            vt.customPayload = "GET / HTTP/1.1[crlf]Host: api.braintreegateway.com[crlf][split][crlf]"
                    + "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "vpn.xserver.cc.cd", 80, "ws", "smarty.uk", "/");
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(5000);
                byte[] msg = "VLESS_WS_STREAM!".getBytes(StandardCharsets.US_ASCII);
                client.getOutputStream().write(msg);
                client.getOutputStream().flush();

                byte[] echoed = new byte[msg.length];
                new DataInputStream(client.getInputStream()).readFully(echoed);
                assertArrayEquals("Bare 101 without Sec-WebSocket-Accept must relay raw unframed bytes even when transport=ws", msg, echoed);
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testTrojanAndDarkTunnelShareLinkImportAndExport() throws Exception {
        // 1. Standard trojan:// link import & round-trip export
        String trojanUri = "trojan://my_secret_pass%40123@vpn.xserver.cc.cd:443?security=tls&type=ws&host=cdn.example.com&path=%2Ftrojan-ws&sni=sni.example.com#TrojanTest";
        Proxy parsedTrojan = ShareLinkRegistry.parse(trojanUri);
        assertNotNull(parsedTrojan);
        assertEquals("trojan", parsedTrojan.protocol);
        assertEquals("TrojanTest", parsedTrojan.label);

        String marshaledTrojan = ShareLinkRegistry.marshal(parsedTrojan);
        assertTrue("Standard Trojan without tunnel payload must marshal as trojan://", marshaledTrojan.startsWith("trojan://"));
        Proxy reparsedTrojan = ShareLinkRegistry.parse(marshaledTrojan);
        assertEquals("trojan", reparsedTrojan.protocol);
        assertEquals("TrojanTest", reparsedTrojan.label);
        assertTrue(reparsedTrojan.config.contains("my_secret_pass@123"));
        assertTrue(reparsedTrojan.config.contains("vpn.xserver.cc.cd"));
        assertTrue(reparsedTrojan.config.contains("/trojan-ws"));

        // 2. Trojan with VortexTunnel payload active -> exports as darktunnel:// and restores losslessly
        Gson gson = new Gson();
        Outbound<?> outbound = VortexVpnService.parseTypedOutbound(gson, reparsedTrojan.protocol, reparsedTrojan.config);
        outbound.vortexTunnel = new VortexTunnelSettings();
        outbound.vortexTunnel.usePayload = true;
        outbound.vortexTunnel.customPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]";
        outbound.vortexTunnel.useProxy = true;
        outbound.vortexTunnel.proxyEnabled = true;
        outbound.vortexTunnel.remoteProxy = "api.braintreegateway.com:80";
        reparsedTrojan.config = gson.toJson(outbound);

        String darkTunnelUri = new com.github.vortexvpn.service.sharelink.DarkTunnelShareLinkParser().marshal(reparsedTrojan);
        assertTrue("DarkTunnelShareLinkParser must marshal as darktunnel://", darkTunnelUri.startsWith("darktunnel://"));

        Proxy restoredFromDt = ShareLinkRegistry.parse(darkTunnelUri);
        assertEquals("trojan", restoredFromDt.protocol);
        assertEquals("TrojanTest", restoredFromDt.label);
        assertTrue(restoredFromDt.config.contains("my_secret_pass@123"));
        assertTrue(restoredFromDt.config.contains("api.braintreegateway.com:80"));

        String vortexUri = ShareLinkRegistry.marshal(reparsedTrojan);
        assertTrue("ShareLinkRegistry.marshal with active payload must marshal as vortexvpn://import/v1/",
                vortexUri.startsWith("vortexvpn://import/v1/"));
        Proxy restoredFromVortex = ShareLinkRegistry.parse(vortexUri);
        assertEquals("trojan", restoredFromVortex.protocol);
        assertEquals("TrojanTest", restoredFromVortex.label);
        assertTrue(restoredFromVortex.config.contains("my_secret_pass@123"));
        assertTrue(restoredFromVortex.config.contains("api.braintreegateway.com:80"));
    }

    @Test
    public void testWebSocketFragmented101ResponseAndPingPongAndNon101Rejection() throws Exception {
        // 1. Test fragmented 101 response + Ping/Pong + trailing binary frame (using ws-framed mode)
        try (ServerSocket wsServer = new ServerSocket()) {
            wsServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int wsPort = wsServer.getLocalPort();

            AtomicReference<byte[]> receivedPongPayload = new AtomicReference<>();
            CountDownLatch pongLatch = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                try (Socket s = wsServer.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    ByteArrayOutputStream req = new ByteArrayOutputStream();
                    int b;
                    while ((b = in.read()) != -1) {
                        req.write(b);
                        String str = req.toString(StandardCharsets.ISO_8859_1.name());
                        if (str.endsWith("\r\n\r\n")) break;
                    }

                    // Send HTTP 101 header in tiny fragmented chunks
                    String resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    byte[] respBytes = resp.getBytes(StandardCharsets.ISO_8859_1);
                    for (int i = 0; i < respBytes.length; i += 7) {
                        int len = Math.min(7, respBytes.length - i);
                        out.write(respBytes, i, len);
                        out.flush();
                    }

                    // Immediately send an unmasked Ping frame (0x89, len=4, "PING") + unmasked Binary frame (0x82, len=5, "HELLO")
                    out.write(new byte[]{(byte) 0x89, 0x04, 'P', 'I', 'N', 'G'});
                    out.write(new byte[]{(byte) 0x82, 0x05, 'H', 'E', 'L', 'L', 'O'});
                    out.flush();

                    // Read masked Pong frame from LocalTunnelEngine
                    DataInputStream din = new DataInputStream(in);
                    int b0 = din.readUnsignedByte();
                    int b1 = din.readUnsignedByte();
                    assertEquals(0x8A, b0); // Pong opcode
                    assertTrue((b1 & 0x80) != 0); // Must be masked by client
                    int plen = b1 & 0x7F;
                    byte[] mask = new byte[4];
                    din.readFully(mask);
                    byte[] pongData = new byte[plen];
                    din.readFully(pongData);
                    for (int i = 0; i < plen; i++) {
                        pongData[i] ^= mask[i & 3];
                    }
                    receivedPongPayload.set(pongData);
                    pongLatch.countDown();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", wsPort, "ws-framed", "ws.example.com", "/ws");
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(5000);
                byte[] received = new byte[5];
                new DataInputStream(client.getInputStream()).readFully(received);
                assertEquals("HELLO", new String(received, StandardCharsets.US_ASCII));
                assertTrue(pongLatch.await(3, TimeUnit.SECONDS));
                assertArrayEquals("PING".getBytes(StandardCharsets.US_ASCII), receivedPongPayload.get());
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }

        // 2. Test non-101 (e.g. HTTP 200 OK) returned to a WebSocket Upgrade payload -> rejected with WS_UPGRADE_REJECTED
        try (ServerSocket badWsServer = new ServerSocket()) {
            badWsServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int badPort = badWsServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = badWsServer.accept()) {
                    byte[] buf = new byte[512];
                    s.getInputStream().read(buf);
                    s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".getBytes(StandardCharsets.US_ASCII));
                    s.getOutputStream().flush();
                } catch (Exception ignored) {
                }
            });
            serverThread.start();

            CountDownLatch failLatch = new CountDownLatch(1);
            AtomicReference<ErrorCode> errRef = new AtomicReference<>();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", badPort, "ws", "ws.example.com", "/ws");
            engine.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                @Override
                public void onHandshakeFailure(ErrorCode errorCode, String message) {
                    errRef.set(errorCode);
                    failLatch.countDown();
                }
            });
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                assertTrue(failLatch.await(3, TimeUnit.SECONDS));
                assertEquals(ErrorCode.WS_UPGRADE_REJECTED, errRef.get());
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testFragmentingOutputStreamTlsHelloAndPacketRanges() throws Exception {
        final List<byte[]> writtenChunks = new ArrayList<>();
        ByteArrayOutputStream reassembled = new ByteArrayOutputStream();

        OutputStream recordingOut = new OutputStream() {
            @Override
            public void write(int b) {
                writtenChunks.add(new byte[]{(byte) b});
                reassembled.write(b);
            }

            @Override
            public void write(byte[] b, int off, int len) {
                byte[] copy = new byte[len];
                System.arraycopy(b, off, copy, 0, len);
                writtenChunks.add(copy);
                reassembled.write(b, off, len);
            }
        };

        VortexTunnelSettings fragSettings = new VortexTunnelSettings();
        fragSettings.fragmentEnabled = true;
        fragSettings.fragmentPackets = "tlshello";
        fragSettings.fragmentLength = "5-12";
        fragSettings.fragmentInterval = "0-1";

        LocalTunnelEngine.FragmentingOutputStream fragOut = new LocalTunnelEngine.FragmentingOutputStream(
                recordingOut, fragSettings);

        // Simulated 80-byte TLS ClientHello starting with 0x16 0x03 0x01 [len_hi] [len_lo] 0x01 (ClientHello)
        byte[] tlsClientHello = new byte[80];
        tlsClientHello[0] = 0x16;
        tlsClientHello[1] = 0x03;
        tlsClientHello[2] = 0x01;
        for (int i = 3; i < tlsClientHello.length; i++) {
            tlsClientHello[i] = (byte) (i & 0xFF);
        }
        tlsClientHello[5] = 0x01; // HandshakeType: client_hello (1)

        fragOut.write(tlsClientHello);
        assertTrue("TLS ClientHello must be split into multiple fragments", writtenChunks.size() >= 6);
        assertArrayEquals("Reassembled fragments must match original TLS ClientHello byte-for-byte",
                tlsClientHello, reassembled.toByteArray());

        // Second write (not packet #1) should pass through as a single write in "tlshello" mode
        int chunksBeforeSecond = writtenChunks.size();
        byte[] appData = "APPLICATION_DATA_RECORD".getBytes(StandardCharsets.US_ASCII);
        fragOut.write(appData);
        assertEquals(chunksBeforeSecond + 1, writtenChunks.size());
    }

    @Test
    public void testAutoReconnectDelayAndSecretRedaction() {
        // 1. Auto-reconnect base delay is 10s (10,000ms) with exponential growth up to 120s
        assertEquals(10000L, VortexVpnService.computeReconnectDelayMs(0, 0));
        assertEquals(20500L, VortexVpnService.computeReconnectDelayMs(1, 500));
        assertEquals(40000L, VortexVpnService.computeReconnectDelayMs(2, 0));
        assertEquals(121000L, VortexVpnService.computeReconnectDelayMs(8, 1000));

        // 2. Secret redaction in VortexLogManager
        String rawLog = "Connecting with id=123e4567-e89b-12d3-a456-426614174000 via http://myuser:supersecret123@proxy.example.com:8080 "
                + "and Proxy-Authorization: Basic dXNlcjpwYXNz and \"password\": \"my_ssh_pass\"";
        String redacted = VortexLogManager.redactSensitive(rawLog);
        assertFalse("UUID must be redacted", redacted.contains("123e4567-e89b-12d3-a456-426614174000"));
        assertFalse("URL password must be redacted", redacted.contains("supersecret123"));
        assertFalse("Basic auth token must be redacted", redacted.contains("dXNlcjpwYXNz"));
        assertFalse("JSON password must be redacted", redacted.contains("my_ssh_pass"));
        assertTrue(redacted.contains("[REDACTED]"));
    }

    @Test
    public void testDarkTunnelTrojanTcpProxyPayloadAndSingle200ResponseAndVerifiedStability() throws Exception {
        // 1. Verify Trojan with Payload + Proxy and useTls=false (even if Trojan default security="tls")
        // resolves to PROXY_PAYLOAD with effectiveXraySecurity="none" and verbatim custom payload headers
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.useTls = false;
        vt.remoteProxy = "api.braintreegateway.com:80";
        vt.customPayload = "POST / HTTP/1.1[crlf]Host: smarty.uk[crlf][crlf]"
                + "CF-RAY /14021/ HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]"
                + "Connection: Keep-Alive[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]";

        TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("trojan", "tcp", "tls", vt);
        assertEquals(ConnectionMode.PROXY_PAYLOAD, plan.mode);
        assertFalse("TLS must not be forced on when Payload+Proxy is enabled and TLS chip is unchecked", plan.useTls);
        assertFalse(plan.engineOwnsTls);
        assertEquals("tcp", plan.effectiveXrayNetwork);
        assertEquals("none", plan.effectiveXraySecurity);

        // 2. Verify 2-block payload when proxy returns a single bodyless 200 OK does not block for 15s
        // and verified tunnel ignores secondary stream failures without disconnecting active streams
        try (ServerSocket proxyServer = new ServerSocket()) {
            proxyServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int proxyPort = proxyServer.getLocalPort();

            AtomicInteger acceptedCount = new AtomicInteger(0);
            Thread serverThread = new Thread(() -> {
                try {
                    // Stream #1: normal working stream returning a single 200 OK for the 2-block payload
                    try (Socket s1 = proxyServer.accept()) {
                        acceptedCount.incrementAndGet();
                        InputStream in = s1.getInputStream();
                        OutputStream out = s1.getOutputStream();
                        ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();
                        int b;
                        while ((b = in.read()) != -1) {
                            reqBuf.write(b);
                            String str = reqBuf.toString(StandardCharsets.ISO_8859_1.name());
                            int firstEnd = str.indexOf("\r\n\r\n");
                            if (firstEnd >= 0 && str.indexOf("\r\n\r\n", firstEnd + 4) >= 0) {
                                break;
                            }
                        }
                        out.write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        out.flush();

                        byte[] trojanData = new byte[12];
                        new DataInputStream(in).readFully(trojanData);
                        out.write(trojanData);
                        out.flush();

                        // Keep Stream #1 open while Stream #2 fails
                        byte[] secondMsg = new byte[10];
                        new DataInputStream(in).readFully(secondMsg);
                        out.write(secondMsg);
                        out.flush();
                    }
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            vt.remoteProxy = "127.0.0.1:" + proxyPort;
            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "vpn.xserver.cc.cd", 14021, "tcp", "", "/");
            AtomicInteger failureCallbacks = new AtomicInteger(0);
            engine.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                @Override
                public void onHandshakeFailure(ErrorCode errorCode, String message) {
                    failureCallbacks.incrementAndGet();
                }
            });
            int localPort = engine.start();

            try (Socket client1 = new Socket("127.0.0.1", localPort)) {
                client1.setSoTimeout(3000);
                long startMs = System.currentTimeMillis();
                byte[] msg1 = "TROJAN_DATA1".getBytes(StandardCharsets.US_ASCII);
                client1.getOutputStream().write(msg1);
                client1.getOutputStream().flush();

                byte[] reply1 = new byte[msg1.length];
                new DataInputStream(client1.getInputStream()).readFully(reply1);
                long elapsedMs = System.currentTimeMillis() - startMs;
                assertArrayEquals(msg1, reply1);
                assertTrue("Single 200 OK for 2-block payload must complete quickly (<2000ms), took " + elapsedMs + "ms",
                        elapsedMs < 2000L);

                // Mark tunnel verified; ensure client1 continues relaying without interruption
                engine.markTunnelVerified();
                byte[] msg2 = "STILL_LIVE".getBytes(StandardCharsets.US_ASCII);
                client1.getOutputStream().write(msg2);
                client1.getOutputStream().flush();
                byte[] reply2 = new byte[msg2.length];
                new DataInputStream(client1.getInputStream()).readFully(reply2);
                assertArrayEquals(msg2, reply2);
                assertEquals("Verified active tunnel must not trigger failure callbacks", 0, failureCallbacks.get());
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testEndToEndSocks5ConnectivityVerifierAccepts204AndRejects400OrFake200() throws Exception {
        VortexVpnService service = new VortexVpnService();

        // 1. Mock SOCKS5 server returning HTTP/1.1 400 Bad Request (like Cloudflare rejecting a broken Trojan stream)
        try (ServerSocket fakeSocks = new ServerSocket()) {
            fakeSocks.bind(new InetSocketAddress("127.0.0.1", 0));
            int port = fakeSocks.getLocalPort();
            Thread t = new Thread(() -> {
                try (Socket s = fakeSocks.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    OutputStream out = s.getOutputStream();
                    in.readFully(new byte[3]);
                    out.write(new byte[]{0x05, 0x00});
                    out.flush();
                    byte[] hdr = new byte[4];
                    in.readFully(hdr);
                    int dlen = in.readUnsignedByte();
                    in.readFully(new byte[dlen + 2]);
                    out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80});
                    out.flush();
                    byte[] req = new byte[64];
                    in.read(req);
                    out.write("HTTP/1.1 400 Bad Request\r\nServer: cloudflare\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {
                }
            });
            t.start();
            assertFalse("Broken tunnel returning 400 Bad Request must fail verification",
                    service.probeViaLocalSocks5(port, "cp.cloudflare.com", 80, "/generate_204", false, 2000));
            t.join(2000);
        }

        // 2. Mock SOCKS5 server returning genuine HTTP/1.1 204 No Content
        try (ServerSocket validSocks = new ServerSocket()) {
            validSocks.bind(new InetSocketAddress("127.0.0.1", 0));
            int port = validSocks.getLocalPort();
            Thread t = new Thread(() -> {
                try (Socket s = validSocks.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    OutputStream out = s.getOutputStream();
                    in.readFully(new byte[3]);
                    out.write(new byte[]{0x05, 0x00});
                    out.flush();
                    byte[] hdr = new byte[4];
                    in.readFully(hdr);
                    int dlen = in.readUnsignedByte();
                    in.readFully(new byte[dlen + 2]);
                    out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80});
                    out.flush();
                    byte[] req = new byte[64];
                    in.read(req);
                    out.write("HTTP/1.1 204 No Content\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {
                }
            });
            t.start();
            assertTrue("Working tunnel returning 204 No Content must pass verification",
                    service.probeViaLocalSocks5(port, "cp.cloudflare.com", 80, "/generate_204", false, 2000));
            t.join(2000);
        }
    }

    @Test
    public void testHighConcurrencyBeyond8PersistentStreamsAndTransparentRetry() throws Exception {
        final int concurrentClients = 24;
        try (ServerSocket proxyServer = new ServerSocket()) {
            proxyServer.setReuseAddress(true);
            proxyServer.bind(new InetSocketAddress("127.0.0.1", 0), 128);
            int proxyPort = proxyServer.getLocalPort();

            AtomicInteger upstreamAcceptCount = new AtomicInteger(0);
            Thread acceptThread = new Thread(() -> {
                while (!proxyServer.isClosed()) {
                    try {
                        Socket upstream = proxyServer.accept();
                        int idx = upstreamAcceptCount.incrementAndGet();
                        new Thread(() -> {
                            try (Socket s = upstream) {
                                s.setSoTimeout(5000);
                                InputStream in = s.getInputStream();
                                OutputStream out = s.getOutputStream();
                                ByteArrayOutputStream hdr = new ByteArrayOutputStream();
                                int b;
                                while ((b = in.read()) != -1) {
                                    hdr.write(b);
                                    if (hdr.toString(StandardCharsets.ISO_8859_1.name()).contains("\r\n\r\n")) {
                                        break;
                                    }
                                }
                                // Simulate a transient CDN reset / truncated header on upstream connection #12
                                if (idx == 12) {
                                    out.write("HTTP/1.1 502".getBytes(StandardCharsets.US_ASCII));
                                    out.flush();
                                    s.close();
                                    return;
                                }
                                out.write("HTTP/1.1 101 Switching Protocols\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                                out.flush();

                                byte[] buf = new byte[64];
                                int n;
                                while ((n = in.read(buf)) != -1) {
                                    out.write(buf, 0, n);
                                    out.flush();
                                }
                            } catch (Exception ignored) {
                            }
                        }).start();
                    } catch (Exception e) {
                        break;
                    }
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.useTls = false;
            vt.remoteProxy = "127.0.0.1:" + proxyPort;
            vt.customPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "vpn.xserver.cc.cd", 14021, "tcp", "", "/");
            int localPort = engine.start();
            engine.markTunnelVerified();

            List<Socket> openClientSockets = new ArrayList<>();
            try {
                // Open all 24 persistent connections and keep the first 8 open while testing #9..#24
                for (int i = 0; i < concurrentClients; i++) {
                    Socket client = new Socket("127.0.0.1", localPort);
                    client.setSoTimeout(4000);
                    openClientSockets.add(client);

                    byte[] payload = ("STREAM_PING_" + i).getBytes(StandardCharsets.US_ASCII);
                    client.getOutputStream().write(payload);
                    client.getOutputStream().flush();

                    byte[] echoed = new byte[payload.length];
                    new DataInputStream(client.getInputStream()).readFully(echoed);
                    assertArrayEquals("Stream #" + i + " must not starve behind earlier persistent connections",
                            payload, echoed);
                }
                assertTrue("Transparent retry must have triggered an extra upstream accept for stream #12",
                        upstreamAcceptCount.get() >= concurrentClients + 1);
            } finally {
                for (Socket s : openClientSockets) {
                    try {
                        s.close();
                    } catch (Exception ignored) {
                    }
                }
                engine.stop();
            }
        }
    }

    @Test
    public void testGate1DynamicPoolAndBufferPoolingUnder64And128ConcurrentStreams() throws Exception {
        for (int targetConcurrency : new int[]{64, 128}) {
            try (ServerSocket upstreamServer = new ServerSocket()) {
                upstreamServer.setReuseAddress(true);
                upstreamServer.bind(new InetSocketAddress("127.0.0.1", 0), 256);
                int upstreamPort = upstreamServer.getLocalPort();

                Thread acceptThread = new Thread(() -> {
                    while (!upstreamServer.isClosed()) {
                        try {
                            Socket s = upstreamServer.accept();
                            new Thread(() -> {
                                try (Socket upstream = s) {
                                    upstream.setSoTimeout(5000);
                                    InputStream in = upstream.getInputStream();
                                    OutputStream out = upstream.getOutputStream();
                                    byte[] buf = new byte[512];
                                    int n;
                                    while ((n = in.read(buf)) != -1) {
                                        out.write(buf, 0, n);
                                        out.flush();
                                    }
                                } catch (Exception ignored) {
                                }
                            }).start();
                        } catch (Exception e) {
                            break;
                        }
                    }
                });
                acceptThread.setDaemon(true);
                acceptThread.start();

                VortexTunnelSettings vt = new VortexTunnelSettings();
                vt.usePayload = false;
                vt.useProxy = false;
                vt.useTls = false;

                LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", upstreamPort, "tcp", "", "/");
                int localPort = engine.start();
                engine.markTunnelVerified();

                List<Socket> sockets = new ArrayList<>(targetConcurrency);
                try {
                    for (int i = 0; i < targetConcurrency; i++) {
                        Socket client = new Socket("127.0.0.1", localPort);
                        client.setSoTimeout(5000);
                        sockets.add(client);
                    }
                    for (int i = 0; i < targetConcurrency; i++) {
                        Socket client = sockets.get(i);
                        byte[] msg = ("CONCURRENT_" + targetConcurrency + "_MSG_" + i).getBytes(StandardCharsets.US_ASCII);
                        client.getOutputStream().write(msg);
                        client.getOutputStream().flush();
                        byte[] echoed = new byte[msg.length];
                        new DataInputStream(client.getInputStream()).readFully(echoed);
                        assertArrayEquals("Echo mismatch at index " + i + " for concurrency " + targetConcurrency, msg, echoed);
                        if (i >= 32) {
                            client.close();
                        } else if (i == 31) {
                            // Once 32 simultaneous streams have verified their echoes, release the first 16
                            // so low-core VMs (maxPoolSize=48..96) can drain queued connections up to 128 without starving
                            for (int k = 0; k < 16; k++) {
                                sockets.get(k).close();
                            }
                        }
                    }

                    LocalTunnelEngine.EngineMetrics metrics = engine.getMetrics();
                    assertEquals("Zero connections may be rejected under " + targetConcurrency + " streams",
                            0L, metrics.rejectedConnections);
                    assertTrue("Peak concurrent connections must reflect simultaneous load (" + metrics.peakConcurrentConnections + ")",
                            metrics.peakConcurrentConnections >= Math.min(targetConcurrency, 32));
                    assertTrue("Pool size must never exceed dynamically bounded maxPoolSize",
                            metrics.currentPoolSize <= metrics.maxPoolSize && metrics.maxPoolSize <= 256);
                    assertTrue("Uplink and downlink byte counters must be tracked accurately",
                            metrics.totalBytesUplink > 0 && metrics.totalBytesDownlink > 0);
                } finally {
                    for (Socket s : sockets) {
                        try {
                            s.close();
                        } catch (Exception ignored) {
                        }
                    }
                    engine.stop();
                }
                assertTrue("16KB relay buffers must be returned to the lock-free pool after streams close",
                        LocalTunnelEngine.getPooledBufferCount() > 0);
            }
        }
    }

    @Test
    public void testGate2AsymmetricStreamLivenessAndRfc6455PingPong() throws Exception {
        // Part A: Asymmetric download stream (client sends nothing while remote streams data across multiple idle cycles)
        try (ServerSocket upstreamServer = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
            int upstreamPort = upstreamServer.getLocalPort();
            Thread serverThread = new Thread(() -> {
                try (Socket s = upstreamServer.accept()) {
                    OutputStream out = s.getOutputStream();
                    for (int i = 0; i < 4; i++) {
                        Thread.sleep(90);
                        out.write(("CHUNK_" + i).getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                    }
                } catch (Exception ignored) {
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", upstreamPort, "tcp", "", "/");
            // Set short 150ms idle timeout with 1 renewal to prove asymmetric traffic keeps both halves alive across >360ms
            engine.setRelayIdleTimeoutMs(150, 1);
            int localPort = engine.start();
            engine.markTunnelVerified();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(2000);
                DataInputStream in = new DataInputStream(client.getInputStream());
                for (int i = 0; i < 4; i++) {
                    byte[] expected = ("CHUNK_" + i).getBytes(StandardCharsets.US_ASCII);
                    byte[] actual = new byte[expected.length];
                    in.readFully(actual);
                    assertArrayEquals("Asymmetric download chunk #" + i + " must not be cut off by ClientToRemote timeout",
                            expected, actual);
                }
            } finally {
                engine.stop();
            }
        }

        // Part B: WebSocket RFC 6455 Ping (0x89) -> Pong (0x8A) liveness during idle window
        try (ServerSocket proxyServer = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
            int proxyPort = proxyServer.getLocalPort();
            AtomicInteger pingReceivedCount = new AtomicInteger(0);
            Thread proxyThread = new Thread(() -> {
                try (Socket s = proxyServer.accept()) {
                    s.setSoTimeout(3000);
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();
                    ByteArrayOutputStream req = new ByteArrayOutputStream();
                    int b;
                    while ((b = in.read()) != -1) {
                        req.write(b);
                        if (req.toString(StandardCharsets.ISO_8859_1.name()).contains("\r\n\r\n")) break;
                    }
                    // Respond with 101 Switching Protocols AND Sec-WebSocket-Accept so engine uses RFC 6455 framing
                    out.write(("HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();

                    // Wait for client engine to emit an on-demand RFC 6455 Ping frame (0x89) on idle read timeout
                    int b0 = in.read();
                    int b1 = in.read();
                    if ((b0 & 0x0F) == 0x9) {
                        pingReceivedCount.incrementAndGet();
                        int len = b1 & 0x7F;
                        if ((b1 & 0x80) != 0) {
                            in.read(new byte[4 + len]);
                        } else if (len > 0) {
                            in.read(new byte[len]);
                        }
                        // Reply with unmasked RFC 6455 Pong frame (0x8A, len 0)
                        out.write(new byte[]{(byte) 0x8A, 0x00});
                        out.flush();
                    }
                } catch (Exception ignored) {
                }
            });
            proxyThread.setDaemon(true);
            proxyThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "127.0.0.1:" + proxyPort;
            vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "vpn.xserver.cc.cd", 443, "ws", "vpn.xserver.cc.cd", "/ws");
            engine.setRelayIdleTimeoutMs(180, 2);
            int localPort = engine.start();
            engine.markTunnelVerified();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                Thread.sleep(320);
                assertTrue("Engine must send RFC 6455 Ping on idle WebSocket stream", pingReceivedCount.get() >= 1);
                assertTrue("Engine must record RFC 6455 Pong receipt timestamp", engine.getLastPongReceivedTimeMs() > 0);
            } finally {
                engine.stop();
            }
        }
    }

    @Test
    public void testGate3ProgressiveReconnectBackoffAndThresholds() throws Exception {
        long d0 = VortexVpnService.computeReconnectDelayMs(0, 0);
        long d1 = VortexVpnService.computeReconnectDelayMs(1, 0);
        long d2 = VortexVpnService.computeReconnectDelayMs(2, 0);
        long d3 = VortexVpnService.computeReconnectDelayMs(3, 0);
        long d10 = VortexVpnService.computeReconnectDelayMs(10, 500);

        assertEquals(10000L, d0);
        assertEquals(20000L, d1);
        assertEquals(40000L, d2);
        assertEquals(80000L, d3);
        assertEquals(120500L, d10);
        assertTrue("Degraded threshold must be >= 2 to prevent single-glitch false alarms",
                VortexVpnService.HEARTBEAT_DEGRADED_THRESHOLD >= 2);
        assertTrue("Reconnect threshold must be strictly greater than degraded threshold",
                VortexVpnService.HEARTBEAT_RECONNECT_THRESHOLD > VortexVpnService.HEARTBEAT_DEGRADED_THRESHOLD);

        // Verify Stage 2 IP-literal probe (ATYP=0x01 IPv4 1.1.1.1:80) succeeds when DNS fails but tunnel IP routing is alive
        VortexVpnService service = new VortexVpnService();
        try (ServerSocket socksServer = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
            int socksPort = socksServer.getLocalPort();
            Thread t = new Thread(() -> {
                try (Socket s = socksServer.accept()) {
                    DataInputStream in = new DataInputStream(s.getInputStream());
                    OutputStream out = s.getOutputStream();
                    in.readFully(new byte[3]);
                    out.write(new byte[]{0x05, 0x00});
                    out.flush();
                    byte[] req = new byte[10];
                    in.readFully(req);
                    assertEquals("Must use IPv4 literal ATYP=0x01", 0x01, req[3]);
                    assertEquals(1, req[4]);
                    assertEquals(1, req[5]);
                    assertEquals(1, req[6]);
                    assertEquals(1, req[7]);
                    out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0, 80});
                    out.flush();
                    byte[] httpBuf = new byte[64];
                    in.read(httpBuf);
                    out.write("HTTP/1.1 301 Moved Permanently\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (Exception ignored) {
                }
            });
            t.setDaemon(true);
            t.start();
            assertTrue("Stage 2 IP literal probe must succeed when IP routing works",
                    service.probeIpLiteralViaLocalSocks5(socksPort, "1.1.1.1", 80, 2000));
            t.join(2000);
        }
    }

    @Test
    public void testGate5SafeDnsJsonMigrationPreservesUserServersAndCreatesBackup() throws Exception {
        File tempDir = new File(System.getProperty("java.io.tmpdir"), "vortex_dns_test_" + System.nanoTime());
        assertTrue(tempDir.mkdirs());
        try {
            File dnsFile = new File(tempDir, "dns.json");
            String legacyUserDnsJson = "{\n" +
                    "  \"servers\": [\n" +
                    "    {\n" +
                    "      \"address\": \"1.1.1.1\",\n" +
                    "      \"port\": 53\n" +
                    "    },\n" +
                    "    {\n" +
                    "      \"address\": \"9.9.9.9\",\n" +
                    "      \"port\": 53,\n" +
                    "      \"domains\": [\"geosite:cn\"]\n" +
                    "    }\n" +
                    "  ]\n" +
                    "}";
            org.apache.commons.io.FileUtils.writeStringToFile(dnsFile, legacyUserDnsJson, StandardCharsets.UTF_8);

            MyApplication.migrateDnsFileSafely(dnsFile);

            File backupFile = new File(tempDir, "dns.json.bak");
            assertTrue("dns.json.bak backup must be created before migrating dns.json", backupFile.exists());
            assertEquals("Backup file must contain exact original user DNS config",
                    legacyUserDnsJson,
                    org.apache.commons.io.FileUtils.readFileToString(backupFile, StandardCharsets.UTF_8));

            String migratedJson = org.apache.commons.io.FileUtils.readFileToString(dnsFile, StandardCharsets.UTF_8);
            assertTrue("Migrated dns.json must upgrade bare 1.1.1.1 to tcp://1.1.1.1",
                    migratedJson.contains("tcp://1.1.1.1"));
            assertTrue("Migrated dns.json must preserve custom user server 9.9.9.9",
                    migratedJson.contains("9.9.9.9"));
            assertTrue("Migrated dns.json must add dns-out tag for Xray DNS routing",
                    migratedJson.contains("\"dns-out\""));
        } finally {
            org.apache.commons.io.FileUtils.deleteDirectory(tempDir);
        }
    }

    @Test
    public void testAll14UserPayloadsFormattingAndOutletRoutingAndConnectVsGetRules() throws Exception {
        String[] userPayloads = new String[]{
                // 1. Payload WS
                "GET / HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]Upgrade: websocket[crlf][crlf]",
                // 2. Payload WSS
                "GET wss://BUG/ HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]Upgrade: websocket[crlf][crlf]",
                // 3. Payload OPENVPN
                "POST http://BUG/ HTTP/1.1[crlf]Content-Length: 10000000000000[crlf][crlf]",
                // 4. Payload OPENVPN WS
                "GET / HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]X-Real-Host: 127.0.0.1:1194[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
                // 5. Payload ENHANCED (has [bug] and trailing [split]HTTP/1.1[crlf][crlf])
                "HEAD / HTTP/1.1[crlf]Host: [bug][crlf][crlf]PATCH / HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]Upgrade: websocket[crlf][crlf][split]HTTP/1.1[crlf][crlf]",
                // 6. Payload POST-CF
                "POST / HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf][crlf]CF-RAY / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Keep-Alive[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]",
                // 7. Payload CONNECT-TRACE (CONNECT -> 200, then GET-RAY -> 101)
                "CONNECT /cdn-cgi/trace HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf][crlf]GET-RAY / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]",
                // 8. Payload HEAD-CDN
                "HEAD-CDN wss://[host]/ HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]",
                // 9. Payload PATCH-DUAL
                "PATCH / HTTP/1.1[crlf]Host: [host][crlf]Host: ben.northsmarty.co.uk[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf][crlf]",
                // 10. Payload CONNECT-XFH (CONNECT with Upgrade: websocket -> responds with 200)
                "CONNECT ben.northsmarty.co.uk HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf]X-Forward-Host: ben.northsmarty.co.uk[crlf]Connection: upgrade[crlf]upgrade: websocket[crlf][crlf]",
                // 11. Payload ACL (ends with [lf][split][lf])
                "ACL / HTTP/1.1[lf]Host: ben.northsmarty.co.uk[lf]Upgrade: Websocket[lf][split][lf]",
                // 12. Payload DELETE-GET (has /[split]/ and [lf] [lf] blank line with space)
                "DELETE /[split]/ HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[lf] [lf]GET / HTTP/1.1[lf]Host: ben.northsmarty.co.uk[lf]Connection: Upgrade[lf]Upgrade: websocket[lf][lf]",
                // 13. Payload CONNECT-HOSTPORT
                "CONNECT [host_port] HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf][crlf]",
                // 14. Payload TRACE-CF
                "GET /cdn-cgi/trace HTTP/1.1[crlf]Host: ben.northsmarty.co.uk[crlf][crlf]CF-RAY / HTTP/1.1[crlf]Host: [Host][crlf]Upgrade: Websocket[crlf]Connection: Keep-Alive[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"
        };

        int[] expectedRequestCounts = new int[]{
                1, // 1. WS
                1, // 2. WSS
                1, // 3. OPENVPN
                1, // 4. OPENVPN WS
                2, // 5. ENHANCED (HEAD + PATCH; trailing [split]HTTP/1.1 is NOT a 3rd request)
                2, // 6. POST-CF (POST + CF-RAY)
                2, // 7. CONNECT-TRACE (CONNECT + GET-RAY)
                1, // 8. HEAD-CDN
                1, // 9. PATCH-DUAL
                1, // 10. CONNECT-XFH
                1, // 11. ACL
                2, // 12. DELETE-GET (DELETE + GET)
                1, // 13. CONNECT-HOSTPORT
                2  // 14. TRACE-CF (GET + CF-RAY)
        };

        for (int i = 0; i < userPayloads.length; i++) {
            String raw = userPayloads[i];
            LocalTunnelEngine.validatePayloadTemplate(raw);

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.customPayload = raw;
            vt.sni = "sni.northsmarty.co.uk";

            // Test with V2Ray TCP "/outlet/" path on shared ports (80, 443, 8080)
            LocalTunnelEngine v2rayTcpEngine = new LocalTunnelEngine(
                    null, vt, "vpn.xserver.cc.cd", 443, "tcp", "ben.northsmarty.co.uk", "/outlet/");
            LocalTunnelEngine.PayloadFinalKind kind = LocalTunnelEngine.classifyFinalPayloadRequest(raw, "tcp");
            LocalTunnelEngine.FormattedPayloadResult fp = v2rayTcpEngine.buildFormattedPayload(
                    raw, "vpn.xserver.cc.cd", 443, vt.sni, null, kind);

            assertEquals("Payload #" + (i + 1) + " expected request count mismatch",
                    expectedRequestCounts[i], fp.expectedResponses);

            // Check specific payload invariants
            if (i == 4) { // Payload ENHANCED
                assertEquals("HEAD", fp.getMethodForRequest(0));
                assertEquals("PATCH", fp.getMethodForRequest(1));
                assertTrue("Payload ENHANCED must replace [bug] with SNI/bug host",
                        fp.payload.contains("Host: sni.northsmarty.co.uk"));
                assertTrue("Payload ENHANCED must inject /outlet/ into PATCH request line for V2Ray TCP",
                        fp.payload.contains("PATCH /outlet/ HTTP/1.1"));
                assertTrue("Payload ENHANCED must preserve trailing [split]HTTP/1.1 suffix",
                        fp.payload.endsWith("[split]HTTP/1.1\r\n\r\n"));
            } else if (i == 6) { // Payload CONNECT-TRACE
                assertEquals("CONNECT", fp.getMethodForRequest(0));
                assertEquals("GET-RAY", fp.getMethodForRequest(1));
                assertTrue("Payload CONNECT-TRACE must inject /outlet/ into GET-RAY final request",
                        fp.payload.contains("GET-RAY /outlet/ HTTP/1.1"));
            } else if (i == 9) { // Payload CONNECT-XFH
                assertEquals("CONNECT", fp.getMethodForRequest(0));
                // CONNECT request target must NOT be rewritten to /outlet/
                assertTrue(fp.payload.startsWith("CONNECT ben.northsmarty.co.uk HTTP/1.1"));
            } else if (i == 10) { // Payload ACL
                assertEquals("ACL", fp.getMethodForRequest(0));
                assertTrue("Payload ACL must inject /outlet/ into ACL request line",
                        fp.payload.startsWith("ACL /outlet/ HTTP/1.1"));
                assertTrue("Payload ACL must preserve [split] before final CRLF",
                        fp.payload.endsWith("\r\n[split]\r\n"));
            } else if (i == 11) { // Payload DELETE-GET
                assertEquals("DELETE", fp.getMethodForRequest(0));
                assertEquals("GET", fp.getMethodForRequest(1));
                assertTrue("Payload DELETE-GET must preserve /[split]/ in first request",
                        fp.payload.contains("DELETE /[split]/ HTTP/1.1"));
                assertTrue("Payload DELETE-GET must rewrite second request GET / to GET /outlet/",
                        fp.payload.contains("GET /outlet/ HTTP/1.1"));
            }

            // Simulate server handshake response according to user's server rule:
            // CONNECT verb -> HTTP/1.1 200 Connection established (or 200 OK)
            // Other verbs on final request -> HTTP/1.1 101 Switching Protocols (or 200 OK for OPENVPN POST)
            ByteArrayOutputStream serverRespBytes = new ByteArrayOutputStream();
            for (int r = 0; r < fp.expectedResponses; r++) {
                String method = fp.getMethodForRequest(r);
                boolean isLast = (r == fp.expectedResponses - 1);
                if ("CONNECT".equalsIgnoreCase(method)) {
                    serverRespBytes.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                } else if (!isLast) {
                    if ("HEAD".equalsIgnoreCase(method)) {
                        serverRespBytes.write("HTTP/1.1 200 OK\r\nContent-Length: 120\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    } else {
                        serverRespBytes.write("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnone".getBytes(StandardCharsets.US_ASCII));
                    }
                } else if (i == 2) { // Payload OPENVPN POST
                    serverRespBytes.write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                } else {
                    serverRespBytes.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                }
            }
            // Append trailing inner protocol bytes right after HTTP handshake to verify zero byte loss
            byte[] trailingProtocolMarker = "INNER_TROJAN_TLS_STREAM".getBytes(StandardCharsets.US_ASCII);
            serverRespBytes.write(trailingProtocolMarker);

            PushbackInputStream pbis = new PushbackInputStream(
                    new ByteArrayInputStream(serverRespBytes.toByteArray()), 65536);
            LocalTunnelEngine.HandshakeResult hs = v2rayTcpEngine.consumeHttpHandshakeResponses(pbis, fp, false);
            int expectedFinalStatus = ("CONNECT".equalsIgnoreCase(fp.getMethodForRequest(fp.expectedResponses - 1)) || i == 2) ? 200 : 101;
            assertEquals("Payload #" + (i + 1) + " final status mismatch", expectedFinalStatus, hs.finalStatusCode);

            byte[] remaining = new byte[trailingProtocolMarker.length];
            int n = pbis.read(remaining);
            assertEquals(trailingProtocolMarker.length, n);
            assertArrayEquals("Trailing protocol bytes must be preserved with zero loss for Payload #" + (i + 1),
                    trailingProtocolMarker, remaining);
        }
    }

    @Test
    public void testMultiStageHttpParserStatusClassificationsAnd404Then101Rules() throws Exception {
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf]Host: example.com[crlf]Upgrade: websocket[crlf][crlf]";
        LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "example.com", 443, "ws", "example.com", "/");
        LocalTunnelEngine.FormattedPayloadResult singleReqFp = engine.buildFormattedPayload(
                vt.customPayload, "example.com", 443, "example.com", null, LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        assertEquals(1, singleReqFp.expectedResponses);

        // 1. 100 Continue -> 102 Processing -> 103 Early Hints -> 101 Switching Protocols (with valid Sec-WebSocket-Accept)
        String raw1xxThen101 = "HTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.1 102 Processing\r\n\r\n"
                + "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
                + "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + singleReqFp.expectedWsAccept + "\r\n\r\n";
        PushbackInputStream in1xx = new PushbackInputStream(new ByteArrayInputStream(raw1xxThen101.getBytes(StandardCharsets.US_ASCII)), 65536);
        LocalTunnelEngine.HandshakeResult res1xx = engine.consumeHttpHandshakeResponses(in1xx, singleReqFp, false);
        assertEquals(101, res1xx.finalStatusCode);
        assertTrue(res1xx.isWebSocketFramed);

        // 2. CRITICAL RULE: HTTP 404 followed by 101 WITHOUT a second request MUST FAIL!
        String raw404Then101SingleReq = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        PushbackInputStream in404Single = new PushbackInputStream(
                new ByteArrayInputStream(raw404Then101SingleReq.getBytes(StandardCharsets.US_ASCII)), 65536);
        try {
            engine.consumeHttpHandshakeResponses(in404Single, singleReqFp, false);
            fail("404 followed by 101 on a single-request payload MUST fail and not treat 101 as valid");
        } catch (LocalTunnelEngine.TunnelException te) {
            assertEquals(404, te.httpStatusCode);
            assertEquals(VortexLogManager.ErrorCode.WS_UPGRADE_REJECTED, te.errorCode);
        }

        // 3. HTTP 404 followed by 101 WITH a second request MUST SUCCEED!
        String twoReqTemplate = "POST / HTTP/1.1[crlf]Host: example.com[crlf][crlf]"
                + "GET / HTTP/1.1[crlf]Host: example.com[crlf]Upgrade: websocket[crlf][crlf]";
        LocalTunnelEngine.FormattedPayloadResult twoReqFp = engine.buildFormattedPayload(
                twoReqTemplate, "example.com", 443, "example.com", null, LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        assertEquals(2, twoReqFp.expectedResponses);
        String raw404Then101TwoReq = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found"
                + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + twoReqFp.expectedWsAccept + "\r\n\r\n";
        PushbackInputStream in404Two = new PushbackInputStream(
                new ByteArrayInputStream(raw404Then101TwoReq.getBytes(StandardCharsets.US_ASCII)), 65536);
        LocalTunnelEngine.HandshakeResult res404Two = engine.consumeHttpHandshakeResponses(in404Two, twoReqFp, false);
        assertEquals(101, res404Two.finalStatusCode);

        // 4. 204 No Content, 205 Reset Content, 206 Partial Content MUST NOT be treated as tunnel success
        for (int code : new int[]{204, 205, 206}) {
            String resp = "HTTP/1.1 " + code + " Status\r\nContent-Length: 0\r\n\r\n";
            PushbackInputStream in20x = new PushbackInputStream(new ByteArrayInputStream(resp.getBytes(StandardCharsets.US_ASCII)), 65536);
            try {
                engine.consumeHttpHandshakeResponses(in20x, singleReqFp, false);
                fail("HTTP " + code + " must not be accepted as tunnel handshake success");
            } catch (LocalTunnelEngine.TunnelException te) {
                assertEquals(code, te.httpStatusCode);
                assertEquals(VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED, te.errorCode);
            }
        }

        // 5. 301 / 302 / 307 Redirects must NOT be auto-followed and must fail with HTTP_REDIRECT_UNSUPPORTED
        for (int code : new int[]{301, 302, 307}) {
            String resp = "HTTP/1.1 " + code + " Redirect\r\nLocation: https://other.example.com/\r\nContent-Length: 0\r\n\r\n";
            PushbackInputStream in30x = new PushbackInputStream(new ByteArrayInputStream(resp.getBytes(StandardCharsets.US_ASCII)), 65536);
            try {
                engine.consumeHttpHandshakeResponses(in30x, singleReqFp, false);
                fail("HTTP " + code + " redirect must not be auto-followed");
            } catch (LocalTunnelEngine.TunnelException te) {
                assertEquals(code, te.httpStatusCode);
                assertEquals(VortexLogManager.ErrorCode.HTTP_REDIRECT_UNSUPPORTED, te.errorCode);
            }
        }

        // 6. 429 Too Many Requests must parse Retry-After and propagate to reconnect backoff
        String resp429 = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 45\r\nContent-Length: 0\r\n\r\n";
        PushbackInputStream in429 = new PushbackInputStream(new ByteArrayInputStream(resp429.getBytes(StandardCharsets.US_ASCII)), 65536);
        try {
            engine.consumeHttpHandshakeResponses(in429, singleReqFp, false);
            fail("HTTP 429 must fail with RATE_LIMITED");
        } catch (LocalTunnelEngine.TunnelException te) {
            assertEquals(429, te.httpStatusCode);
            assertEquals(VortexLogManager.ErrorCode.RATE_LIMITED, te.errorCode);
            assertEquals(45_000L, te.retryAfterMs);
            long delayWithRetryAfter = VortexVpnService.computeReconnectDelayMs(0, 0, te.retryAfterMs);
            assertEquals("Reconnect delay must respect 45s Retry-After when larger than base delay", 45_000L, delayWithRetryAfter);
        }

        // 7. 502 / 503 / 504 Server errors must classify as retryable SERVER_ERROR
        for (int code : new int[]{502, 503, 504}) {
            String resp5xx = "HTTP/1.1 " + code + " Bad Gateway\r\nContent-Length: 0\r\n\r\n";
            PushbackInputStream in5xx = new PushbackInputStream(new ByteArrayInputStream(resp5xx.getBytes(StandardCharsets.US_ASCII)), 65536);
            try {
                engine.consumeHttpHandshakeResponses(in5xx, singleReqFp, false);
                fail("HTTP " + code + " must fail with SERVER_ERROR");
            } catch (LocalTunnelEngine.TunnelException te) {
                assertEquals(code, te.httpStatusCode);
                assertEquals(VortexLogManager.ErrorCode.SERVER_ERROR, te.errorCode);
                assertTrue(te.errorCode.isRetryable());
            }
        }

        // 8. Wrong Sec-WebSocket-Accept hash in 101 response must be rejected with WS_UPGRADE_REJECTED
        String wrongAcceptResp = "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: d3JvbmdfaGFzaF92YWx1ZV8xMjM=\r\n\r\n";
        PushbackInputStream inWrongAccept = new PushbackInputStream(
                new ByteArrayInputStream(wrongAcceptResp.getBytes(StandardCharsets.US_ASCII)), 65536);
        try {
            engine.consumeHttpHandshakeResponses(inWrongAccept, singleReqFp, false);
            fail("101 with wrong Sec-WebSocket-Accept hash must be rejected");
        } catch (LocalTunnelEngine.TunnelException te) {
            assertEquals(VortexLogManager.ErrorCode.WS_UPGRADE_REJECTED, te.errorCode);
        }
    }

    @Test
    public void testPartialTcpReadsAndCombined101WithFirstWebSocketFrameAndStateMachine() throws Exception {
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf]Host: ws.example.com[crlf]Upgrade: websocket[crlf]Sec-WebSocket-Key: [ws_key][crlf][crlf]";

        LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "ws.example.com", 443, "ws", "ws.example.com", "/");
        LocalTunnelEngine.FormattedPayloadResult fp = engine.buildFormattedPayload(
                vt.customPayload, "ws.example.com", 443, "ws.example.com", null, LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);

        // Build HTTP 101 response + an unmasked server->client WebSocket binary frame (0x82, len=5, "HELLO") in the SAME buffer,
        // and feed it through an InputStream that only returns at most 2 bytes per read() call!
        VortexLogManager.clear();
        byte[] http101Bytes = ("HTTP/1.1 101 private-banner.example\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + fp.expectedWsAccept + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        byte[] wsBinaryFrame = new byte[]{(byte) 0x82, 0x05, 'H', 'E', 'L', 'L', 'O'};
        ByteArrayOutputStream combined = new ByteArrayOutputStream();
        combined.write(http101Bytes);
        combined.write(wsBinaryFrame);
        final byte[] fullStreamBytes = combined.toByteArray();

        InputStream twoByteDripStream = new InputStream() {
            int pos = 0;

            @Override
            public int read() {
                if (pos >= fullStreamBytes.length) return -1;
                return fullStreamBytes[pos++] & 0xFF;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (pos >= fullStreamBytes.length) return -1;
                int chunk = Math.min(2, Math.min(len, fullStreamBytes.length - pos));
                System.arraycopy(fullStreamBytes, pos, b, off, chunk);
                pos += chunk;
                return chunk;
            }
        };

        PushbackInputStream pbis = new PushbackInputStream(twoByteDripStream, 65536);
        LocalTunnelEngine.HandshakeResult hs = engine.consumeHttpHandshakeResponses(pbis, fp, true);
        assertEquals(101, hs.finalStatusCode);
        String logs = VortexLogManager.getAllLogsAsText();
        assertTrue(logs.contains("Server response [1/1] 101"));
        assertFalse(logs.contains("private-banner.example"));
        assertTrue(hs.isWebSocketFramed);

        // Verify the trailing WebSocket frame is completely intact in pbis after 2-byte partial TCP reads
        byte[] remainingWs = new byte[wsBinaryFrame.length];
        int offset = 0;
        while (offset < remainingWs.length) {
            int r = pbis.read(remainingWs, offset, remainingWs.length - offset);
            assertTrue(r > 0);
            offset += r;
        }
        assertArrayEquals("First WebSocket frame arriving in same read as 101 must be preserved without losing a single byte",
                wsBinaryFrame, remainingWs);

        // Verify TunnelState progression and separation between outer handshake and TUNNEL_READY
        assertEquals(LocalTunnelEngine.TunnelState.DISCONNECTED, engine.getTunnelState());
        engine.transitionState(LocalTunnelEngine.TunnelState.WEBSOCKET_ESTABLISHED);
        assertFalse("Tunnel must not be marked verified on outer WebSocket establishment alone", engine.isTunnelVerified());
        assertNotEquals(LocalTunnelEngine.TunnelState.TUNNEL_READY, engine.getTunnelState());

        engine.markTunnelVerified();
        assertTrue(engine.isTunnelVerified());
        assertEquals(LocalTunnelEngine.TunnelState.TUNNEL_READY, engine.getTunnelState());
    }

    @Test
    public void testZeroIdleAntiSleepPulseAndPreWarmedConnectionPoolAnd64KbBuffers() throws Exception {
        // 1. Verify Zero-Idle & High-Throughput constants
        assertEquals("Relay buffer size must be 64KB (65536) for high-speed streaming",
                65_536, LocalTunnelEngine.RELAY_BUFFER_SIZE);
        assertEquals("WebSocket base keep-alive interval must be 10s (10000ms) to defeat strict carrier proxy timeouts",
                10_000L, LocalTunnelEngine.WS_KEEPALIVE_INTERVAL_MS);
        assertEquals("WebSocket adaptive min keep-alive must be 6s (6000ms)",
                6_000L, LocalTunnelEngine.WS_ADAPTIVE_MIN_KEEPALIVE_MS);
        assertEquals("Kernel TCP_KEEPIDLE must be 8s", 8, LocalTunnelEngine.KERNEL_TCP_KEEPIDLE_SECONDS);
        assertEquals("Kernel TCP_KEEPINTVL must be 4s", 4, LocalTunnelEngine.KERNEL_TCP_KEEPINTVL_SECONDS);
        assertEquals("Service anti-idle pulse interval must be 10s",
                10L, VortexVpnService.ANTI_IDLE_PULSE_INTERVAL_SECONDS);
        assertEquals("Service anti-idle quiet window must be 8s (8000ms)",
                8_000L, VortexVpnService.ANTI_IDLE_QUIET_WINDOW_MS);

        byte[] acquired = LocalTunnelEngine.acquireRelayBuffer();
        assertEquals(65_536, acquired.length);
        LocalTunnelEngine.releaseRelayBuffer(acquired);

        // 2. Verify Pre-Warmed Upstream Connection Pool (0-RTT attachment + background replenishment on anti-idle pulse)
        try (ServerSocket upstreamProxy = new ServerSocket()) {
            upstreamProxy.setReuseAddress(true);
            upstreamProxy.bind(new InetSocketAddress("127.0.0.1", 0), 32);
            int proxyPort = upstreamProxy.getLocalPort();

            CountDownLatch firstPreWarmHandshakeLatch = new CountDownLatch(1);
            AtomicInteger totalUpstreamHandshakes = new AtomicInteger(0);

            Thread upstreamThread = new Thread(() -> {
                while (!upstreamProxy.isClosed()) {
                    try {
                        Socket s = upstreamProxy.accept();
                        new Thread(() -> {
                            try (Socket upstream = s) {
                                upstream.setSoTimeout(5000);
                                InputStream in = upstream.getInputStream();
                                OutputStream out = upstream.getOutputStream();

                                // Read HTTP Payload handshake
                                ByteArrayOutputStream hdr = new ByteArrayOutputStream();
                                int b;
                                while ((b = in.read()) != -1) {
                                    hdr.write(b);
                                    if (hdr.toString(StandardCharsets.ISO_8859_1.name()).contains("\r\n\r\n")) {
                                        break;
                                    }
                                }
                                out.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                                        .getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                                totalUpstreamHandshakes.incrementAndGet();
                                firstPreWarmHandshakeLatch.countDown();

                                // Echo stream data
                                byte[] buf = new byte[1024];
                                int n;
                                while ((n = in.read(buf)) != -1) {
                                    out.write(buf, 0, n);
                                    out.flush();
                                }
                            } catch (Exception ignored) {
                            }
                        }).start();
                    } catch (Exception e) {
                        break;
                    }
                }
            });
            upstreamThread.setDaemon(true);
            upstreamThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "127.0.0.1:" + proxyPort;
            vt.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "vpn.xserver.cc.cd", 443, "tcp", "", "/");
            int localPort = engine.start();
            try {
                engine.markTunnelVerified();
                engine.setPreWarmEnabled(true);
                engine.triggerAntiIdlePulse();

                assertTrue("Anti-idle pulse must be counted", engine.getAntiIdlePulseCount() >= 1);
                assertTrue("Upstream proxy must receive pre-warmed handshake before any local client connects",
                        firstPreWarmHandshakeLatch.await(3, TimeUnit.SECONDS));

                // Wait briefly for the pre-warmed connection to be placed into warmConnectionPool
                long deadline = System.currentTimeMillis() + 2000L;
                while (engine.getWarmPoolSize() == 0 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(25);
                }
                assertTrue("Warm pool must hold a pre-handshaked upstream connection ready for 0-RTT attachment",
                        engine.getWarmPoolSize() >= 1);

                // Now connect a local client and verify it consumes the pre-warmed socket (warmPoolHits >= 1)
                try (Socket client = new Socket("127.0.0.1", localPort)) {
                    client.setSoTimeout(3000);
                    byte[] payload = "ZERO_IDLE_FAST_STREAM_DATA".getBytes(StandardCharsets.US_ASCII);
                    client.getOutputStream().write(payload);
                    client.getOutputStream().flush();

                    byte[] echoed = new byte[payload.length];
                    new DataInputStream(client.getInputStream()).readFully(echoed);
                    assertArrayEquals(payload, echoed);
                    assertTrue("Client stream must attach to pre-warmed upstream connection with 0-RTT hit",
                            engine.getWarmPoolHits() >= 1);
                }
            } finally {
                engine.stop();
            }
        }
    }

    @Test
    public void testV8TurboEngineAndHevSocks5PipelineAndUdpAssociateAndZeroIdlePolicy() throws Exception {
        // 1. Verify V8 Native Core LevelPolicy, Sockopt, and WsSettings heartbeatPeriod
        com.github.vortexvpn.xrayconfig.LevelPolicy level0 = new com.github.vortexvpn.xrayconfig.LevelPolicy();
        assertEquals(86400, level0.connIdle);
        assertEquals(0, level0.uplinkOnly);
        assertEquals(0, level0.downlinkOnly);
        assertEquals(512, level0.bufferSize);

        com.github.vortexvpn.xrayconfig.Sockopt v8Sockopt = com.github.vortexvpn.xrayconfig.Sockopt.createV8Default();
        assertTrue(Boolean.TRUE.equals(v8Sockopt.tcpFastOpen));
        assertTrue(Boolean.TRUE.equals(v8Sockopt.tcpNoDelay));
        assertEquals(Integer.valueOf(8), v8Sockopt.tcpKeepAliveIdle);
        assertEquals(Integer.valueOf(4), v8Sockopt.tcpKeepAliveInterval);
        assertEquals(Integer.valueOf(20000), v8Sockopt.tcpUserTimeout);

        WsSettings ws = new WsSettings();
        assertEquals(Integer.valueOf(8), ws.heartbeatPeriod);

        // 2. Verify V8 512KB socket buffer, 4-cylinder warm pool, and SSH 4-cylinder pool
        assertEquals(524_288, LocalTunnelEngine.HIGH_SPEED_SOCKET_BUFFER_BYTES);
        assertEquals(4, LocalTunnelEngine.MAX_WARM_POOL_SIZE);
        assertEquals(4, com.github.vortexvpn.tunnel.SshTunnelEngine.MAX_SSH_CYLINDERS);

        // 3. Verify V8 Turbo Reconnect Backoff (1.5s base -> 30s cap)
        assertEquals(1500L, VortexVpnService.computeV8TurboReconnectDelayMs(0, 0, 0L));
        assertEquals(3000L, VortexVpnService.computeV8TurboReconnectDelayMs(1, 0, 0L));
        assertEquals(6000L, VortexVpnService.computeV8TurboReconnectDelayMs(2, 0, 0L));
        assertEquals(30000L, VortexVpnService.computeV8TurboReconnectDelayMs(10, 0, 0L));

        // 4. Verify HevSocks5Pipeline Adaptive Ring-Buffer Write Coalescing
        byte[] burstData = new byte[32_768];
        for (int i = 0; i < burstData.length; i++) {
            burstData[i] = (byte) ((i * 31 + 7) & 0xFF);
        }
        // InputStream that returns 1024 bytes per read() while reporting remaining bytes in available()
        ByteArrayInputStream rawBais = new ByteArrayInputStream(burstData) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 1024));
            }
        };
        byte[] coalesceBuf = new byte[LocalTunnelEngine.RELAY_BUFFER_SIZE];
        int coalescedLen = com.github.vortexvpn.tunnel.HevSocks5Pipeline.readCoalescedBurst(
                rawBais, coalesceBuf, com.github.vortexvpn.tunnel.HevSocks5Pipeline.COALESCE_HIGH_WATERMARK);
        assertEquals("readCoalescedBurst must coalesce all 32x 1KB reads into a single 32KB burst",
                burstData.length, coalescedLen);
        byte[] actualCoalesced = new byte[coalescedLen];
        System.arraycopy(coalesceBuf, 0, actualCoalesced, 0, coalescedLen);
        assertArrayEquals(burstData, actualCoalesced);

        // 5. Verify HevSocks5Pipeline Zero-Allocation Word-Aligned WebSocket Frame Masking
        byte[] originalPayload = "HevSocks5Tunnel_V8_ZeroAlloc_Masking_Test_1234567890!".getBytes(StandardCharsets.US_ASCII);
        byte[] scratch = originalPayload.clone();
        byte[] maskKey = new byte[]{(byte) 0xA5, (byte) 0x5A, (byte) 0xF0, (byte) 0x0F};
        ByteArrayOutputStream framedWsOut = new ByteArrayOutputStream();
        com.github.vortexvpn.tunnel.HevSocks5Pipeline.writeMaskedWebSocketFrameDirect(
                framedWsOut, 0x2, scratch, 0, scratch.length, maskKey, new Object());
        byte[] frameBytes = framedWsOut.toByteArray();
        assertEquals((byte) 0x82, frameBytes[0]);
        assertEquals((byte) (0x80 | originalPayload.length), frameBytes[1]);
        byte[] unmasked = new byte[originalPayload.length];
        System.arraycopy(frameBytes, 6, unmasked, 0, originalPayload.length);
        com.github.vortexvpn.tunnel.HevSocks5Pipeline.maskInPlaceFast(unmasked, 0, unmasked.length, maskKey);
        assertArrayEquals("Unmasked payload must match original byte-for-byte", originalPayload, unmasked);

        // 6. Verify HevSocks5Pipeline RFC 1928 SOCKS5 UDP ASSOCIATE packet framing & live UDP relay
        byte[] dnsQueryPayload = new byte[]{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00};
        byte[] socks5UdpPkt = com.github.vortexvpn.tunnel.HevSocks5Pipeline.buildSocks5UdpPacket(
                "1.1.1.1", 53, dnsQueryPayload, 0, dnsQueryPayload.length);
        com.github.vortexvpn.tunnel.HevSocks5Pipeline.Socks5UdpPacket parsedPkt =
                com.github.vortexvpn.tunnel.HevSocks5Pipeline.parseSocks5UdpPacket(socks5UdpPkt, 0, socks5UdpPkt.length);
        assertNotNull(parsedPkt);
        assertEquals("1.1.1.1", parsedPkt.host);
        assertEquals(53, parsedPkt.port);
        assertArrayEquals(dnsQueryPayload, parsedPkt.extractPayload());

        try (ServerSocket tcpCtrlServer = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int ctrlPort = tcpCtrlServer.getLocalPort();
            Thread serverThread = new Thread(() -> {
                try (Socket ctrl = tcpCtrlServer.accept()) {
                    com.github.vortexvpn.tunnel.HevSocks5Pipeline.handleSocks5UdpAssociate(
                            ctrl,
                            ctrl.getOutputStream(),
                            ctrl.getInputStream(),
                            (host, port, payload, timeoutMs) -> {
                                String replyStr = "UDP_ECHO:" + host + ":" + port + ":" + new String(payload, StandardCharsets.US_ASCII);
                                return replyStr.getBytes(StandardCharsets.US_ASCII);
                            }
                    );
                } catch (Exception ignored) {
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket ctrlClient = new Socket("127.0.0.1", ctrlPort);
                 java.net.DatagramSocket udpClient = new java.net.DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
                ctrlClient.setSoTimeout(3000);
                udpClient.setSoTimeout(3000);
                DataInputStream ctrlIn = new DataInputStream(ctrlClient.getInputStream());
                byte[] assocReply = new byte[10];
                ctrlIn.readFully(assocReply);
                assertEquals(0x05, assocReply[0]);
                assertEquals(0x00, assocReply[1]);
                int relayUdpPort = ((assocReply[8] & 0xFF) << 8) | (assocReply[9] & 0xFF);
                assertTrue(relayUdpPort > 0);

                byte[] msg = "QUIC_PING".getBytes(StandardCharsets.US_ASCII);
                byte[] wrapped = com.github.vortexvpn.tunnel.HevSocks5Pipeline.buildSocks5UdpPacket(
                        "dns.google", 443, msg, 0, msg.length);
                java.net.DatagramPacket dpSend = new java.net.DatagramPacket(
                        wrapped, wrapped.length, InetAddress.getByName("127.0.0.1"), relayUdpPort);
                udpClient.send(dpSend);

                byte[] recvBuf = new byte[512];
                java.net.DatagramPacket dpRecv = new java.net.DatagramPacket(recvBuf, recvBuf.length);
                udpClient.receive(dpRecv);
                com.github.vortexvpn.tunnel.HevSocks5Pipeline.Socks5UdpPacket decoded =
                        com.github.vortexvpn.tunnel.HevSocks5Pipeline.parseSocks5UdpPacket(
                                dpRecv.getData(), dpRecv.getOffset(), dpRecv.getLength());
                assertNotNull(decoded);
                assertEquals("UDP_ECHO:dns.google:443:QUIC_PING",
                        new String(decoded.extractPayload(), StandardCharsets.US_ASCII));
            }
        }
    }

    @Test
    public void testAll37UserProvidedLinksImportRoundTripAndConnectionPlanning() throws Exception {
        String[] allUserLinksWithCopySuffix = new String[]{
                // ━━━━ VLESS (17 links) ━━━━
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?path=%2Fvless&security=tls&host=ben.northsmarty.co.uk&type=ws&sni=ben.northsmarty.co.uk#Trial-ALL573👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:80?path=%2Fvless&security=none&host=ben.northsmarty.co.uk&type=ws#Trial-ALL573👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?mode=gun&security=tls&type=grpc&serviceName=vless-grpc&sni=ben.northsmarty.co.uk#Trial-ALL573-gRPC👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?encryption=none&type=xhttp&path=%2Fvless-xhttp&security=tls&sni=ben.northsmarty.co.uk&mode=auto#Trial-ALL573-XHTTP👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:80?encryption=none&type=xhttp&path=%2Fvless-xhttp&mode=packet-up#Trial-ALL573-XHTTP-80👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?encryption=none&type=xhttp&path=%2Fvless-xhttp&security=tls&sni=ben.northsmarty.co.uk&mode=stream-up#Trial-ALL573-XHTTP-StreamUp👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?encryption=none&type=xhttp&path=%2Fvless-xhttp&security=tls&sni=ben.northsmarty.co.uk&mode=stream-one#Trial-ALL573-XHTTP-StreamOne👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:80?encryption=none&type=httpupgrade&path=%2Fvless-httpupgrade&host=ben.northsmarty.co.uk#Trial-ALL573-HTTPUpgrade👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?encryption=none&type=httpupgrade&path=%2Fvless-httpupgrade&security=tls&sni=ben.northsmarty.co.uk&host=ben.northsmarty.co.uk#Trial-ALL573-HTTPUpgrade-TLS👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?security=reality&pbk=5ygLowZPo0QesRttZc74xpXsDziQdrlrFmckxbfutiQ&fp=chrome&sni=www.apple.com&sid=60d2db58441ab7ac&spx=%2F&type=tcp&flow=xtls-rprx-vision#Trial-ALL573-Reality👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?security=reality&pbk=5ygLowZPo0QesRttZc74xpXsDziQdrlrFmckxbfutiQ&fp=chrome&sni=www.google.com&sid=7e75325d13fb8261&spx=%2F&type=xhttp&path=%2Fvless-reality-xhttp&mode=auto#Trial-ALL573-Reality-XHTTP👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:443?security=reality&pbk=5ygLowZPo0QesRttZc74xpXsDziQdrlrFmckxbfutiQ&fp=chrome&sni=ben.northsmarty.co.uk&sid=a1b2c3d4e5f60718&spx=%2F&type=tcp&flow=xtls-rprx-vision#Trial-ALL573-Reality-Decoy👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:40001?encryption=none&security=none&type=kcp&headerType=wechat-video&seed=mkcp-seed#Trial-ALL573-mKCP-WeChat👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:40002?encryption=none&security=none&type=kcp&headerType=srtp&seed=mkcp-seed#Trial-ALL573-mKCP-SRTP👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:40003?encryption=none&security=none&type=kcp&headerType=utp&seed=mkcp-seed#Trial-ALL573-mKCP-uTP👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:40004?encryption=none&security=none&type=kcp&headerType=dtls&seed=mkcp-seed#Trial-ALL573-mKCP-DTLS👆 Config to copy",
                "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@ben.northsmarty.co.uk:40005?encryption=none&security=none&type=kcp&headerType=wireguard&seed=mkcp-seed#Trial-ALL573-mKCP-WG👆 Config to copy",

                // ━━━━ VMESS (7 links) ━━━━
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczIiwiYWRkIjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicG9ydCI6IjQ0MyIsImlkIjoiN2IxNWM0ZWMtNjc5NS00NzYzLWFmZDktYzYzOGY0MThiZmIxIiwiYWlkIjoiMCIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicGF0aCI6Ii92bWVzcyIsInRscyI6InRscyJ9👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczIiwiYWRkIjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicG9ydCI6IjgwIiwiaWQiOiI3YjE1YzRlYy02Nzk1LTQ3NjMtYWZkOS1jNjM4ZjQxOGJmYjEiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJiZW4ubm9ydGhzbWFydHkuY28udWsiLCJwYXRoIjoiL3ZtZXNzIiwidGxzIjoibm9uZSJ9👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczLWdSUEMiLCJhZGQiOiJiZW4ubm9ydGhzbWFydHkuY28udWsiLCJwb3J0IjoiNDQzIiwiaWQiOiI3YjE1YzRlYy02Nzk1LTQ3NjMtYWZkOS1jNjM4ZjQxOGJmYjEiLCJhaWQiOiIwIiwibmV0IjoiZ3JwYyIsInR5cGUiOiJub25lIiwiaG9zdCI6IiIsInBhdGgiOiJ2bWVzcy1ncnBjIiwidGxzIjoidGxzIn0=👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczLVhIVFRQIiwiYWRkIjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicG9ydCI6IjQ0MyIsImlkIjoiN2IxNWM0ZWMtNjc5NS00NzYzLWFmZDktYzYzOGY0MThiZmIxIiwiYWlkIjoiMCIsIm5ldCI6InhodHRwIiwidHlwZSI6ImF1dG8iLCJob3N0IjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicGF0aCI6Ii92bWVzcy14aHR0cCIsInRscyI6InRscyIsInNuaSI6ImJlbi5ub3J0aHNtYXJ0eS5jby51ayJ9👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczLVhIVFRQLTgwIiwiYWRkIjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicG9ydCI6IjgwIiwiaWQiOiI3YjE1YzRlYy02Nzk1LTQ3NjMtYWZkOS1jNjM4ZjQxOGJmYjEiLCJhaWQiOiIwIiwibmV0IjoieGh0dHAiLCJ0eXBlIjoicGFja2V0LXVwIiwiaG9zdCI6ImJlbi5ub3J0aHNtYXJ0eS5jby51ayIsInBhdGgiOiIvdnNlc3MteGh0dHAiLCJ0bHMiOiJub25lIn0=👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczLUhUVFBVcGdyYWRlIiwiYWRkIjoiYmVuLm5vcnRoc21hcnR5LmNvLnVrIiwicG9ydCI6IjgwIiwiaWQiOiI3YjE1YzRlYy02Nzk1LTQ3NjMtYWZkOS1jNjM4ZjQxOGJmYjEiLCJhaWQiOiIwIiwibmV0IjoiaHR0cHVwZ3JhZGUiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJiZW4ubm9ydGhzbWFydHkuY28udWsiLCJwYXRoIjoiL3ZtZXNzLWh0dHB1cGdyYWRlIiwidGxzIjoibm9uZSJ9👆 Config to copy",
                "vmess://eyJ2IjoiMiIsInBzIjoiVHJpYWwtQUxMNTczLUhUVFBVcGdyYWRlLVRMUyIsImFkZCI6ImJlbi5ub3J0aHNtYXJ0eS5jby51ayIsInBvcnQiOiI0NDMiLCJpZCI6IjdiMTVjNGVjLTY3OTUtNDc2My1hZmQ5LWM2MzhmNDE4YmZiMSIsImFpZCI6IjAiLCJuZXQiOiJodHRwdXBncmFkZSIsInR5cGUiOiJub25lIiwiaG9zdCI6ImJlbi5ub3J0aHNtYXJ0eS5jby51ayIsInBhdGgiOiIvdm1lc3MtaHR0cHVwZ3JhZGUiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJiZW4ubm9ydGhzbWFydHkuY28udWsifQ==👆 Config to copy",

                // ━━━━ TROJAN (9 links) ━━━━
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:443?path=%2Ftrojan&security=tls&host=ben.northsmarty.co.uk&type=ws&sni=ben.northsmarty.co.uk#Trial-ALL573👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:80?path=%2Ftrojan&security=none&host=ben.northsmarty.co.uk&type=ws#Trial-ALL573👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:443?security=tls&sni=ben.northsmarty.co.uk&type=tcp#Trial-ALL573-TCP👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:80?security=none&type=tcp&headerType=http&path=%2Ftrojan-tcp-http&host=ben.northsmarty.co.uk#Trial-ALL573-TCP-HTTP👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:443?mode=gun&security=tls&type=grpc&serviceName=trojan-grpc&sni=ben.northsmarty.co.uk#Trial-ALL573-gRPC👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:443?type=xhttp&path=%2Ftrojan-xhttp&security=tls&sni=ben.northsmarty.co.uk&mode=auto#Trial-ALL573-XHTTP👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:80?type=xhttp&path=%2Ftrojan-xhttp&security=none&mode=packet-up#Trial-ALL573-XHTTP-80👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:80?type=httpupgrade&path=%2Ftrojan-httpupgrade&security=none&host=ben.northsmarty.co.uk#Trial-ALL573-HTTPUpgrade👆 Config to copy",
                "trojan://Gs2Dw9QGHP@ben.northsmarty.co.uk:443?type=httpupgrade&path=%2Ftrojan-httpupgrade&security=tls&sni=ben.northsmarty.co.uk&host=ben.northsmarty.co.uk#Trial-ALL573-HTTPUpgrade-TLS👆 Config to copy",

                // ━━━━ SHADOWSOCKS (3 links) ━━━━
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpHczJEdzlRR0hQ@ben.northsmarty.co.uk:443?path=%2Fshadowsocks&security=tls&host=ben.northsmarty.co.uk&type=ws#Trial-ALL573👆 Config to copy",
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpHczJEdzlRR0hQ@ben.northsmarty.co.uk:80?path=%2Fshadowsocks&security=none&host=ben.northsmarty.co.uk&type=ws#Trial-ALL573👆 Config to copy",
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpHczJEdzlRR0hQ@ben.northsmarty.co.uk:443?mode=gun&security=tls&type=grpc&serviceName=shadowsocks-grpc#Trial-ALL573-gRPC👆 Config to copy",

                // ━━━━ WIREGUARD (1 link) ━━━━
                "wireguard://8B5i37wG-t1x7pR5jU8zV9wL0xY2kM4nN6bC8vX1zA4=@ben.northsmarty.co.uk:51820?address=10.20.0.9%2F32&publickey=o_v4qce2G1j5d4C56E1i4v3l82A9C3a2D4f6H8j0L2k%3D&privatekey=8B5i37wG-t1x7pR5jU8zV9wL0xY2kM4nN6bC8vX1zA4%3D&mtu=1420#Trial-ALL573-WireGuard👆 Config to copy"
        };

        assertEquals(37, allUserLinksWithCopySuffix.length);
        com.google.gson.Gson gson = new com.google.gson.Gson();

        StringBuilder fullFormattedBlock = new StringBuilder();
        fullFormattedBlock.append("━━━━ VLESS ━━━━\n\n");

        for (int i = 0; i < allUserLinksWithCopySuffix.length; i++) {
            String rawLink = allUserLinksWithCopySuffix[i];
            fullFormattedBlock.append("🔗 Link #").append(i + 1).append(" :\n").append(rawLink).append("\n\n");

            // 1. Parse each link individually through ShareLinkRegistry & ShareEngine
            com.github.vortexvpn.database.Proxy proxy = com.github.vortexvpn.service.sharelink.ShareLinkRegistry.parse(rawLink);
            assertNotNull("Link #" + (i + 1) + " must parse to a non-null Proxy", proxy);
            assertFalse("Link #" + (i + 1) + " label must not contain 'Config to copy' suffix, got: " + proxy.label,
                    proxy.label.contains("Config to copy") || proxy.label.contains("👆"));

            Outbound<?> outbound = VortexVpnService.parseTypedOutbound(gson, proxy.protocol, proxy.config);
            assertNotNull("Link #" + (i + 1) + " must deserialize to a typed Outbound", outbound);

            // Verify endpoint extraction works for every protocol (including WireGuard)
            android.util.Pair<String, Integer> ep = VortexVpnService.extractEndpointFromOutbound(outbound, proxy.protocol);
            assertNotNull("Link #" + (i + 1) + " must extract a valid endpoint", ep);
            assertEquals("ben.northsmarty.co.uk", ep.first);

            // Verify layer planning and host/SNI/authority preservation
            String origNet = (outbound.streamSettings != null && outbound.streamSettings.network != null)
                    ? outbound.streamSettings.network : "tcp";
            String origSec = (outbound.streamSettings != null && outbound.streamSettings.security != null)
                    ? outbound.streamSettings.security : "none";
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                    proxy.protocol, origNet, origSec, outbound.vortexTunnel);
            assertNotNull(plan);

            // gRPC and XHTTP without custom payload/proxy/fragment must use DIRECT mode so libvortexcore.so handles h2 / SplitHTTP natively
            if ("grpc".equals(origNet) || "xhttp".equals(origNet)) {
                assertEquals("gRPC and XHTTP links must use ConnectionMode.DIRECT so Xray-core owns native h2/SplitHTTP",
                        LocalTunnelEngine.ConnectionMode.DIRECT, plan.mode);
                assertFalse(plan.useTls);
                assertEquals(origNet, plan.effectiveXrayNetwork);
                assertEquals(origSec, plan.effectiveXraySecurity);
            }

            // Preserve Host, SNI, and gRPC authority before IP resolution
            VortexVpnService.preserveHostAndSniBeforeResolve(outbound, ep.first);
            if ("grpc".equals(origNet)) {
                assertNotNull(outbound.streamSettings.grpcSettings);
                assertFalse("gRPC serviceName must be non-empty for link #" + (i + 1),
                        outbound.streamSettings.grpcSettings.serviceName == null || outbound.streamSettings.grpcSettings.serviceName.isEmpty());
                assertEquals("gRPC authority must be preserved before IP resolution for link #" + (i + 1),
                        "ben.northsmarty.co.uk", outbound.streamSettings.grpcSettings.authority);
            } else if ("xhttp".equals(origNet)) {
                assertNotNull(outbound.streamSettings.xHttpSettings);
                assertFalse("XHTTP path must be non-empty for link #" + (i + 1),
                        outbound.streamSettings.xHttpSettings.path == null || outbound.streamSettings.xHttpSettings.path.isEmpty());
                assertFalse("XHTTP host must be preserved before IP resolution for link #" + (i + 1),
                        outbound.streamSettings.xHttpSettings.host == null || outbound.streamSettings.xHttpSettings.host.isEmpty());
            } else if ("kcp".equals(origNet)) {
                assertNotNull(outbound.streamSettings.kcpSettings);
                assertNotNull("mKCP finalmask must be populated for link #" + (i + 1), outbound.streamSettings.finalmask);
                com.google.gson.JsonArray udpMasks = outbound.streamSettings.finalmask.getAsJsonArray("udp");
                assertNotNull(udpMasks);
                assertTrue(udpMasks.size() >= 2);
                com.google.gson.JsonObject headerMask = udpMasks.get(0).getAsJsonObject();
                assertEquals("mkcp-legacy must be used for mKCP header obfuscation",
                        "mkcp-legacy", headerMask.get("type").getAsString());
                com.google.gson.JsonObject maskSettings = headerMask.getAsJsonObject("settings");
                assertNotNull("mckpLegacy settings must be non-null for link #" + (i + 1), maskSettings);
                String hdrType = maskSettings.get("header").getAsString();
                assertFalse("mckpLegacy.header must be populated (wechat/srtp/utp/dtls/wireguard)",
                        hdrType == null || hdrType.isEmpty());
            }

            // Check specific protocol details
            if ("shadowsocks".equals(proxy.protocol)) {
                @SuppressWarnings("unchecked")
                Outbound<com.github.vortexvpn.xrayconfig.ShadowsocksSettings> ssOb =
                        (Outbound<com.github.vortexvpn.xrayconfig.ShadowsocksSettings>) outbound;
                assertEquals("chacha20-ietf-poly1305", ssOb.settings.servers.get(0).method);
                assertEquals("Gs2Dw9QGHP", ssOb.settings.servers.get(0).password);
                assertTrue("Shadowsocks streamSettings must be ws or grpc",
                        "ws".equals(origNet) || "grpc".equals(origNet));
                if ("tls".equals(origSec)) {
                    assertNotNull(outbound.streamSettings.tlsSettings);
                    assertEquals("ben.northsmarty.co.uk", outbound.streamSettings.tlsSettings.serverName);
                }
            } else if ("wireguard".equals(proxy.protocol)) {
                @SuppressWarnings("unchecked")
                Outbound<com.github.vortexvpn.xrayconfig.WireguardSettings> wgOb =
                        (Outbound<com.github.vortexvpn.xrayconfig.WireguardSettings>) outbound;
                assertEquals(1420, wgOb.settings.mtu);
                assertTrue(wgOb.settings.address.contains("10.20.0.9/32"));
                assertEquals(1, wgOb.settings.peers.size());
                assertEquals("ben.northsmarty.co.uk:51820", wgOb.settings.peers.get(0).endpoint);
                // Verify both private and public keys are normalized so com.wireguard.crypto.Key.fromBase64 accepts them
                com.wireguard.crypto.Key privKey = com.wireguard.crypto.Key.fromBase64(wgOb.settings.secretKey);
                com.wireguard.crypto.Key pubKey = com.wireguard.crypto.Key.fromBase64(wgOb.settings.peers.get(0).publicKey);
                assertNotNull(privKey);
                assertNotNull(pubKey);
            } else if (i == 27) { // Trojan TCP-80-HTTP link
                assertEquals("trojan", proxy.protocol);
                assertEquals("tcp", origNet);
                assertEquals("none", origSec);
                assertNotNull(outbound.streamSettings.rawSettings);
                assertNotNull(outbound.streamSettings.rawSettings.header);
                assertEquals("http", outbound.streamSettings.rawSettings.header.type);
                assertNotNull(outbound.streamSettings.rawSettings.header.request);
                assertEquals("/trojan-tcp-http", outbound.streamSettings.rawSettings.header.request.path.get(0));
                assertEquals("ben.northsmarty.co.uk", outbound.streamSettings.rawSettings.header.request.headers.get("Host"));
            }

            // Verify lossless round-trip marshaling and re-parsing
            String marshaled = com.github.vortexvpn.service.sharelink.ShareLinkRegistry.marshal(proxy);
            assertNotNull(marshaled);
            com.github.vortexvpn.database.Proxy reparsed =
                    com.github.vortexvpn.service.sharing.ShareEngine.parseAnyText(marshaled).toProxies().get(0);
            assertTrue("Round-tripped link #" + (i + 1) + " (" + proxy.label + ") must be semantically equivalent",
                    com.github.vortexvpn.service.sharing.ShareValidator.areProxiesEquivalent(proxy, reparsed));
        }

        // Append OpenClash https:// links at the bottom of the block (just like the user's message)
        fullFormattedBlock.append("━━━━ OpenClash Links ━━━━\n\n")
                .append("📁 VLESS OpenClash :\nhttps://ben.northsmarty.co.uk:81/vless-Trial-ALL573.txt👆 Config to copy\n\n")
                .append("📁 VMESS OpenClash :\nhttps://ben.northsmarty.co.uk:81/vmess-Trial-ALL573.txt👆 Config to copy\n\n")
                .append("📁 TROJAN OpenClash :\nhttps://ben.northsmarty.co.uk:81/trojan-Trial-ALL573.txt👆 Config to copy\n");

        // 2. Parse the entire multi-line block at once via ShareEngine.parseAnyText
        com.github.vortexvpn.service.sharing.SharePayload batchPayload =
                com.github.vortexvpn.service.sharing.ShareEngine.parseAnyText(fullFormattedBlock.toString());
        assertNotNull(batchPayload);
        assertEquals("Full formatted text block must import all 37 VPN share links while ignoring headers and OpenClash https:// URLs",
                37, batchPayload.profiles.size());
    }

    @Test
    public void testCarrierBugHostTrojanGrpcAllowInsecureAndSslipInstantResolution() throws Exception {
        String userLink = "trojan://7b15c4ec-6795-4763-afd9-c638f418bfb1@eapi.stc.com.sa.172.239.124.4.sslip.io:443"
                + "?type=grpc&serviceName=trojan-grpc&mode=gun&security=tls&sni=eapi.stc.com.sa"
                + "&fp=chrome&alpn=h2%2Chttp%2F1.1&allowInsecure=1#Trial-ALL573";

        // 1. Verify instant 0ms zero-DNS extraction for *.sslip.io / *.nip.io / *.xip.io / *.traefik.me
        InetAddress extracted = LocalTunnelEngine.extractEmbeddedWildcardIp("eapi.stc.com.sa.172.239.124.4.sslip.io");
        assertNotNull("Wildcard sslip.io domain must extract embedded IPv4 with zero DNS delay", extracted);
        assertEquals("172.239.124.4", extracted.getHostAddress());

        InetAddress dashedExtracted = LocalTunnelEngine.extractEmbeddedWildcardIp("eapi.stc.com.sa.172-239-124-4.nip.io");
        assertNotNull(dashedExtracted);
        assertEquals("172.239.124.4", dashedExtracted.getHostAddress());

        InetAddress resolved = LocalTunnelEngine.resolveHostAddress("eapi.stc.com.sa.172.239.124.4.sslip.io");
        assertNotNull(resolved);
        assertEquals("172.239.124.4", resolved.getHostAddress());

        // 2. Parse the user's Trojan gRPC carrier bug-host link with allowInsecure=1
        com.github.vortexvpn.database.Proxy proxy =
                com.github.vortexvpn.service.sharelink.ShareLinkRegistry.parse(userLink);
        assertNotNull(proxy);
        assertEquals("trojan", proxy.protocol);
        assertEquals("Trial-ALL573", proxy.label);

        // Verify raw parsed JSON outbound streamSettings.tlsSettings has removed 'allowInsecure'
        // and replaced it with 'pinnedPeerCertSha256' (pcs) and 'verifyPeerCertByName' (vcn)
        com.google.gson.JsonObject parsedProxyJson = com.google.gson.JsonParser.parseString(proxy.config).getAsJsonObject();
        com.google.gson.JsonObject parsedTlsJson = parsedProxyJson.getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings");
        assertFalse("Parsed JSON tlsSettings must not contain deprecated allowInsecure when allowInsecure=1 is detected",
                parsedTlsJson.has("allowInsecure"));
        assertTrue("Parsed JSON tlsSettings must contain pinnedPeerCertSha256 (pcs)",
                parsedTlsJson.has("pinnedPeerCertSha256"));
        assertEquals("", parsedTlsJson.get("pinnedPeerCertSha256").getAsString());
        assertTrue("Parsed JSON tlsSettings must contain verifyPeerCertByName (vcn)",
                parsedTlsJson.has("verifyPeerCertByName"));
        assertEquals("eapi.stc.com.sa", parsedTlsJson.get("verifyPeerCertByName").getAsString());

        // Also verify VLESS URI with allowInsecure=1 applies pinnedPeerCertSha256 (pcs) and verifyPeerCertByName (vcn)
        String vlessInsecureLink = "vless://7b15c4ec-6795-4763-afd9-c638f418bfb1@eapi.stc.com.sa.172.239.124.4.sslip.io:443"
                + "?type=grpc&serviceName=vless-grpc&mode=gun&security=tls&sni=eapi.stc.com.sa&allowInsecure=1#VLESS-STC";
        com.github.vortexvpn.database.Proxy vlessProxy =
                com.github.vortexvpn.service.sharelink.ShareLinkRegistry.parse(vlessInsecureLink);
        com.google.gson.JsonObject vlessTlsJson = com.google.gson.JsonParser.parseString(vlessProxy.config)
                .getAsJsonObject().getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings");
        assertFalse("VLESS JSON tlsSettings must not contain deprecated allowInsecure", vlessTlsJson.has("allowInsecure"));
        assertEquals("", vlessTlsJson.get("pinnedPeerCertSha256").getAsString());
        assertEquals("eapi.stc.com.sa", vlessTlsJson.get("verifyPeerCertByName").getAsString());

        Gson gson = new Gson();
        Outbound<?> outbound = VortexVpnService.parseTypedOutbound(gson, proxy.protocol, proxy.config);
        assertNotNull(outbound);
        assertNotNull(outbound.streamSettings);
        assertEquals("grpc", outbound.streamSettings.network);
        assertEquals("tls", outbound.streamSettings.security);
        assertNotNull(outbound.streamSettings.tlsSettings);
        assertEquals("eapi.stc.com.sa", outbound.streamSettings.tlsSettings.serverName);
        assertEquals("chrome", outbound.streamSettings.tlsSettings.fingerprint);
        assertNull("allowInsecure must be null when allowInsecure=1 is migrated to pcs and vcn",
                outbound.streamSettings.tlsSettings.allowInsecure);
        assertEquals("", outbound.streamSettings.tlsSettings.pinnedPeerCertSha256);
        assertEquals("eapi.stc.com.sa", outbound.streamSettings.tlsSettings.verifyPeerCertByName);

        // 3. Preserve Host/SNI/gRPC authority and redirect endpoint to resolved IP (172.239.124.4)
        android.util.Pair<String, Integer> ep = VortexVpnService.extractEndpointFromOutbound(outbound, proxy.protocol);
        assertNotNull(ep);
        assertEquals("eapi.stc.com.sa.172.239.124.4.sslip.io", ep.first);
        assertEquals(Integer.valueOf(443), ep.second);

        VortexVpnService.preserveHostAndSniBeforeResolve(outbound, ep.first);
        VortexVpnService.redirectOutboundToEndpoint(outbound, proxy.protocol, resolved.getHostAddress(), ep.second);

        // Even though the URL had alpn=h2,http/1.1, runtime preparation for gRPC strictly enforces alpn=["h2"]
        assertArrayEquals(new String[]{"h2"}, outbound.streamSettings.tlsSettings.alpn);
        assertEquals("eapi.stc.com.sa", outbound.streamSettings.tlsSettings.serverName);
        assertEquals("eapi.stc.com.sa", outbound.streamSettings.tlsSettings.verifyPeerCertByName);
        assertEquals("", outbound.streamSettings.tlsSettings.pinnedPeerCertSha256);
        assertEquals("eapi.stc.com.sa", outbound.streamSettings.grpcSettings.authority);
        assertEquals("trojan-grpc", outbound.streamSettings.grpcSettings.serviceName);
        assertNull("allowInsecure must be stripped before Xray v26 JSON serialization",
                outbound.streamSettings.tlsSettings.allowInsecure);

        // 4. Verify sanitizeXrayV26RemovedFields replaces allowInsecure with pcs/vcn, strips Trojan flow, and migrates http/h2/splithttp
        com.google.gson.JsonObject rootConfig = new com.google.gson.JsonObject();
        com.google.gson.JsonArray outboundsArr = new com.google.gson.JsonArray();
        com.google.gson.JsonObject rawOb = gson.toJsonTree(outbound).getAsJsonObject();
        // Simulate a legacy saved DB profile that still had "allowInsecure": true, no pcs/vcn, and Trojan "flow"
        com.google.gson.JsonObject rawTls = rawOb.getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings");
        rawTls.addProperty("allowInsecure", true);
        rawTls.remove("pinnedPeerCertSha256");
        rawTls.remove("verifyPeerCertByName");
        rawOb.getAsJsonObject("settings").getAsJsonArray("servers").get(0).getAsJsonObject().addProperty("flow", "xtls-rprx-vision");
        outboundsArr.add(rawOb);
        rootConfig.add("outbounds", outboundsArr);

        VortexVpnService.sanitizeXrayV26RemovedFields(rootConfig);
        com.google.gson.JsonObject sanitizedTls = rawOb.getAsJsonObject("streamSettings").getAsJsonObject("tlsSettings");
        assertFalse("sanitizeXrayV26RemovedFields must remove allowInsecure from tlsSettings",
                sanitizedTls.has("allowInsecure"));
        assertTrue("sanitizeXrayV26RemovedFields must populate pinnedPeerCertSha256",
                sanitizedTls.has("pinnedPeerCertSha256"));
        assertEquals("", sanitizedTls.get("pinnedPeerCertSha256").getAsString());
        assertTrue("sanitizeXrayV26RemovedFields must populate verifyPeerCertByName",
                sanitizedTls.has("verifyPeerCertByName"));
        assertEquals("eapi.stc.com.sa", sanitizedTls.get("verifyPeerCertByName").getAsString());
        assertFalse("sanitizeXrayV26RemovedFields must remove flow from Trojan server settings",
                rawOb.getAsJsonObject("settings").getAsJsonArray("servers").get(0).getAsJsonObject().has("flow"));

        // 5. Verify native libvortexcore.so (arm64-v8a, x86_64, armeabi-v7a) are built from vendored Go source in native/core
        java.io.File arm64Core = new java.io.File("build/generated/jniLibs/arm64-v8a/libvortexcore.so");
        if (!arm64Core.exists()) {
            arm64Core = new java.io.File("app/build/generated/jniLibs/arm64-v8a/libvortexcore.so");
        }
        assertTrue("Source-built arm64-v8a/libvortexcore.so must exist", arm64Core.exists());

        java.io.File x86Core = new java.io.File("build/generated/jniLibs/x86_64/libvortexcore.so");
        if (!x86Core.exists()) {
            x86Core = new java.io.File("app/build/generated/jniLibs/x86_64/libvortexcore.so");
        }
        assertTrue("Source-built x86_64/libvortexcore.so must exist", x86Core.exists());

        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(arm64Core, "r")) {
            byte[] elfHeader = new byte[20];
            raf.readFully(elfHeader);
            assertEquals("ELF magic 0x7F", (byte) 0x7F, elfHeader[0]);
            assertEquals("ELF magic 'E'", (byte) 'E', elfHeader[1]);
            assertEquals("ELF magic 'L'", (byte) 'L', elfHeader[2]);
            assertEquals("ELF magic 'F'", (byte) 'F', elfHeader[3]);
            assertEquals("ELFCLASS64", (byte) 2, elfHeader[4]);
            int eMachine = (elfHeader[18] & 0xFF) | ((elfHeader[19] & 0xFF) << 8);
            assertEquals("EM_AARCH64 (183)", 183, eMachine);
        }

        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(x86Core, "r")) {
            byte[] elfHeader = new byte[20];
            raf.readFully(elfHeader);
            assertEquals("ELF magic 0x7F", (byte) 0x7F, elfHeader[0]);
            assertEquals("ELFCLASS64", (byte) 2, elfHeader[4]);
            int eMachine = (elfHeader[18] & 0xFF) | ((elfHeader[19] & 0xFF) << 8);
            assertEquals("EM_X86_64 (62)", 62, eMachine);
        }

        java.io.File goSrcDir = new java.io.File("../native/core");
        if (!goSrcDir.exists()) {
            goSrcDir = new java.io.File("native/core");
        }
        assertTrue("Vendored native/core directory must exist", goSrcDir.isDirectory());
        assertTrue("GPL-3.0 LICENSE must exist in native/core", new java.io.File(goSrcDir, "LICENSE").isFile());
        String tlsOverlaySrc = java.nio.file.Files.readString(new java.io.File(goSrcDir, "overlays/tls_config.go").toPath());
        assertTrue("tls_config.go overlay must configure InsecureSkipVerify for custom verifyPeerCert",
                tlsOverlaySrc.contains("InsecureSkipVerify:     true"));
    }

    @Test
    public void testAirplaneModeAndCellularResilienceAndQuickPopupEvents() {
        assertNotNull(VortexVpnService.ConnectionPhase.valueOf("PAUSED_AIRPLANE_MODE"));
        assertNotNull(VortexVpnService.ConnectionPhase.valueOf("WAITING_FOR_NETWORK"));

        assertNotNull(VortexVpnService.QuickPopupEvent.valueOf("CONNECTED_SUCCESS"));
        assertNotNull(VortexVpnService.QuickPopupEvent.valueOf("CONNECTION_FAILED_RETRYING"));
        assertNotNull(VortexVpnService.QuickPopupEvent.valueOf("PAUSED_AIRPLANE_MODE"));
        assertNotNull(VortexVpnService.QuickPopupEvent.valueOf("NETWORK_RESTORED_RESUMING"));
        assertFalse(VortexVpnService.isAirplaneModeActive(null));
    }

    @Test
    public void testFiveSecondVtxWatchdogAndAntiIdleTransportInjection() {
        // 1. Verify 5-second VTX Watchdog & Anti-Idle constants
        assertEquals("VTX Watchdog timer must validate tunnel state every 5 seconds",
                5L, VortexVpnService.WATCHDOG_INTERVAL_SECONDS);
        assertEquals("VTX Watchdog anti-idle quiet window must be 4000ms (4s)",
                4_000L, VortexVpnService.WATCHDOG_ANTI_IDLE_QUIET_WINDOW_MS);
        assertEquals(60, VortexVpnService.GRPC_ANTI_IDLE_TIMEOUT_SECONDS);
        assertEquals(10, VortexVpnService.GRPC_HEALTH_CHECK_TIMEOUT_SECONDS);
        assertEquals(5, VortexVpnService.WS_ANTI_IDLE_HEARTBEAT_SECONDS);

        // 2. Verify 5s Watchdog triggers automatic reconnection when tunnel is down and active network is detected
        VortexVpnService service = new VortexVpnService();
        assertEquals(0L, service.getWatchdogValidationCount());
        assertEquals(0L, service.getWatchdogAutoReconnectTriggers());

        service.runWatchdogValidationCycle();
        assertEquals("Watchdog validation count must increment on cycle",
                1L, service.getWatchdogValidationCount());
        assertEquals("Watchdog must trigger automatic reconnection when tunnel is down and active network is detected",
                1L, service.getWatchdogAutoReconnectTriggers());
        assertEquals("Service phase must transition to RECONNECTING when watchdog triggers auto-reconnect",
                VortexVpnService.ConnectionPhase.RECONNECTING, service.getConnectionPhase());

        // 3. Verify gRPC and WebSocket anti-idle injection in sanitizeXrayV26RemovedFields
        com.google.gson.JsonObject rootConfig = new com.google.gson.JsonObject();
        com.google.gson.JsonArray outbounds = new com.google.gson.JsonArray();

        com.google.gson.JsonObject grpcOb = new com.google.gson.JsonObject();
        grpcOb.addProperty("protocol", "trojan");
        com.google.gson.JsonObject grpcStream = new com.google.gson.JsonObject();
        grpcStream.addProperty("network", "grpc");
        grpcStream.addProperty("security", "tls");
        com.google.gson.JsonObject grpcSettings = new com.google.gson.JsonObject();
        grpcSettings.addProperty("serviceName", "trojan-grpc");
        grpcStream.add("grpcSettings", grpcSettings);
        grpcOb.add("streamSettings", grpcStream);
        outbounds.add(grpcOb);

        com.google.gson.JsonObject wsOb = new com.google.gson.JsonObject();
        wsOb.addProperty("protocol", "vless");
        com.google.gson.JsonObject wsStream = new com.google.gson.JsonObject();
        wsStream.addProperty("network", "ws");
        com.google.gson.JsonObject wsSettings = new com.google.gson.JsonObject();
        wsSettings.addProperty("path", "/vless");
        wsSettings.addProperty("heartbeatPeriod", 8);
        wsStream.add("wsSettings", wsSettings);
        wsOb.add("streamSettings", wsStream);
        outbounds.add(wsOb);

        rootConfig.add("outbounds", outbounds);
        VortexVpnService.sanitizeXrayV26RemovedFields(rootConfig);

        com.google.gson.JsonObject sanitizedGrpc = grpcOb.getAsJsonObject("streamSettings").getAsJsonObject("grpcSettings");
        assertEquals(60, sanitizedGrpc.get("idle_timeout").getAsInt());
        assertEquals(10, sanitizedGrpc.get("health_check_timeout").getAsInt());
        assertTrue("gRPC permit_without_stream must be true so HTTP/2 PING frames prevent idle state",
                sanitizedGrpc.get("permit_without_stream").getAsBoolean());

        com.google.gson.JsonObject sanitizedWs = wsOb.getAsJsonObject("streamSettings").getAsJsonObject("wsSettings");
        assertEquals("WebSocket heartbeatPeriod must be tightened to 5s to prevent idle state",
                5, sanitizedWs.get("heartbeatPeriod").getAsInt());
    }

    @Test
    public void testLocalizedOneSecondTransitionNotifierAndDynamicWatchdogBackoffAndAirplaneModeAndRapidKeyExchange() {
        // 1. Verify 1-Second (1000ms) Localized Transition Notification Service (English & Arabic)
        assertEquals(1_000L, com.github.vortexvpn.service.VortexTransitionNotificationService.NOTIFICATION_DURATION_MS);

        assertEquals("Connected Successfully",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "en", VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS));
        assertEquals("تم الاتصال بنجاح",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "ar", VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS));

        assertEquals("Connection Failed — Retrying…",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "en", VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING));
        assertEquals("فشل الاتصال — جارٍ إعادة المحاولة…",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "ar", VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING));

        VortexVpnService service = new VortexVpnService();
        service.dispatchQuickPopupEvent(VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS, 0);
        com.github.vortexvpn.service.VortexTransitionNotificationService.TransitionNotificationRecord connectedRec =
                service.getTransitionNotificationService().getLastRecord();
        assertNotNull(connectedRec);
        assertEquals(VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS, connectedRec.event);
        assertEquals(1_000L, connectedRec.durationMs);

        service.dispatchQuickPopupEvent(VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING, 2);
        com.github.vortexvpn.service.VortexTransitionNotificationService.TransitionNotificationRecord failedRec =
                service.getTransitionNotificationService().getLastRecord();
        assertNotNull(failedRec);
        assertEquals(VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING, failedRec.event);
        assertEquals(1_000L, failedRec.durationMs);
        assertEquals(2, failedRec.attemptNumber);

        // 2. Verify 5-Second Watchdog Dynamic Backoff Strategy during consistent background operation
        assertEquals("Foreground operation must always poll every 5s",
                5L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(false, true, 20));
        assertEquals("Disconnected tunnel must always poll every 5s",
                5L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(true, false, 20));
        assertEquals("Initial background cycles (<3) must poll every 5s",
                5L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(true, true, 2));
        assertEquals("Consistent background operation (3..5 cycles) must back off to 10s",
                10L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(true, true, 3));
        assertEquals("Consistent background operation (6..11 cycles) must back off to 15s",
                15L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(true, true, 6));
        assertEquals("Long consistent background operation (12+ cycles) must back off to 30s to save battery",
                30L, VortexVpnService.computeDynamicWatchdogIntervalSeconds(true, true, 12));

        service.setBackgroundOperationState(true);
        assertTrue(service.isInBackgroundOperation());
        service.setBackgroundOperationState(false);
        assertEquals(5L, service.getCurrentWatchdogIntervalSeconds());

        // 3. Verify Specific Airplane Mode Event Monitoring: Pause on Toggle ON & Immediate Resume on Toggle OFF
        service.onAirplaneModeEvent(true);
        assertTrue("VTX service must pause reconnection attempts when user is explicitly in airplane mode",
                service.isPausedForAirplaneMode());
        assertEquals(VortexVpnService.ConnectionPhase.PAUSED_AIRPLANE_MODE, service.getConnectionPhase());
        assertFalse("Pending reconnect task must be cancelled while in airplane mode",
                service.hasPendingReconnectAttempt());

        // While in airplane mode, watchdog cycles must NOT trigger reconnection attempts
        long triggersBefore = service.getWatchdogAutoReconnectTriggers();
        service.runWatchdogValidationCycle();
        assertEquals("Watchdog must not trigger reconnect while paused in airplane mode",
                triggersBefore, service.getWatchdogAutoReconnectTriggers());

        // Toggle airplane mode OFF -> must immediately exit pause and resume connection
        service.onAirplaneModeEvent(false);
        assertFalse("VTX service must immediately clear airplane mode pause upon toggle off",
                service.isPausedForAirplaneMode());
        assertEquals("VTX service must immediately transition to RECONNECTING upon airplane mode toggle off",
                VortexVpnService.ConnectionPhase.RECONNECTING, service.getConnectionPhase());

        // 4. Verify Enhanced Rapid Key-Exchange Detection vs No-Key-Exchange Stalled Connection Detection
        LocalTunnelEngine.KeyExchangeAssessment rapidGenuine =
                LocalTunnelEngine.evaluateKeyExchange(128L, 256L, 180L, false);
        assertTrue("Bidirectional key material exchange must be recognized as genuine",
                rapidGenuine.keysExchanged);
        assertTrue("Sub-3.5s key exchange must be recognized as rapid",
                rapidGenuine.rapidKeyExchange);
        assertFalse("Genuine connection must not require reconnection",
                rapidGenuine.reconnectionNecessary);
        assertEquals("GENUINE_RAPID_KEY_EXCHANGE", rapidGenuine.reason);

        LocalTunnelEngine.KeyExchangeAssessment stalledNoDownlink =
                LocalTunnelEngine.evaluateKeyExchange(128L, 0L, 4_000L, true);
        assertFalse("Connection with 0 downlink bytes must not be marked as keys exchanged",
                stalledNoDownlink.keysExchanged);
        assertFalse(stalledNoDownlink.rapidKeyExchange);
        assertTrue("Connection where keys are not exchanged must require immediate reconnection",
                stalledNoDownlink.reconnectionNecessary);
        assertEquals("KEYS_NOT_EXCHANGED_ZERO_DOWNLINK_RECONNECT_REQUIRED", stalledNoDownlink.reason);

        LocalTunnelEngine.KeyExchangeAssessment inProgress =
                LocalTunnelEngine.evaluateKeyExchange(64L, 0L, 300L, false);
        assertFalse(inProgress.keysExchanged);
        assertFalse("In-flight handshake under 3.5s on open socket must wait for server key reply",
                inProgress.reconnectionNecessary);
        assertEquals("KEY_EXCHANGE_IN_PROGRESS", inProgress.reason);
    }

    @Test
    public void testMultiTunnelParallelBondingAndZeroDropFirstPacketReplayAndBottomNotificationBar() throws Exception {
        // 1. Verify concise bottom status bar fallback strings in Arabic & English
        assertEquals("تم انقطاع الشبكة — في انتظار الاتصال",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "ar", VortexVpnService.QuickPopupEvent.PAUSED_AIRPLANE_MODE));
        assertEquals("Network Disconnected — Waiting to Connect",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "en", VortexVpnService.QuickPopupEvent.PAUSED_AIRPLANE_MODE));
        assertEquals("تم إعادة الاتصال",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "ar", VortexVpnService.QuickPopupEvent.NETWORK_RESTORED_RESUMING));
        assertEquals("Reconnecting…",
                com.github.vortexvpn.service.VortexTransitionNotificationService.resolveFallbackTitleForLanguage(
                        "en", VortexVpnService.QuickPopupEvent.NETWORK_RESTORED_RESUMING));

        // 2. Verify Xray v26 single-member "servers" enforcement ("servers" should have one and only one member)
        String trojanLink = "trojan://pass123@origin.example.com:443?type=ws&path=%2Ftrojan#TrojanSingleServer";
        com.github.vortexvpn.database.Proxy trojanProxy =
                com.github.vortexvpn.service.sharelink.ShareLinkRegistry.parse(trojanLink);
        Gson gson = new Gson();
        @SuppressWarnings("unchecked")
        Outbound<com.github.vortexvpn.xrayconfig.TrojanSettings> trojanOb =
                (Outbound<com.github.vortexvpn.xrayconfig.TrojanSettings>)
                        VortexVpnService.parseTypedOutbound(gson, trojanProxy.protocol, trojanProxy.config);
        java.util.List<Integer> bondedPorts = java.util.Arrays.asList(41001, 41002, 41003);
        VortexVpnService.redirectOutboundToParallelEndpoints(trojanOb, "trojan", "127.0.0.1", bondedPorts);
        assertEquals("Xray v26 requires Trojan settings.servers to have 1 and only 1 member",
                1, trojanOb.settings.servers.size());
        assertEquals(41001, trojanOb.settings.servers.get(0).port);
        assertEquals("pass123", trojanOb.settings.servers.get(0).password);

        // Also verify sanitizeXrayV26RemovedFields trims any multi-entry "servers" or "vnext" array to 1 element
        com.google.gson.JsonObject cfgRoot = new com.google.gson.JsonObject();
        com.google.gson.JsonArray obs = new com.google.gson.JsonArray();
        com.google.gson.JsonObject obJson = gson.toJsonTree(trojanOb).getAsJsonObject();
        com.google.gson.JsonArray serversArr = obJson.getAsJsonObject("settings").getAsJsonArray("servers");
        serversArr.add(serversArr.get(0).deepCopy());
        serversArr.add(serversArr.get(0).deepCopy());
        assertEquals(3, serversArr.size());
        obs.add(obJson);
        cfgRoot.add("outbounds", obs);
        VortexVpnService.sanitizeXrayV26RemovedFields(cfgRoot);
        assertEquals("sanitizeXrayV26RemovedFields must trim servers to 1 member so Xray v26 never panics",
                1, obJson.getAsJsonObject("settings").getAsJsonArray("servers").size());

        // 3. Verify Zero-Drop First-Packet Replay when the first 101 Switching Protocols socket closes
        // right after receiving Xray's initial Trojan handshake (0 downlink bytes), transparently replaying
        // the handshake onto a fresh second connection without dropping the client socket!
        final java.util.concurrent.atomic.AtomicInteger proxyConnections = new java.util.concurrent.atomic.AtomicInteger(0);
        try (ServerSocket mockProxy = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            int proxyPort = mockProxy.getLocalPort();
            Thread serverThread = new Thread(() -> {
                try {
                    while (!mockProxy.isClosed()) {
                        Socket s = mockProxy.accept();
                        int connNum = proxyConnections.incrementAndGet();
                        new Thread(() -> {
                            try (Socket client = s) {
                                client.setSoTimeout(3000);
                                InputStream in = client.getInputStream();
                                OutputStream out = client.getOutputStream();
                                // Read initial HTTP payload up to \r\n\r\n
                                byte[] buf = new byte[1024];
                                int read = in.read(buf);
                                if (read <= 0) return;
                                String resp101 = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                                out.write(resp101.getBytes(StandardCharsets.US_ASCII));
                                out.flush();

                                // Read Trojan auth + request burst
                                int trojanLen = in.read(buf);
                                if (connNum == 1) {
                                    // First upstream connection drops immediately with 0 downlink bytes after Trojan header!
                                    client.close();
                                    return;
                                }
                                // Second connection receives the replayed Trojan burst and replies with HTTP 204!
                                if (trojanLen > 0) {
                                    String reply = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
                                    out.write(reply.getBytes(StandardCharsets.US_ASCII));
                                    out.flush();
                                }
                            } catch (Exception ignored) {
                            }
                        }).start();
                    }
                } catch (Exception ignored) {
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "127.0.0.1:" + proxyPort;
            vt.usePayload = true;
            vt.customPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(
                    null,
                    vt,
                    "origin.example.com",
                    80,
                    "tcp",
                    "origin.example.com",
                    "/"
            );
            int localPort = engine.start();
            try (Socket xrayClient = new Socket("127.0.0.1", localPort)) {
                xrayClient.setSoTimeout(4000);
                OutputStream xOut = xrayClient.getOutputStream();
                InputStream xIn = xrayClient.getInputStream();
                byte[] trojanFrame = "TROJAN_HASH_CRLF_GET_GENERATE_204".getBytes(StandardCharsets.US_ASCII);
                xOut.write(trojanFrame);
                xOut.flush();

                byte[] replyBuf = new byte[256];
                int n = xIn.read(replyBuf);
                assertTrue("Zero-Drop First-Packet Replay must deliver server response without dropping Xray socket", n > 0);
                String replyStr = new String(replyBuf, 0, n, StandardCharsets.US_ASCII);
                assertTrue(replyStr.startsWith("HTTP/1.1 204"));
                assertTrue("Zero-Drop replay count must be >= 1", engine.getZeroDropReplayCount() >= 1);
                assertTrue("Proxy must have accepted 2 connections (1 dropped + 1 replayed)", proxyConnections.get() >= 2);
            } finally {
                engine.stop();
            }
        }
    }

    @Test
    public void testMaxTurboParallelModeEliminatesSingleSocketMuxThrottleAndBufferedChunkHttpParser() throws Exception {
        // 1. Verify Max Turbo Mode (vt.mux = true) enables 1MB socket buffers in LocalTunnelEngine
        // and sanitizeXrayV26RemovedFields strips legacy single-socket v1.mux.cool ("mux") from Xray outbounds
        assertEquals(1_048_576, LocalTunnelEngine.MAX_TURBO_SOCKET_BUFFER_BYTES);

        VortexTunnelSettings vtTurbo = new VortexTunnelSettings();
        vtTurbo.usePayload = true;
        vtTurbo.useProxy = true;
        vtTurbo.proxyEnabled = true;
        vtTurbo.remoteProxy = "104.18.32.137:80";
        vtTurbo.customPayload = "POST / HTTP/1.1[crlf]Host: [host][crlf][crlf]CF-RAY / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
        vtTurbo.mux = true;

        LocalTunnelEngine turboEngine = new LocalTunnelEngine(
                null, vtTurbo, "origin.example.com", 80, "ws", "origin.example.com", "/");
        assertTrue("Enabling Mux in VortexTunnelSettings must activate Max Turbo parallel mode",
                turboEngine.isMuxTurboEnabled());

        com.google.gson.JsonObject rootCfg = new com.google.gson.JsonObject();
        com.google.gson.JsonArray outbounds = new com.google.gson.JsonArray();
        com.google.gson.JsonObject trojanOb = new com.google.gson.JsonObject();
        trojanOb.addProperty("protocol", "trojan");
        com.google.gson.JsonObject muxObj = new com.google.gson.JsonObject();
        muxObj.addProperty("enabled", true);
        muxObj.addProperty("concurrency", 8);
        trojanOb.add("mux", muxObj);
        outbounds.add(trojanOb);
        rootCfg.add("outbounds", outbounds);

        VortexVpnService.sanitizeXrayV26RemovedFields(rootCfg);
        assertFalse("sanitizeXrayV26RemovedFields must strip legacy v1.mux.cool 'mux' block so Xray uses independent parallel sockets instead of a single 630Kbps multiplexed socket",
                trojanOb.has("mux"));

        // 2. Verify buffered chunk HTTP handshake parser completes 2-stage (409 Conflict + 101 Switching Protocols)
        // in minimal read(byte[], off, len) syscalls while preserving trailing Trojan/VLESS stream bytes losslessly
        LocalTunnelEngine.FormattedPayloadResult fp = turboEngine.buildFormattedPayload(
                vtTurbo.customPayload, "origin.example.com", 80, "origin.example.com", null,
                LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        assertEquals(2, fp.expectedResponses);

        String stage1Body = "<html><body>409 Conflict Cloudflare Edge</body></html>";
        String combinedWire = "HTTP/1.1 409 Conflict\r\nContent-Length: " + stage1Body.length() + "\r\n\r\n"
                + stage1Body
                + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                + "TROJAN_FAST_PARALLEL_STREAM_PAYLOAD_9876543210";
        final AtomicInteger bulkReadSyscalls = new AtomicInteger(0);
        final AtomicInteger singleByteReadSyscalls = new AtomicInteger(0);
        ByteArrayInputStream rawWireIn = new ByteArrayInputStream(combinedWire.getBytes(StandardCharsets.ISO_8859_1)) {
            @Override
            public synchronized int read() {
                singleByteReadSyscalls.incrementAndGet();
                return super.read();
            }

            @Override
            public synchronized int read(byte[] b, int off, int len) {
                bulkReadSyscalls.incrementAndGet();
                return super.read(b, off, len);
            }
        };
        PushbackInputStream pIn = new PushbackInputStream(rawWireIn, 65536);
        LocalTunnelEngine.HandshakeResult hs = turboEngine.consumeHttpHandshakeResponses(pIn, fp, false);
        assertEquals(101, hs.finalStatusCode);
        assertEquals("Buffered chunk HTTP parser must not execute 1-byte-at-a-time read() syscalls on PushbackInputStream",
                0, singleByteReadSyscalls.get());
        assertTrue("Buffered chunk HTTP parser must complete 2-stage handshake in <= 3 bulk chunk reads",
                bulkReadSyscalls.get() <= 3);

        byte[] trailing = new byte["TROJAN_FAST_PARALLEL_STREAM_PAYLOAD_9876543210".length()];
        int readTrailing = pIn.read(trailing);
        assertEquals(trailing.length, readTrailing);
        assertEquals("TROJAN_FAST_PARALLEL_STREAM_PAYLOAD_9876543210",
                new String(trailing, StandardCharsets.ISO_8859_1));
    }

    @Test
    public void testAntiIdleTunnelSustainerAndMinorFluctuationVsNearTotalDisconnectionReconnect() {
        // 1. Verify Anti-Idle Sustainer and Transient Grace Window constants
        assertEquals(10L, VortexVpnService.ANTI_IDLE_PULSE_INTERVAL_SECONDS);
        assertEquals(8_000L, VortexVpnService.ANTI_IDLE_QUIET_WINDOW_MS);
        assertEquals(3_500L, VortexVpnService.TRANSIENT_NETWORK_LOSS_GRACE_MS);
        assertEquals(250L, VortexVpnService.NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS);
        assertEquals(4_500L, VortexVpnService.HEARTBEAT_MIN_EVAL_INTERVAL_MS);

        // 2. Minor fluctuations (انقطاع خفيف) must NEVER trigger a full tunnel reconnection:
        // - Single transient probe blip (fails == 1) with no one-way blackhole
        assertFalse("Single probe timeout without blackhole is a minor fluctuation and must not trigger reconnect",
                VortexVpnService.isNearTotalDisconnection(1, 0L, 0L, 0, false));
        // - Any fluctuation where in-place zero-downtime soft-heal succeeds (softHealProbeSucceeded == true)
        assertFalse("When zero-downtime soft-heal succeeds, tunnel must stay connected without reconnecting",
                VortexVpnService.isNearTotalDisconnection(2, 512L, 0L, 3, true));

        // 3. Near-total disconnections (انقطاع شبه كلي) must immediately trigger reconnection:
        // - Consecutive failed probes (>= 2) where in-place soft-heal also failed
        assertTrue("Consecutive failed probes with failed soft-heal is a near-total disconnection and must reconnect immediately",
                VortexVpnService.isNearTotalDisconnection(2, 0L, 0L, 0, false));
        // - One-way traffic blackhole (uplink bytes sent >= 16, 0 downlink bytes, and soft-heal failed)
        assertTrue("One-way blackhole with failed soft-heal is a near-total disconnection and must reconnect immediately",
                VortexVpnService.isNearTotalDisconnection(1, 128L, 0L, 0, false));
        // - Multiple stalled key-exchange streams (>= 2) with 0 downlink bytes and failed soft-heal
        assertTrue("Multiple stalled key-exchange streams with failed soft-heal must reconnect immediately",
                VortexVpnService.isNearTotalDisconnection(1, 0L, 0L, 2, false));
    }

    @Test
    public void testCloudflare403ChallengeDrainAndPreFlightSshBannerGateAndZeroDropChallengeFailover() throws Exception {
        // 1. Reproduce exact user log payload:
        // POST / HTTP/1.1[crlf]Host: api.braintreegateway.com [crlf][crlf]CF-RAY / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Keep-Alive[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]
        String userPayload = "POST / HTTP/1.1[crlf]Host: api.braintreegateway.com [crlf][crlf]"
                + "CF-RAY / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Keep-Alive[crlf]"
                + "User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]";

        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "api.braintreegateway.com:80";
        vt.customPayload = userPayload;

        LocalTunnelEngine engine = new LocalTunnelEngine(
                null, vt, "ssh.origin.example.com", 80, "ws", "ssh.origin.example.com", "/");
        LocalTunnelEngine.FormattedPayloadResult formatted = engine.buildFormattedPayload(
                userPayload, "ssh.origin.example.com", 80, "ssh.origin.example.com", null,
                LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        assertEquals("Pipelined POST + CF-RAY payload must expect 2 HTTP response stages",
                2, formatted.expectedResponses);

        // Exact Cloudflare JSD challenge script from user's log (plus embedded fake "HTTP/1.1" literal inside JS string to test strict status-line scanner)
        String cfJsdChallengeBody = "<html><head></head><body><script>"
                + "(function(){function c(){var b=a.contentDocument||(a.contentWindow&&a.contentWindow.document);if(b){var d=b.createElement('script');"
                + "d.innerHTML=\"window.__CF$cv$params={r:'a597a3fd1ae2ced6',t:'MTc5NDUwODU2OQ=='};var proto='HTTP/1.1 fake';var l=window.parent.location,o;"
                + "try{o=new URL(l.origin).origin}catch(e){try{o=new URL(new URL(l.href).origin).origin}catch(e){o=''}}"
                + "var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=a597a3fd1ae2ced6',a=document.createElement('script');"
                + "a.src=o?new URL(u,o).href:u;document.getElementsByTagName('head')[0].appendChild(a);\";b.getElementsByTagName('head')[0].appendChild(d)}}"
                + "if(document.body){var a=document.createElement('iframe');a.height=1;a.width=1;a.style.position='absolute';a.style.top=0;a.style.left=0;"
                + "a.style.border='none';a.style.visibility='hidden';document.body.appendChild(a);if('loading'!==document.readyState)c();"
                + "else if(window.addEventListener)document.addEventListener('DOMContentLoaded',c);else{var e=document.onreadystatechange||function(){};"
                + "document.onreadystatechange=function(b){e(b);'loading'!==document.readyState&&(document.onreadystatechange=e,c())}}}})();"
                + "</script></body></html>";

        // Verify contamination detector identifies Cloudflare JSD challenge script immediately
        byte[] cfBytes = cfJsdChallengeBody.getBytes(StandardCharsets.ISO_8859_1);
        assertTrue("isContaminatedChallengeOrHtmlPayload must detect Cloudflare JSD challenge script",
                LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(cfBytes, 0, cfBytes.length));

        // 2. Test Stage 1 (403 Forbidden WITHOUT Content-Length, draining via skipUntilNextHttpHeader past embedded 'HTTP/1.1 fake' JS string)
        // followed by Stage 2 (101 Switching Protocols) and clean SSH-2.0 banner
        String sshServerBanner = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n";
        String wireStream = "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCF-Ray: a597a3fd1ae2ced6-RUH\r\n\r\n"
                + cfJsdChallengeBody
                + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                + sshServerBanner;

        PushbackInputStream pIn = new PushbackInputStream(
                new ByteArrayInputStream(wireStream.getBytes(StandardCharsets.ISO_8859_1)), 65536);
        LocalTunnelEngine.HandshakeResult hs = engine.consumeHttpHandshakeResponses(pIn, formatted, false);
        assertEquals("Engine must drain 403 Cloudflare JSD body and land cleanly on 101 Switching Protocols",
                101, hs.finalStatusCode);

        // Pass the post-handshake stream through SshTunnelEngine.verifyAndAlignSshBannerStream (RFC 4253 Pre-Flight Gate)
        InputStream alignedSshIn = com.github.vortexvpn.tunnel.SshTunnelEngine.verifyAndAlignSshBannerStream(pIn);
        byte[] bannerBuf = new byte[sshServerBanner.length()];
        int readLen = alignedSshIn.read(bannerBuf);
        assertEquals(sshServerBanner.length(), readLen);
        assertEquals("JSch must receive the exact clean SSH-2.0 banner with zero Cloudflare JS leakage",
                sshServerBanner, new String(bannerBuf, StandardCharsets.ISO_8859_1));

        // 3. Test RFC 4253 Pre-Flight SSH Banner Gate rejecting a stream where proxy returned 200 OK + raw Cloudflare JSD challenge instead of SSH-2.0-
        ByteArrayInputStream poisonedSshStream = new ByteArrayInputStream(cfBytes);
        try {
            com.github.vortexvpn.tunnel.SshTunnelEngine.verifyAndAlignSshBannerStream(poisonedSshStream);
            fail("verifyAndAlignSshBannerStream must throw IOException when stream is contaminated with Cloudflare JSD script instead of SSH-2.0-");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("SSH Pre-Flight Gate: rejected contaminated proxy HTML/Cloudflare challenge"));
        }

        // 4. Test consumeHttpHandshakeResponses rejecting post-handshake buffered Cloudflare JSD contamination
        String poisonedSingleStage = "HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n" + cfJsdChallengeBody;
        LocalTunnelEngine.FormattedPayloadResult singleStage = engine.buildFormattedPayload(
                "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]",
                "ssh.origin.example.com", 80, "ssh.origin.example.com", null,
                LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        PushbackInputStream poisonedPIn = new PushbackInputStream(
                new ByteArrayInputStream(poisonedSingleStage.getBytes(StandardCharsets.ISO_8859_1)), 65536);
        try {
            engine.consumeHttpHandshakeResponses(poisonedPIn, singleStage, false);
            fail("consumeHttpHandshakeResponses must reject 200 OK followed immediately by Cloudflare JSD challenge HTML/JS");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("Blocked contaminated Cloudflare/HTML challenge stream"));
        }
    }

    @Test
    public void testAllHttpResponseStatusCodesBefore101WebSocketAnd200TcpTunnel() throws Exception {
        String twoStagePayload = "POST / HTTP/1.1[crlf]Host: api.braintreegateway.com [crlf][crlf]"
                + "CF-RAY / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Keep-Alive[crlf]"
                + "User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]";

        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "api.braintreegateway.com:80";
        vt.customPayload = twoStagePayload;

        LocalTunnelEngine wsEngine = new LocalTunnelEngine(
                null, vt, "origin.example.com", 80, "ws", "origin.example.com", "/");
        LocalTunnelEngine.FormattedPayloadResult wsFp = wsEngine.buildFormattedPayload(
                twoStagePayload, "origin.example.com", 80, "origin.example.com", null,
                LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);

        LocalTunnelEngine tcpEngine = new LocalTunnelEngine(
                null, vt, "origin.example.com", 80, "tcp", "origin.example.com", "/");
        LocalTunnelEngine.FormattedPayloadResult tcpFp = tcpEngine.buildFormattedPayload(
                twoStagePayload, "origin.example.com", 80, "origin.example.com", null,
                LocalTunnelEngine.PayloadFinalKind.HTTP_REQUEST);

        int[] allIntermediateStatusCodes = new int[]{
                100, 102, 103,
                200, 201, 202, 203, 204, 205, 206,
                300, 301, 302, 303, 304, 305, 307, 308,
                400, 401, 402, 403, 404, 405, 406, 407, 408, 409,
                410, 411, 412, 413, 414, 415, 416, 417, 418, 421, 422, 426, 429,
                500, 501, 502, 503, 504, 505, 520, 521, 522, 524
        };

        String trailingPayload = "SSH-2.0-OpenSSH_9.2p1\r\n";

        for (int code : allIntermediateStatusCodes) {
            boolean is1xx = (code >= 100 && code < 200 && code != 101);
            boolean isBodyless = is1xx || code == 204 || code == 205 || code == 304;
            String stage1Body = isBodyless ? "" : "<html><body>Status " + code + " intermediate proxy response</body></html>";

            // Case A: Intermediate status code (including Connection: close & uncounted body) -> HTTP/1.1 101 Switching Protocols
            String wireTo101;
            if (is1xx) {
                // 1xx is informational before Stage 1 (403) and Stage 2 (101)
                wireTo101 = "HTTP/1.1 " + code + " Informational\r\n\r\n"
                        + "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n<html>403</html>"
                        + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                        + trailingPayload;
            } else {
                wireTo101 = "HTTP/1.1 " + code + " StatusText\r\nConnection: close\r\n\r\n"
                        + stage1Body
                        + "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                        + trailingPayload;
            }

            PushbackInputStream pIn101 = new PushbackInputStream(
                    new ByteArrayInputStream(wireTo101.getBytes(StandardCharsets.ISO_8859_1)), 65536);
            LocalTunnelEngine.HandshakeResult hs101 = wsEngine.consumeHttpHandshakeResponses(pIn101, wsFp, false);
            assertEquals("Status code " + code + " followed by 101 Switching Protocols must succeed with 101",
                    101, hs101.finalStatusCode);
            byte[] buf101 = new byte[trailingPayload.length()];
            assertEquals(trailingPayload.length(), pIn101.read(buf101));
            assertEquals(trailingPayload, new String(buf101, StandardCharsets.ISO_8859_1));

            // Case B: Intermediate status code -> HTTP/1.1 200 OK (Normal TCP tunnel response)
            String wireTo200;
            if (is1xx) {
                wireTo200 = "HTTP/1.1 " + code + " Informational\r\n\r\n"
                        + "HTTP/1.1 302 Found\r\nLocation: https://example.com\r\nConnection: close\r\n\r\n<html>Redirect</html>"
                        + "HTTP/1.1 200 OK\r\n\r\n"
                        + trailingPayload;
            } else {
                wireTo200 = "HTTP/1.1 " + code + " StatusText\r\nConnection: close\r\n\r\n"
                        + stage1Body
                        + "HTTP/1.1 200 OK\r\n\r\n"
                        + trailingPayload;
            }

            PushbackInputStream pIn200 = new PushbackInputStream(
                    new ByteArrayInputStream(wireTo200.getBytes(StandardCharsets.ISO_8859_1)), 65536);
            LocalTunnelEngine.HandshakeResult hs200 = tcpEngine.consumeHttpHandshakeResponses(pIn200, tcpFp, false);
            assertEquals("Status code " + code + " followed by 200 OK TCP tunnel must succeed with 200",
                    200, hs200.finalStatusCode);
            byte[] buf200 = new byte[trailingPayload.length()];
            assertEquals(trailingPayload.length(), pIn200.read(buf200));
            assertEquals(trailingPayload, new String(buf200, StandardCharsets.ISO_8859_1));
        }

        // Verify OpenVPN TCP control frame validation & rejection of leaked Cloudflare/HTML challenges
        byte[] validOvpnServerReset = new byte[]{
                0x00, 0x1A, // 2-byte big-endian length = 26 bytes
                0x40,       // P_CONTROL_HARD_RESET_SERVER_V2 (8 << 3 = 0x40)
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // server session id
                0x01, 0x00, 0x00, 0x00, 0x00
        };
        assertTrue("Valid OpenVPN TCP P_CONTROL_HARD_RESET_SERVER_V2 frame must be accepted",
                com.github.vortexvpn.tunnel.OpenVpnTunnelEngine.isValidOpenVpnTcpServerControlPacket(
                        validOvpnServerReset, 0, validOvpnServerReset.length));

        byte[] leakedHtmlIntoOvpn = "<html><body>403 Forbidden</body></html>".getBytes(StandardCharsets.ISO_8859_1);
        assertFalse("Leaked HTML/Cloudflare challenge must NEVER be mistaken for an OpenVPN TCP control frame",
                com.github.vortexvpn.tunnel.OpenVpnTunnelEngine.isValidOpenVpnTcpServerControlPacket(
                        leakedHtmlIntoOvpn, 0, leakedHtmlIntoOvpn.length));
    }

    @Test
    public void testSniOnlyBugHostHandshakeAndStandardV2RayFragmentationAndH3Alpn() throws Exception {
        // 1. Verify VortexTunnelSettings normalization:
        //    - Empty fragmentPackets falls back to "tlshello"
        //    - Custom fragmentPackets ("1-3", "1", "2-5") is preserved
        //    - payloadFragmentation is forced to false whenever usePayload is false
        VortexTunnelSettings vtNorm = new VortexTunnelSettings();
        vtNorm.usePayload = false;
        vtNorm.useTls = true;
        vtNorm.sni = "smarty.uk";
        vtNorm.fragmentEnabled = true;
        vtNorm.fragmentPackets = "   ";
        vtNorm.payloadFragmentation = true;
        vtNorm.normalizeAndMigrate();
        assertEquals("Empty fragmentPackets must automatically fall back to tlshello", "tlshello", vtNorm.fragmentPackets);
        assertFalse("payloadFragmentation must be forced false when usePayload is false", vtNorm.payloadFragmentation);

        vtNorm.fragmentPackets = "1-3";
        vtNorm.normalizeAndMigrate();
        assertEquals("Custom fragmentPackets range 1-3 must be preserved", "1-3", vtNorm.fragmentPackets);

        // 2. Verify SNI-Only Mode (useTls=true, usePayload=false) with spoofed bug-host SNI ("smarty.uk")
        //    even if allowInsecure=false or remoteProxy was stale/equal to serverHost:serverPort
        VortexTunnelSettings sniOnlyVt = new VortexTunnelSettings();
        sniOnlyVt.useTls = true;
        sniOnlyVt.usePayload = false;
        sniOnlyVt.useProxy = true;
        sniOnlyVt.proxyEnabled = true;
        sniOnlyVt.remoteProxy = "1smarty.uk.myclaude.co.uk:443";
        sniOnlyVt.sni = "smarty.uk";
        sniOnlyVt.allowInsecure = false;

        LocalTunnelEngine.TunnelLayerPlan sniPlan = LocalTunnelEngine.buildLayerPlan(
                "ssh", "tcp", "none", sniOnlyVt);
        assertTrue(sniPlan.useTls);
        assertFalse(sniPlan.usePayload);
        assertTrue(sniPlan.engineOwnsTls);

        com.github.vortexvpn.xrayconfig.Outbound<com.github.vortexvpn.xrayconfig.SshSettings> sshOutbound =
                new com.github.vortexvpn.xrayconfig.Outbound<>();
        sshOutbound.protocol = "ssh";
        sshOutbound.settings = new com.github.vortexvpn.xrayconfig.SshSettings();
        sshOutbound.settings.hostPort = "1smarty.uk.myclaude.co.uk:443";
        sshOutbound.vortexTunnel = sniOnlyVt;
        VortexTunnelSettings effectiveSshVt = VortexVpnService.prepareEffectiveTunnelSettings(sshOutbound, sniPlan);
        assertTrue(effectiveSshVt.useTls);
        assertFalse(effectiveSshVt.usePayload);
        assertEquals("smarty.uk", effectiveSshVt.sni);

        // 3. Verify Standard V2Ray Fragmentation WITHOUT requiring top TLS/SNI chip:
        //    When fragmentEnabled=true and useTls=false, usePayload=false, useProxy=false on a VLESS/VMess/Trojan TLS or REALITY profile:
        //    - LocalTunnelEngine.buildLayerPlan must choose ConnectionMode.DIRECT with useFragment=true and useTls=false
        //    - VortexVpnService.applyLayerPlanToOutboundStreamSettings must preserve Xray's native security="tls" or "reality"
        VortexTunnelSettings fragOnlyVt = new VortexTunnelSettings();
        fragOnlyVt.fragmentEnabled = true;
        fragOnlyVt.fragmentPackets = "1-3";
        fragOnlyVt.fragmentLength = "4-4";
        fragOnlyVt.fragmentInterval = "0-0";
        fragOnlyVt.useTls = false;
        fragOnlyVt.usePayload = false;
        fragOnlyVt.useProxy = false;

        for (String net : new String[]{"ws", "grpc", "xhttp", "httpupgrade", "tcp"}) {
            LocalTunnelEngine.TunnelLayerPlan fragTlsPlan = LocalTunnelEngine.buildLayerPlan(
                    "vless", net, "tls", fragOnlyVt);
            assertEquals("Standard V2Ray + Fragmentation (" + net + "+tls) must use DIRECT mode so Xray performs its own TLS/ALPN handshake",
                    LocalTunnelEngine.ConnectionMode.DIRECT, fragTlsPlan.mode);
            assertFalse("LocalTunnelEngine must NOT strip or terminate TLS when top TLS chip is unchecked in Fragmentation-only mode",
                    fragTlsPlan.useTls);
            assertFalse("engineOwnsTls must be false so Xray keeps its native tlsSettings",
                    fragTlsPlan.engineOwnsTls);
            assertTrue("Fragmentation must be active on the local tunnel", fragTlsPlan.useFragment);

            com.github.vortexvpn.xrayconfig.Outbound<Object> outTls = new com.github.vortexvpn.xrayconfig.Outbound<>();
            outTls.protocol = "vless";
            outTls.streamSettings = new StreamSettings();
            outTls.streamSettings.network = net;
            outTls.streamSettings.security = "tls";
            outTls.streamSettings.tlsSettings = new TLSSettings();
            outTls.streamSettings.tlsSettings.serverName = "v2ray.example.com";
            outTls.streamSettings.tlsSettings.alpn = new String[]{"h3", "h2", "http/1.1"};
            VortexVpnService.applyLayerPlanToOutboundStreamSettings(
                    outTls, "v2ray.example.com", "v2ray.example.com", "/path", fragTlsPlan);
            assertEquals("Xray native security=tls must be preserved when Fragmentation is enabled without top TLS chip",
                    "tls", outTls.streamSettings.security);
            assertNotNull("Xray native tlsSettings must be preserved", outTls.streamSettings.tlsSettings);
            assertArrayEquals("h3 ALPN must be preserved in Xray tlsSettings",
                    new String[]{"h3", "h2", "http/1.1"}, outTls.streamSettings.tlsSettings.alpn);

            // Also verify REALITY + Fragmentation
            LocalTunnelEngine.TunnelLayerPlan fragRealityPlan = LocalTunnelEngine.buildLayerPlan(
                    "vless", net, "reality", fragOnlyVt);
            assertEquals(LocalTunnelEngine.ConnectionMode.DIRECT, fragRealityPlan.mode);
            assertFalse(fragRealityPlan.useTls);
            assertFalse(fragRealityPlan.engineOwnsTls);
            assertTrue(fragRealityPlan.useFragment);
            assertEquals("reality", fragRealityPlan.effectiveXraySecurity);
        }

        // 4. Verify custom packet range fragmentation ("1-3") in FragmentingOutputStream
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        LocalTunnelEngine.FragmentingOutputStream fragOut =
                new LocalTunnelEngine.FragmentingOutputStream(sink, fragOnlyVt);
        byte[] p1 = "PACKET_ONE_12".getBytes(StandardCharsets.US_ASCII);
        byte[] p2 = "PACKET_TWO_12".getBytes(StandardCharsets.US_ASCII);
        byte[] p3 = "PACKET_THR_12".getBytes(StandardCharsets.US_ASCII);
        byte[] p4 = "PACKET_FOU_12".getBytes(StandardCharsets.US_ASCII);
        fragOut.write(p1);
        fragOut.write(p2);
        fragOut.write(p3);
        fragOut.write(p4);
        String combined = sink.toString(StandardCharsets.US_ASCII.name());
        assertEquals("PACKET_ONE_12PACKET_TWO_12PACKET_THR_12PACKET_FOU_12", combined);

        // 5. Verify full h3 ALPN support across TLSSettings and VortexVpnService
        assertArrayEquals(new String[]{"h3"}, TLSSettings.parseAlpnCsv("h3"));
        assertArrayEquals(new String[]{"h3", "h2", "http/1.1"}, TLSSettings.parseAlpnCsv("h3, h2, http/1.1"));
        assertNull(TLSSettings.parseAlpnCsv("  ,  "));
        assertArrayEquals(new String[]{"h3"}, TLSSettings.normalizeAlpnForNetwork("ws", new String[]{"h3"}));
        assertArrayEquals(new String[]{"h3", "h2"}, TLSSettings.normalizeAlpnForNetwork("grpc", new String[]{"h3", "h2"}));
        assertArrayEquals(new String[]{"h3", "h2", "http/1.1"}, TLSSettings.normalizeAlpnForNetwork("xhttp", new String[]{"h3", "h2", "http/1.1"}));
    }

    @Test
    public void testClientSpeaksFirstLazySshBannerStreamAndNonBlockingPushback() throws Exception {
        // Simulate a client-speaks-first SSH/TLS server (like 1smarty.uk.myclaude.co.uk:443 / SSH-2.0-Go):
        // The server does NOT send "SSH-2.0-Go\r\n" until the client first writes "SSH-2.0-JSCH_0.2.21\r\n".
        // JSch's Session.connect() calls SocketFactory.getInputStream(socket) BEFORE writing its client banner.
        // Verify that SshTunnelEngine.createLazySshBannerStream(in) returns immediately without blocking on
        // getInputStream(), allows the client to send "SSH-2.0-JSCH_0.2.21\r\n" first, and then aligns and
        // returns "SSH-2.0-Go\r\n" on the first read() call.
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            AtomicReference<String> receivedClientBanner = new AtomicReference<>();
            Thread serverThread = new Thread(() -> {
                try (Socket client = server.accept()) {
                    client.setSoTimeout(3000);
                    InputStream sIn = client.getInputStream();
                    OutputStream sOut = client.getOutputStream();
                    // Wait for client to send its SSH banner first!
                    byte[] buf = new byte[64];
                    int n = sIn.read(buf);
                    if (n > 0) {
                        String clientBanner = new String(buf, 0, n, StandardCharsets.US_ASCII);
                        receivedClientBanner.set(clientBanner);
                        if (clientBanner.startsWith("SSH-2.0-")) {
                            // Send server SSH banner ONLY after receiving client banner
                            sOut.write("SSH-2.0-Go\r\n".getBytes(StandardCharsets.US_ASCII));
                            sOut.flush();
                        }
                    }
                } catch (Exception ignored) {
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setSoTimeout(3000);
                // Step 1: JSch calls getInputStream(sock) BEFORE getOutputStream(sock) and BEFORE writing its banner.
                long t0 = System.currentTimeMillis();
                InputStream lazyIn = com.github.vortexvpn.tunnel.SshTunnelEngine.createLazySshBannerStream(sock.getInputStream());
                long elapsedConstructMs = System.currentTimeMillis() - t0;
                assertTrue("createLazySshBannerStream must return immediately without blocking on socket read",
                        elapsedConstructMs < 200);

                // Step 2: JSch sends its client SSH banner to OutputStream first.
                OutputStream out = sock.getOutputStream();
                out.write("SSH-2.0-JSCH_0.2.21\r\n".getBytes(StandardCharsets.US_ASCII));
                out.flush();

                // Step 3: JSch reads the server SSH banner byte-by-byte (or into a buffer) from lazyIn.
                ByteArrayOutputStream serverBannerBuf = new ByteArrayOutputStream();
                int b;
                while ((b = lazyIn.read()) != -1) {
                    serverBannerBuf.write(b);
                    if (b == '\n') break;
                }
                String serverBanner = serverBannerBuf.toString(StandardCharsets.US_ASCII.name());
                assertEquals("SSH-2.0-Go\r\n", serverBanner);
                assertEquals("SSH-2.0-JSCH_0.2.21\r\n", receivedClientBanner.get());
            }
            serverThread.join(2000);
        }
    }

    @Test
    public void testTlsClientHelloSniMidpointFragmentationSplitAndOvpnAutoExtraction() throws Exception {
        // 1. Build a valid RFC 5246 / 8446 TLS ClientHello containing SNI "smarty.uk"
        String sni = "smarty.uk";
        byte[] sniBytes = sni.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream extBody = new ByteArrayOutputStream();
        // ServerNameList length = sniBytes.length + 3
        int listLen = sniBytes.length + 3;
        extBody.write((listLen >> 8) & 0xFF);
        extBody.write(listLen & 0xFF);
        extBody.write(0x00); // NameType = host_name (0)
        extBody.write((sniBytes.length >> 8) & 0xFF);
        extBody.write(sniBytes.length & 0xFF);
        extBody.write(sniBytes);
        byte[] sniExtPayload = extBody.toByteArray();

        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        // Extension type 0x0000 (server_name)
        extensions.write(0x00);
        extensions.write(0x00);
        extensions.write((sniExtPayload.length >> 8) & 0xFF);
        extensions.write(sniExtPayload.length & 0xFF);
        extensions.write(sniExtPayload);
        byte[] allExts = extensions.toByteArray();

        ByteArrayOutputStream chBody = new ByteArrayOutputStream();
        chBody.write(0x03);
        chBody.write(0x03); // TLS 1.2 legacy version
        chBody.write(new byte[32]); // 32-byte Random
        chBody.write(0x00); // SessionID len = 0
        chBody.write(0x00);
        chBody.write(0x02); // CipherSuites len = 2
        chBody.write(0x13);
        chBody.write(0x01); // TLS_AES_128_GCM_SHA256
        chBody.write(0x01); // CompressionMethods len = 1
        chBody.write(0x00); // null compression
        chBody.write((allExts.length >> 8) & 0xFF);
        chBody.write(allExts.length & 0xFF);
        chBody.write(allExts);
        byte[] chBytes = chBody.toByteArray();

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16); // Handshake
        record.write(0x03);
        record.write(0x01);
        int handshakeLen = chBytes.length + 4;
        record.write((handshakeLen >> 8) & 0xFF);
        record.write(handshakeLen & 0xFF);
        record.write(0x01); // ClientHello
        record.write((chBytes.length >> 16) & 0xFF);
        record.write((chBytes.length >> 8) & 0xFF);
        record.write(chBytes.length & 0xFF);
        record.write(chBytes);
        byte[] fullClientHello = record.toByteArray();

        int splitOffset = LocalTunnelEngine.findTlsClientHelloSniSplitOffset(fullClientHello);
        assertTrue("SNI split offset must be detected inside TLS ClientHello", splitOffset > 44 && splitOffset < fullClientHello.length);

        // Verify that even with a large fragmentLength ("100-200") that would normally swallow the entire record,
        // sendFragmented splits the write right at the SNI midpoint so no single chunk contains "smarty.uk".
        java.util.List<byte[]> writtenChunks = new java.util.ArrayList<>();
        ByteArrayOutputStream reassembled = new ByteArrayOutputStream();
        OutputStream chunkRecorder = new OutputStream() {
            @Override
            public void write(int b) {
                writtenChunks.add(new byte[]{(byte) b});
                reassembled.write(b);
            }

            @Override
            public void write(byte[] b, int off, int len) {
                byte[] copy = new byte[len];
                System.arraycopy(b, off, copy, 0, len);
                writtenChunks.add(copy);
                reassembled.write(b, off, len);
            }
        };

        VortexTunnelSettings fragSettings = new VortexTunnelSettings();
        fragSettings.fragmentEnabled = true;
        fragSettings.fragmentLength = "150-200";
        fragSettings.fragmentInterval = "0-0";
        LocalTunnelEngine.sendFragmented(chunkRecorder, fullClientHello, fragSettings);

        assertArrayEquals("Reassembled fragmented ClientHello must match original byte-for-byte",
                fullClientHello, reassembled.toByteArray());
        assertTrue("ClientHello must be split into at least 2 chunks across the SNI midpoint", writtenChunks.size() >= 2);
        for (byte[] chunk : writtenChunks) {
            String chunkStr = new String(chunk, StandardCharsets.ISO_8859_1);
            assertFalse("No single fragmented TCP chunk may contain the complete unsplit SNI hostname",
                    chunkStr.contains("smarty.uk"));
        }

        // 2. Verify OpenVpnTunnelEngine auto-extracts remoteHostPort, proto, and inline credentials from ovpnConfig
        com.github.vortexvpn.xrayconfig.OpenVpnSettings ovpnSettings = new com.github.vortexvpn.xrayconfig.OpenVpnSettings();
        ovpnSettings.remoteHostPort = "";
        ovpnSettings.username = "";
        ovpnSettings.password = "";
        ovpnSettings.ovpnConfig = "client\nproto tcp-client\nremote 1smarty.uk.myclaude.co.uk 443\n<auth-user-pass>\nay\nsecret123\n</auth-user-pass>\n";

        com.github.vortexvpn.tunnel.OpenVpnTunnelEngine ovpnEngine =
                new com.github.vortexvpn.tunnel.OpenVpnTunnelEngine(null, ovpnSettings, fragSettings, "127.0.0.1", 443);
        assertEquals("1smarty.uk.myclaude.co.uk:443", ovpnSettings.remoteHostPort);
        assertEquals("tcp", ovpnSettings.proto);
        assertEquals("ay", ovpnSettings.username);
        assertEquals("secret123", ovpnSettings.password);
        assertEquals(0L, ovpnEngine.getTotalBytesDownlink());
        assertEquals(0L, ovpnEngine.getTotalBytesUplink());
    }

    @Test
    public void testIncompleteDirectSshAndOpenVpnTcpInstantStopWithoutDeadlock() throws Exception {
        // Simulate a blackhole / incomplete server that accepts TCP connections and hangs forever without sending bytes
        try (ServerSocket hangingServer = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            int hangingPort = hangingServer.getLocalPort();
            java.util.List<Socket> accepted = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
            Thread acceptLoop = new Thread(() -> {
                while (!hangingServer.isClosed()) {
                    try {
                        Socket s = hangingServer.accept();
                        accepted.add(s);
                    } catch (Exception ignored) {
                        break;
                    }
                }
            });
            acceptLoop.setDaemon(true);
            acceptLoop.start();

            try {
                // 1. Direct SSH incomplete connection -> abortInFlightHandshake() + stop() must finish in < 500ms
                com.github.vortexvpn.xrayconfig.SshSettings sshSettings = new com.github.vortexvpn.xrayconfig.SshSettings();
                sshSettings.hostPort = "127.0.0.1:" + hangingPort;
                sshSettings.username = "ay";
                sshSettings.password = "pass";
                VortexTunnelSettings directSettings = new VortexTunnelSettings();

                com.github.vortexvpn.tunnel.SshTunnelEngine sshEngine =
                        new com.github.vortexvpn.tunnel.SshTunnelEngine(null, sshSettings, directSettings, "127.0.0.1", hangingPort);
                sshEngine.start();
                Thread.sleep(120); // Let background handshake thread enter session.connect() and hold sessionLock

                long t0 = System.currentTimeMillis();
                sshEngine.abortInFlightHandshake();
                boolean waitResult = sshEngine.waitForInitialHandshake(8000L);
                sshEngine.stop();
                long sshStopElapsedMs = System.currentTimeMillis() - t0;

                assertFalse("Incomplete SSH session must not report connected", waitResult);
                assertTrue("Stopping an incomplete Direct SSH connection must complete in < 500ms (took " + sshStopElapsedMs + "ms)",
                        sshStopElapsedMs < 500L);

                // 2. Direct OpenVPN TCP incomplete connection -> abortInFlightHandshake() + stop() must finish in < 500ms
                com.github.vortexvpn.xrayconfig.OpenVpnSettings ovpnSettings = new com.github.vortexvpn.xrayconfig.OpenVpnSettings();
                ovpnSettings.remoteHostPort = "127.0.0.1:" + hangingPort;
                ovpnSettings.proto = "tcp";
                ovpnSettings.username = "ay";
                ovpnSettings.password = "pass";

                com.github.vortexvpn.tunnel.OpenVpnTunnelEngine ovpnEngine =
                        new com.github.vortexvpn.tunnel.OpenVpnTunnelEngine(null, ovpnSettings, directSettings, "127.0.0.1", hangingPort);
                ovpnEngine.start();
                Thread.sleep(120); // Let background handshake thread enter initiateOpenVpnSession()

                long t1 = System.currentTimeMillis();
                ovpnEngine.abortInFlightHandshake();
                boolean ovpnWaitResult = ovpnEngine.waitForInitialHandshake(8000L);
                ovpnEngine.stop();
                long ovpnStopElapsedMs = System.currentTimeMillis() - t1;

                assertFalse("Incomplete OpenVPN TCP session must not report connected", ovpnWaitResult);
                assertTrue("Stopping an incomplete Direct OpenVPN TCP connection must complete in < 500ms (took " + ovpnStopElapsedMs + "ms)",
                        ovpnStopElapsedMs < 500L);
            } finally {
                for (Socket s : accepted) {
                    try {
                        s.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }
    }
}
