package com.github.vortexvpn;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.util.Pair;

import com.google.gson.Gson;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.VlessServerSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VlessUser;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class VpnCoreIntegrationTest {

    @Test
    public void testTypedOutboundDeserializationAndRedirection() throws Exception {
        Gson gson = new Gson();
        Outbound<VlessSettings> orig = new Outbound<>();
        orig.protocol = "vless";
        orig.settings = new VlessSettings();
        orig.settings.vnext = new ArrayList<>();
        VlessServerSettings srv = new VlessServerSettings();
        srv.address = "example.org";
        srv.port = 80;
        VlessUser user = new VlessUser();
        user.id = "00000000-0000-0000-0000-000000000000";
        user.encryption = "none";
        srv.users.add(user);
        orig.settings.vnext.add(srv);

        String json = gson.toJson(orig);
        Outbound<?> parsed = VortexVpnService.parseTypedOutbound(gson, "vless", json);
        Pair<String, Integer> endpoint = VortexVpnService.extractEndpointFromOutbound(parsed, "vless");
        assertNotNull(endpoint);
        assertEquals("example.org", endpoint.first);
        assertEquals(Integer.valueOf(80), endpoint.second);

        VortexVpnService.redirectOutboundToEndpoint(parsed, "vless", "127.0.0.1", 45678);
        Pair<String, Integer> redirected = VortexVpnService.extractEndpointFromOutbound(parsed, "vless");
        assertNotNull(redirected);
        assertEquals("127.0.0.1", redirected.first);
        assertEquals(Integer.valueOf(45678), redirected.second);
    }

    @Test
    public void testWebSocketGetUpgradesAndEchoesBinaryFrames() throws Exception {
        try (ServerSocket mockRemoteServer = new ServerSocket()) {
            mockRemoteServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int remotePort = mockRemoteServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = mockRemoteServer.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    // Read the WebSocket opening handshake.
                    ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();
                    byte[] tmp = new byte[1024];
                    while (true) {
                        int n = in.read(tmp);
                        if (n == -1) break;
                        reqBuf.write(tmp, 0, n);
                        String str = reqBuf.toString(StandardCharsets.ISO_8859_1.name());
                        if (str.contains("Sec-WebSocket-Key:") && str.endsWith("\r\n\r\n")) {
                            break;
                        }
                    }

                    String headers = reqBuf.toString(StandardCharsets.US_ASCII.name());
                    assertTrue(headers.startsWith("GET /ws-path HTTP/1.1\r\n"));
                    assertTrue(headers.contains("Connection: keep-alive, Upgrade\r\n"));
                    java.util.regex.Matcher key = java.util.regex.Pattern.compile(
                            "(?im)^Sec-WebSocket-Key: ([^\\r\\n]+)").matcher(headers);
                    assertTrue(key.find());
                    byte[] digest = java.security.MessageDigest.getInstance("SHA-1").digest(
                            (key.group(1) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII));
                    String response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: " + java.util.Base64.getEncoder().encodeToString(digest) + "\r\n\r\n";
                    out.write(response.getBytes(StandardCharsets.US_ASCII));
                    out.flush();

                    // Read RFC 6455 masked binary frame from LocalTunnelEngine
                    int b0 = in.read();
                    int b1 = in.read();
                    assertEquals(0x82, b0);
                    boolean masked = (b1 & 0x80) != 0;
                    assertTrue(masked);
                    int len = b1 & 0x7F;
                    byte[] maskKey = new byte[4];
                    java.io.DataInputStream frameInput = new java.io.DataInputStream(in);
                    frameInput.readFully(maskKey);
                    byte[] payload = new byte[len];
                    frameInput.readFully(payload);
                    for (int i = 0; i < len; i++) {
                        payload[i] ^= maskKey[i & 3];
                    }

                    // Echo back as unmasked RFC 6455 binary WebSocket frame to LocalTunnelEngine
                    out.write(0x82);
                    out.write(len);
                    out.write(payload);
                    out.flush();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.useTls = false;
            vt.customPayload = "GET /ws-path HTTP/1.1[crlf]Host: localhost[crlf]"
                    + "Upgrade: websocket[crlf]Connection: keep-alive[crlf][crlf]";

            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", remotePort, "ws", "backend.example.com", "/ws-path");
            int localPort = engine.start();

            try (Socket xrayClient = new Socket("127.0.0.1", localPort)) {
                xrayClient.setSoTimeout(5000);
                byte[] vlessTestBytes = "VLESS_RAW_PAYLOAD_DATA".getBytes(StandardCharsets.UTF_8);
                xrayClient.getOutputStream().write(vlessTestBytes);
                xrayClient.getOutputStream().flush();

                byte[] echoed = new byte[vlessTestBytes.length];
                int read = 0;
                while (read < echoed.length) {
                    int r = xrayClient.getInputStream().read(echoed, read, echoed.length - read);
                    if (r == -1) break;
                    read += r;
                }
                assertArrayEquals(vlessTestBytes, echoed);
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testOvpnParserTcpAndAuthUserPassExtraction() {
        String sampleTcpOvpn = "client\n"
                + "dev tun\n"
                + "proto tcp\n"
                + "remote example.vpn.org 1194\n"
                + "resolv-retry infinite\n"
                + "<ca>\n"
                + "-----BEGIN CERTIFICATE-----\n"
                + "MIIB...\n"
                + "-----END CERTIFICATE-----\n"
                + "</ca>\n"
                + "<auth-user-pass>\n"
                + "myuser\n"
                + "mypass\n"
                + "</auth-user-pass>\n";

        com.github.vortexvpn.tunnel.OvpnParser.ParsedOvpn parsed = com.github.vortexvpn.tunnel.OvpnParser.parse(sampleTcpOvpn);
        assertEquals("tcp", parsed.proto);
        assertEquals("example.vpn.org", parsed.remoteHost);
        assertEquals(1194, parsed.remotePort);
        assertEquals("example.vpn.org:1194", parsed.getRemoteHostPort());
        assertEquals("myuser", parsed.username);
        assertEquals("mypass", parsed.password);
        assertTrue(com.github.vortexvpn.tunnel.OvpnParser.looksLikeOvpnConfig(sampleTcpOvpn));
    }

    @Test
    public void testOvpnParserUdpAndCertOnly() {
        String sampleUdpOvpn = "client\n"
                + "dev tun\n"
                + "proto udp\n"
                + "remote udp.vpn.org 53\n"
                + "<ca>\nCERT\n</ca>\n"
                + "<cert>\nCLIENT_CERT\n</cert>\n"
                + "<key>\nCLIENT_KEY\n</key>\n";

        com.github.vortexvpn.tunnel.OvpnParser.ParsedOvpn parsed = com.github.vortexvpn.tunnel.OvpnParser.parse(sampleUdpOvpn);
        assertEquals("udp", parsed.proto);
        assertEquals("udp.vpn.org:53", parsed.getRemoteHostPort());
        assertEquals("", parsed.username);
        assertEquals("", parsed.password);
        assertTrue(parsed.hasInlineCertAndKey);
    }

    @Test
    public void testJschEd25519AndCurve25519Initialization() throws Exception {
        com.jcraft.jsch.JSch jsch = new com.jcraft.jsch.JSch();
        com.jcraft.jsch.Session session = jsch.getSession("testuser", "127.0.0.1", 22);
        com.github.vortexvpn.tunnel.JschConfigHelper.configureSession(session, "testpass");

        assertEquals("com.jcraft.jsch.bc.SignatureEd25519", session.getConfig("ssh-ed25519"));
        assertTrue(session.getConfig("server_host_key").contains("ssh-ed25519"));
        assertTrue(session.getConfig("kex").contains("curve25519-sha256"));

        // Verify that the BouncyCastle Ed25519 signature & XDH implementations initialize cleanly
        com.jcraft.jsch.SignatureEdDSA sig = (com.jcraft.jsch.SignatureEdDSA) Class.forName(session.getConfig("ssh-ed25519")).getDeclaredConstructor().newInstance();
        sig.init();

        com.jcraft.jsch.XDH xdh = (com.jcraft.jsch.XDH) Class.forName(session.getConfig("xdh")).getDeclaredConstructor().newInstance();
        xdh.init("X25519", 32);
        assertNotNull(xdh.getQ());
    }

    @Test
    public void testMultiRequestPayloadWithSingle101Response() throws Exception {
        try (ServerSocket mockRemoteServer = new ServerSocket()) {
            mockRemoteServer.bind(new InetSocketAddress("127.0.0.1", 0));
            int remotePort = mockRemoteServer.getLocalPort();

            Thread serverThread = new Thread(() -> {
                try (Socket s = mockRemoteServer.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();

                    // Read two HTTP requests separated by [split], where server only replies with ONE 101 Switching Protocols
                    ByteArrayOutputStream reqBuf = new ByteArrayOutputStream();
                    byte[] tmp = new byte[1024];
                    while (true) {
                        int n = in.read(tmp);
                        if (n == -1) break;
                        reqBuf.write(tmp, 0, n);
                        String str = reqBuf.toString(StandardCharsets.ISO_8859_1.name());
                        if (str.contains("Upgrade: websocket") && str.endsWith("\r\n\r\n")) {
                            break;
                        }
                    }

                    // Reply with only ONE HTTP/1.1 101 Switching Protocols
                    String resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    out.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();

                    // Echo raw TCP stream (simulating Xray raw WS mode where Xray sends its own traffic or raw stream)
                    byte[] payload = new byte[15];
                    int read = 0;
                    while (read < payload.length) {
                        int r = in.read(payload, read, payload.length - read);
                        if (r == -1) break;
                        read += r;
                    }
                    out.write(payload, 0, read);
                    out.flush();
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            serverThread.start();

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.useTls = false;
            vt.customPayload = "GET / HTTP/1.1[crlf]Host: bug.host.com[crlf][split][crlf]GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";

            // Use tcp network mode so LocalTunnelEngine pipes raw stream after consuming HTTP 101
            LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "127.0.0.1", remotePort, "tcp", "real.host.com", "/vless");
            int localPort = engine.start();

            try (Socket client = new Socket("127.0.0.1", localPort)) {
                client.setSoTimeout(5000);
                byte[] testData = "HELLO_V2RAY_123".getBytes(StandardCharsets.UTF_8);
                client.getOutputStream().write(testData);
                client.getOutputStream().flush();

                byte[] echoed = new byte[testData.length];
                int total = 0;
                while (total < echoed.length) {
                    int r = client.getInputStream().read(echoed, total, echoed.length - total);
                    if (r == -1) break;
                    total += r;
                }
                assertArrayEquals(testData, echoed);
            } finally {
                engine.stop();
            }
            serverThread.join(3000);
        }
    }

    @Test
    public void testVortexLogManagerDeduplicationAndCap() {
        com.github.vortexvpn.tunnel.VortexLogManager.clear();
        for (int i = 0; i < 50; i++) {
            com.github.vortexvpn.tunnel.VortexLogManager.log("Tunnel", "Connecting to proxy:80");
        }
        String logs = com.github.vortexvpn.tunnel.VortexLogManager.getAllLogsAsText();
        // Rapid consecutive identical messages within 2s window should be deduplicated to 1 line
        int count = logs.isEmpty() ? 0 : logs.split("\n").length;
        assertEquals(1, count);
    }
}
