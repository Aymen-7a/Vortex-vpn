package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.VortexVpnService.VPNState;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.RelayNoticeFilter;
import com.github.vortexvpn.tunnel.SshTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.SshSettings;
import com.github.vortexvpn.xrayconfig.Socks5Settings;
import com.github.vortexvpn.tunnel.HevSocks5Pipeline;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class SshPayloadIntegrationTest {
    @Test public void direct() throws Exception { exercise("direct"); }
    @Test public void acceptPayloads() throws Exception { exercise("accept"); }
    @Test public void legacyTwoStage() throws Exception { exercise("legacy"); }

    @Test public void actualAuthenticationRejection() throws Exception { exercise("reject"); }
    @Test public void keyboardInteractiveOnlyServer() throws Exception { exercise("interactive"); }
    @Test public void httpUpgradeAndSshAuthenticationAreIndependent() throws Exception {
        exercise("staged-reject");
        exercise("staged");
    }
    @Test public void incorrectServerPinDoesNotPublishABanner() throws Exception {
        exercise("pin-mismatch");
        exercise("pin-malformed");
    }
    @Test public void missingServerBannerIsATransportError() throws Exception { exercise("closed"); }

    @Test public void authenticatedRelayPreservesHalfCloseAndDns() throws Exception {
        exercise("direct", true);
    }

    @Test public void authenticatedPayloadCarriesMultiplexedUdpThroughSsh() throws Exception {
        exercise("legacy", true);
    }

    private static void exercise(String mode) throws Exception {
        exercise(mode, false);
    }

    private static void exercise(String mode, boolean authenticated) throws Exception {
        VortexLogManager.clear();
        ProcessBuilder builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"));
        builder.environment().clear();
        boolean invalidPin = "pin-mismatch".equals(mode) || "pin-malformed".equals(mode);
        boolean staged = mode.equals("staged") || mode.equals("staged-reject");
        builder.environment().put("VORTEX_TEST_SSH", invalidPin ? "direct" : mode);
        boolean longIdle = "legacy".equals(mode) && "true".equals(System.getenv("VORTEX_CI_IDLE_PROOF"));
        if (longIdle) builder.environment().put("VORTEX_CI_IDLE_PROOF", "true");
        Process peer = builder.start();
        LocalTunnelEngine relay = null;
        SshTunnelEngine ssh = null;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                peer.getInputStream(), StandardCharsets.UTF_8))) {
            JsonObject info = JsonParser.parseString(reader.readLine()).getAsJsonObject();
            int port = info.get("port").getAsInt();
            SshSettings config = new SshSettings();
            config.hostPort = "127.0.0.1:" + port;
            config.username = "loopback";
            if ("pin-mismatch".equals(mode)) config.hostKeySha256 = "SHA256:" + "A".repeat(43);
            if ("pin-malformed".equals(mode)) config.hostKeySha256 = "SHA256:";
            if ("direct".equals(mode) && authenticated) config.hostKeySha256 = info.get("hostKey").getAsString();
            config.password = info.get("password").getAsString();
            VortexTunnelSettings vt = new VortexTunnelSettings();
            if ("accept".equals(mode) || "legacy".equals(mode) || staged) {
                boolean accept = "accept".equals(mode);
                vt.usePayload = vt.useProxy = true;
                vt.remoteProxy = config.hostPort;
                vt.payloadMode = accept ? VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS
                        : VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
                vt.customPayload = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
                if (staged) vt.customPayload += "[split]GET /second HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
                if (!accept) vt.customPayload += "[split]GET / HTTP/1.1[crlf]Host: inner.test[crlf]"
                        + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
                relay = new LocalTunnelEngine(null, vt, "inner.test", 22,
                        accept ? "ssh" : "tcp", "", "/");
                port = relay.start();
            }
            ssh = new SshTunnelEngine(null, config, vt, "127.0.0.1", port);
            Socks5Settings local = new Socks5Settings();
            int socksPort = authenticated ? ssh.start(local) : ssh.start();
            if (invalidPin) {
                assertFalse(ssh.waitForInitialHandshake(10000));
                assertEquals(ErrorCode.SSH_HOST_KEY_MISMATCH, ssh.failure());
                assertFalse(ssh.failure().isRetryable());
                assertEquals("", ssh.getServerNotice());
                assertFalse(VortexLogManager.getClipboardLogs().contains("Welcome"));
                return;
            }
            boolean connected = ssh.waitForInitialHandshake(10000);
            if (staged) {
                assertNotNull(relay);
                var transport = VortexLogManager.getLastDiagnosticRecord();
                assertNotNull(transport);
                assertEquals(101, transport.responseStatus);
                assertEquals("ORIGIN", transport.responseLayer);
                assertFalse(relay.isTunnelVerified());
                assertEquals("", relay.getVerifiedProxyNotice());
                assertFalse(VortexLogManager.getDisplayLogs().toString().contains("Welcome"));
            }
            if ("reject".equals(mode) || "staged-reject".equals(mode) || "closed".equals(mode)) {
                assertFalse(connected);
                assertEquals("closed".equals(mode) ? ErrorCode.SSH_TRANSPORT_FAILED
                        : ErrorCode.SSH_AUTH_REJECTED, ssh.failure());
                assertEquals("", ssh.getServerNotice());
                if (staged) {
                    // The client has a single configured password. Never submit it twice in one handshake.
                    long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                    int submissions = 0;
                    while (true) {
                        while (!reader.ready() && System.nanoTime() < until) Thread.sleep(10);
                        assertTrue("No end-of-auth from local peer", reader.ready());
                        String event = reader.readLine();
                        if ("SSH_AUTH_END".equals(event)) break;
                        assertEquals("SSH_PASSWORD_REQUEST", event);
                        submissions++;
                    }
                    assertEquals(1, submissions);
                }
                return;
            }
            assertTrue(mode, connected);
            assertNull(ssh.failure());
            assertEquals("Welcome\nمرحباً", ssh.getServerNotice());
            if (relay != null) {
                assertEquals("", relay.getVerifiedProxyNotice());
                assertEquals("", relay.getVerifiedRelayGreeting(RelayNoticeFilter.forSettings(local)).toString());
            }
            if (authenticated) {
                exerciseProtectedRelay(socksPort, local, "direct".equals(mode));
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (!reader.ready() && System.nanoTime() < until) Thread.sleep(10);
                assertTrue("DNS channel was not reused", reader.ready());
                assertEquals("SSH_DNS_REUSED", reader.readLine());
                if ("legacy".equals(mode)) exerciseUdpGateway(socksPort, local);
                assertFalse(String.join("\n", VortexLogManager.getLogs()).contains(local.pass));
                return;
            }
            Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", socksPort));
            try (Socket conn = new Socket(proxy)) {
                conn.connect(InetSocketAddress.createUnresolved("echo.test", 7341), 5000);
                conn.setSoTimeout(5000);
                byte[] message = new byte[32771], reply = new byte[message.length];
                new SecureRandom().nextBytes(message);
                conn.getOutputStream().write(message);
                conn.getOutputStream().flush();
                new DataInputStream(conn.getInputStream()).readFully(reply);
                assertArrayEquals(mode, message, reply);
                assertTrue(ssh.isAnySessionConnected());
                exerciseFullDuplex(conn);
                // A live SOCKS listener alone says nothing about the remote SSH session.
                int ticks = longIdle ? 66 : 1;
                if (longIdle) assertTrue(ticks * VortexVpnService.ANTI_IDLE_PULSE_INTERVAL_SECONDS >= 330);
                for (int tick = 0; tick < ticks; tick++) {
                    if (longIdle) TimeUnit.SECONDS.sleep(VortexVpnService.ANTI_IDLE_PULSE_INTERVAL_SECONDS);
                    ssh.requestMaintenance(false);
                    long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                    while (!reader.ready() && System.nanoTime() < until) Thread.sleep(10);
                    assertTrue("SSH peer did not receive a keepalive", reader.ready());
                    assertEquals("SSH_KEEPALIVE", reader.readLine());
                }
                new SecureRandom().nextBytes(message);
                conn.getOutputStream().write(message);
                conn.getOutputStream().flush();
                new DataInputStream(conn.getInputStream()).readFully(reply);
                assertArrayEquals(mode, message, reply);
                if (relay != null) {
                    assertTrue(relay.getTotalBytesUplink() > 0 && relay.getTotalBytesDownlink() > 0);
                    relay.markTunnelVerified();
                    assertEquals("Payload", relay.getVerifiedProxyNotice());
                }
                checkBoundMessages(ssh, relay);
            }
        } finally {
            if (ssh != null) ssh.stop();
            if (relay != null) relay.stop();
            peer.getOutputStream().close();
            if (!peer.waitFor(2, TimeUnit.SECONDS)) peer.destroyForcibly();
            if (ssh != null) assertEquals("", ssh.getServerNotice());
            if (relay != null) assertEquals("", relay.getVerifiedProxyNotice());
            String logs = String.join("\n", VortexLogManager.getLogs());
            assertFalse(logs.contains("Welcome") || logs.contains("مرحباً") || logs.contains("<b>Payload"));
        }
    }

    private static void exerciseFullDuplex(Socket socket) throws Exception {
        byte[] chunk = new byte[8 * 1024 * 1024 + 17];
        new SecureRandom().nextBytes(chunk);
        var response = new byte[chunk.length];
        var input = new DataInputStream(socket.getInputStream());
        var output = socket.getOutputStream();
        for (int round = 0; round < 3; round++) {
            chunk[0] = (byte) round;
            var upload = new java.util.concurrent.FutureTask<Void>(() -> {
                output.write(chunk);
                output.flush();
                return null;
            });
            Thread writer = new Thread(upload, "SSH-TestUpload");
            writer.setDaemon(true);
            writer.start();
            input.readFully(response);
            upload.get(5, TimeUnit.SECONDS);
            assertTrue("SSH changed data on round " + round, java.util.Arrays.equals(chunk, response));
        }
    }

    private static void exerciseUdpGateway(int port, Socks5Settings local) throws Exception {
        try (var ctrl = new Socket("127.0.0.1", port);
             var udp = new java.net.DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            authenticate(ctrl, local);
            ctrl.getOutputStream().write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
            var response = new DataInputStream(ctrl.getInputStream());
            assertArrayEquals(new byte[]{5, 0, 0, 1, 127, 0, 0, 1}, response.readNBytes(8));
            udp.connect(new InetSocketAddress("127.0.0.1", response.readUnsignedShort()));
            udp.setSoTimeout(5_000);
            byte[][] frames = new byte[2][];
            for (int i = 0; i < frames.length; ++i) {
                byte[] payload = new byte[1200 + i];
                new SecureRandom().nextBytes(payload);
                frames[i] = HevSocks5Pipeline.buildSocks5UdpPacket(i == 0 ? "192.0.2.25" : "2001:db8::23",
                        443, payload, 0, payload.length);
                udp.send(new java.net.DatagramPacket(frames[i], frames[i].length));
            }
            for (int i : new int[]{1, 1, 0}) {
                var answer = new java.net.DatagramPacket(new byte[1500], 1500);
                udp.receive(answer);
                assertArrayEquals(frames[i], java.util.Arrays.copyOf(answer.getData(), answer.getLength()));
            }
        }
    }

    private static void authenticate(Socket socket, Socks5Settings settings) throws Exception {
        socket.setSoTimeout(8000);
        var out = new java.io.DataOutputStream(socket.getOutputStream());
        var in = new DataInputStream(socket.getInputStream());
        out.write(new byte[]{5, 1, 2});
        assertArrayEquals(new byte[]{5, 2}, in.readNBytes(2));
        out.writeByte(1);
        for (String part : new String[]{settings.user, settings.pass}) {
            out.writeByte(part.length());
            out.write(part.getBytes(StandardCharsets.US_ASCII));
        }
        assertArrayEquals(new byte[]{1, 0}, in.readNBytes(2));
    }

    private static void exerciseProtectedRelay(int port, Socks5Settings local, boolean gatewayUnavailable) throws Exception {
        try (var socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(2000);
            socket.getOutputStream().write(new byte[]{5, 1, 0});
            assertArrayEquals(new byte[]{5, -1}, socket.getInputStream().readNBytes(2));
        }
        try (var socket = new Socket("127.0.0.1", port)) {
            authenticate(socket, local);
            var out = new java.io.DataOutputStream(socket.getOutputStream());
            var in = new DataInputStream(socket.getInputStream());
            out.write(new byte[]{5, 1, 0, 3, 11});
            out.writeBytes("finish.test");
            out.writeShort(7341);
            assertArrayEquals(new byte[]{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, in.readNBytes(10));
            byte[] bulk = new byte[1_048_589];
            new SecureRandom().nextBytes(bulk);
            out.write(bulk);
            socket.shutdownOutput();
            assertArrayEquals(bulk, in.readNBytes(bulk.length));
            assertEquals(-1, in.read());
        }
        try (var ctrl = new Socket("127.0.0.1", port);
             var udp = new java.net.DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
             var guard = new java.net.DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            authenticate(ctrl, local);
            ctrl.getOutputStream().write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
            var response = new DataInputStream(ctrl.getInputStream());
            assertArrayEquals(new byte[]{5, 0, 0, 1, 127, 0, 0, 1}, response.readNBytes(8));
            udp.connect(new InetSocketAddress("127.0.0.1", response.readUnsignedShort()));
            udp.setSoTimeout(5000);
            byte[] request = new byte[]{11, 12, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1};
            byte[] blocked = HevSocks5Pipeline.buildSocks5UdpPacket("127.0.0.1", guard.getLocalPort(), request, 0, request.length);
            udp.send(new java.net.DatagramPacket(blocked, blocked.length));
            // This loopback-only peer has no reachable destination sockets.
            // DNS still works when direct mode declines the UDPGW channel.
            if (gatewayUnavailable) {
                byte[] unavailable = HevSocks5Pipeline.buildSocks5UdpPacket(
                        "192.0.2.25", 443, request, 0, request.length);
                udp.send(new java.net.DatagramPacket(unavailable, unavailable.length));
            }
            var answer = new java.net.DatagramPacket(new byte[512], 512);
            for (int i = 0; i < 3; i++) {
                request[1] = (byte) i;
                request[2] = 1;
                byte[] query = HevSocks5Pipeline.buildSocks5UdpPacket("dns.test", 53, request, 0, request.length);
                udp.send(new java.net.DatagramPacket(query, query.length));
                answer.setLength(512);
                udp.receive(answer);
                request[2] |= (byte) 128;
                assertArrayEquals(request, HevSocks5Pipeline.parseSocks5UdpPacket(answer.getData(), 0, answer.getLength()).data);
            }
            guard.setSoTimeout(250);
            assertThrows(java.net.SocketTimeoutException.class, () -> guard.receive(answer));
        }
    }

    private static void checkBoundMessages(SshTunnelEngine ssh, LocalTunnelEngine relay) throws Exception {
        var service = new VortexVpnService();
        var binder = (VortexVpnService.VortexVpnBinder) service.onBind(null);
        var selected = VortexVpnService.class.getDeclaredField("selectedSsh");
        selected.setAccessible(true);
        selected.set(service, ssh);
        var relays = VortexVpnService.class.getDeclaredField("selectedRelays");
        relays.setAccessible(true);
        relays.set(service, relay == null ? List.of() : List.of(relay));
        var allowed = VortexVpnService.class.getDeclaredField("allowSelectedNotices");
        allowed.setAccessible(true);
        var state = VortexVpnService.class.getDeclaredMethod("setStateRaw", VPNState.class);
        state.setAccessible(true);
        state.invoke(service, VPNState.CONNECTED);
        assertNull(binder.getConnectionNotices());
        allowed.setBoolean(service, true);
        try {
            VortexLogManager.setProtectedSessionLogging(true);
            state.invoke(service, VPNState.CONNECTED);
            state.invoke(service, VPNState.CONNECTED);
            String protectedLog = VortexLogManager.getDisplayLogs().toString();
            assertTrue(protectedLog.contains("[SSH]\nWelcome\nمرحباً"));
            assertEquals(protectedLog.indexOf("Welcome"), protectedLog.lastIndexOf("Welcome"));
            assertFalse(protectedLog.contains("loopback"));
            assertFalse(protectedLog.contains("hidden"));
            assertFalse(protectedLog.contains("[SSH]\nPayload"));
            assertFalse(protectedLog.contains("[Tunnel]\nPayload"));
            assertNull(binder.getConnectionNotices());
            assertFalse(VortexLogManager.getClipboardLogs().contains("Welcome"));
            assertFalse(VortexLogManager.getAllLogsAsText().contains("Welcome"));
            state.invoke(service, VPNState.DISCONNECTED);
            assertFalse(VortexLogManager.getDisplayLogs().toString().contains("Welcome"));
            if (relay != null) {
                // A verified, selected non-SSH relay has its own display-only notice.
                selected.set(service, null);
                var filter = VortexVpnService.class.getDeclaredField("selectedNoticeFilter");
                filter.setAccessible(true);
                var account = new Socks5Settings();
                account.pass = "Payload";
                filter.set(service, RelayNoticeFilter.forSettings(account));
                state.invoke(service, VPNState.CONNECTED);
                assertFalse(VortexLogManager.getDisplayLogs().toString().contains("[Tunnel]\nPayload"));
                assertNull(filter.get(service));
                state.invoke(service, VPNState.DISCONNECTED);
                account.pass = "different";
                filter.set(service, RelayNoticeFilter.forSettings(account));
                state.invoke(service, VPNState.CONNECTED);
                assertTrue(VortexLogManager.getDisplayLogs().toString().contains("[Tunnel]\nPayload"));
                assertFalse(VortexLogManager.getClipboardLogs().contains("[Tunnel]\nPayload"));
                assertNull(binder.getConnectionNotices());
                state.invoke(service, VPNState.DISCONNECTED);
                selected.set(service, ssh);
            }
        } finally {
            VortexLogManager.setProtectedSessionLogging(false);
        }
        state.invoke(service, VPNState.ESTABLISHING_VPN);
        assertNull(binder.getConnectionNotices());
        state.invoke(service, VPNState.CONNECTED);
        var notices = binder.getConnectionNotices();
        assertNotNull(notices);
        assertEquals("Welcome\nمرحباً", notices.ssh);
        assertEquals(relay == null ? "" : "Payload", notices.proxy);
        state.invoke(service, VPNState.CONNECTED);
        String visible = VortexLogManager.getDisplayLogs().toString();
        assertTrue(visible.contains("[SSH]\nWelcome\nمرحباً"));
        assertEquals(visible.indexOf("Welcome"), visible.lastIndexOf("Welcome"));
        assertEquals(visible, VortexLogManager.getClipboardLogs());
        assertFalse(VortexLogManager.getAllLogsAsText().contains("Welcome"));
        assertFalse(visible.contains("loopback"));
        assertFalse(visible.contains("hidden"));
        state.invoke(service, VPNState.DISCONNECTED);
        assertFalse(VortexLogManager.getClipboardLogs().contains("Welcome"));
        assertNull(binder.getConnectionNotices());
    }
}
