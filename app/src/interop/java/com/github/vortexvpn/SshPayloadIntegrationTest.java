package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.VortexVpnService.VPNState;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.SshTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.SshSettings;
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
    @Test public void missingServerBannerIsATransportError() throws Exception { exercise("closed"); }

    private static void exercise(String mode) throws Exception {
        VortexLogManager.clear();
        ProcessBuilder builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"));
        builder.environment().clear();
        builder.environment().put("VORTEX_TEST_SSH", mode);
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
            config.password = info.get("password").getAsString();
            VortexTunnelSettings vt = new VortexTunnelSettings();
            if ("accept".equals(mode) || "legacy".equals(mode)) {
                boolean accept = "accept".equals(mode);
                vt.usePayload = vt.useProxy = true;
                vt.remoteProxy = config.hostPort;
                vt.payloadMode = accept ? VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS
                        : VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
                vt.customPayload = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
                if (!accept) vt.customPayload += "[split]GET / HTTP/1.1[crlf]Host: inner.test[crlf]"
                        + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
                relay = new LocalTunnelEngine(null, vt, "inner.test", 22,
                        accept ? "ssh" : "tcp", "", "/");
                port = relay.start();
            }
            ssh = new SshTunnelEngine(null, config, vt, "127.0.0.1", port);
            int socksPort = ssh.start();
            if ("reject".equals(mode) || "closed".equals(mode)) {
                assertFalse(ssh.waitForInitialHandshake(10000));
                assertEquals("reject".equals(mode) ? ErrorCode.SSH_AUTH_REJECTED
                        : ErrorCode.SSH_TRANSPORT_FAILED, ssh.failure());
                assertEquals("", ssh.getServerNotice());
                return;
            }
            assertTrue(mode, ssh.waitForInitialHandshake(10000));
            assertNull(ssh.failure());
            assertEquals("Welcome\nمرحباً", ssh.getServerNotice());
            if (relay != null) assertEquals("", relay.getVerifiedProxyNotice());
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
                // A live SOCKS listener alone says nothing about the remote SSH session.
                int ticks = longIdle ? 33 : 1;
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
        state.invoke(service, VPNState.ESTABLISHING_VPN);
        assertNull(binder.getConnectionNotices());
        state.invoke(service, VPNState.CONNECTED);
        var notices = binder.getConnectionNotices();
        assertNotNull(notices);
        assertEquals("Welcome\nمرحباً", notices.ssh);
        assertEquals(relay == null ? "" : "Payload", notices.proxy);
        state.invoke(service, VPNState.DISCONNECTED);
        assertNull(binder.getConnectionNotices());
    }
}
