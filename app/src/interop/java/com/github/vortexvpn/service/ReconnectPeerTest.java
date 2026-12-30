package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.SshTunnelEngine;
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
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class ReconnectPeerTest {
    private static Field field(String name) throws Exception {
        Field field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    /** The outer 101 succeeds all three times. Only the middle SSH login fails. */
    @Test public void busyAccountAfterUpgradeRecoversOnlyAfterAnotherAuthenticatedExchange() throws Exception {
        ProcessBuilder builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"));
        builder.environment().clear();
        builder.environment().put("VORTEX_TEST_SSH", "recover");
        Process peer = builder.start();
        VortexVpnService service = new VortexVpnService() {
            @Override public boolean hasActiveUnderlyingNetwork() { return true; }
        };
        ReconnectPolicy recovery = (ReconnectPolicy) field("recovery").get(service);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                peer.getInputStream(), StandardCharsets.UTF_8))) {
            JsonObject info = JsonParser.parseString(reader.readLine()).getAsJsonObject();
            for (int attempt = 1; attempt <= 3; attempt++) {
                recovery.selectRoute(42, "same-loopback-profile");
                SshSettings config = new SshSettings();
                config.hostPort = "127.0.0.1:" + info.get("port").getAsInt();
                config.username = "loopback";
                config.password = info.get("password").getAsString();
                config.hostKeySha256 = recovery.recoveryKey();
                if (attempt == 3) assertEquals(info.get("hostKey").getAsString(), config.hostKeySha256);

                VortexTunnelSettings vt = new VortexTunnelSettings();
                vt.useProxy = vt.usePayload = true;
                vt.remoteProxy = config.hostPort;
                vt.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS;
                vt.customPayload = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
                var relay = new LocalTunnelEngine(null, vt, "inner.test", 22, "ssh", "", "/");
                SshTunnelEngine ssh = null;
                try {
                    ssh = new SshTunnelEngine(null, config, vt, "127.0.0.1", relay.start());
                    int local = ssh.start();
                    boolean authenticated = ssh.waitForInitialHandshake(10_000);
                    assertEquals(info.get("hostKey").getAsString(), ssh.checkedHostKey());
                    if (attempt == 2) {
                        assertFalse(authenticated);
                        assertEquals(ErrorCode.SSH_AUTH_REJECTED, ssh.failure());
                        assertEquals("", ssh.getServerNotice());
                        field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
                        field("selectedSsh").set(service, ssh);
                        var fail = VortexVpnService.class.getDeclaredMethod(
                                "handleAuthOrVerificationFailure", String.class);
                        fail.setAccessible(true);
                        fail.invoke(service, "Loopback handshake");
                        assertEquals(VortexVpnService.ConnectionPhase.RECONNECTING, service.getConnectionPhase());
                        var pending = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
                        assertNotNull(pending);
                        assertFalse(field("isXrayConfigStale").getBoolean(service));
                        pending.get(10, TimeUnit.SECONDS);
                        assertTrue(field("isXrayConfigStale").getBoolean(service));
                        assertEquals(1, recovery.authRetries());
                        continue;
                    }
                    assertTrue(authenticated);
                    Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", local));
                    try (Socket channel = new Socket(proxy)) {
                        channel.connect(InetSocketAddress.createUnresolved("echo.test", 7341), 5000);
                        channel.setSoTimeout(5000);
                        channel.getOutputStream().write(attempt);
                        assertEquals(attempt, channel.getInputStream().read());
                    }
                    recovery.verified(ssh.checkedHostKey());
                    assertEquals(0, recovery.authRetries());
                } finally {
                    if (ssh != null) ssh.stop();
                    relay.stop();
                }
            }
        } finally {
            recovery.verified(null);
            service.onDestroy();
            peer.destroyForcibly();
            assertTrue(peer.waitFor(5, TimeUnit.SECONDS));
        }
    }
}
