package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.ConscryptMode;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class OpenVpnTcpIntegrationTest {
    @Test public void directTcp() throws Exception { exercise("direct"); }
    @Test public void proxyTcp() throws Exception { exercise("connect"); }
    @Test public void directTls() throws Exception { exercise("tls"); }
    @Test public void proxyTls() throws Exception { exercise("connect-tls"); }
    @Test public void integratedPayload() throws Exception { exercise("payload"); }
    @Test public void integratedPayloadTls() throws Exception { exercise("payload-tls"); }
    @Test public void standalonePayload() throws Exception { exercise("proxy-payload"); }
    @Test public void standalonePayloadTls() throws Exception { exercise("proxy-payload-tls"); }
    @Test public void explicitConnectThenPayloadTls() throws Exception { exercise("connect-payload-tls"); }
    @Test public void rawUpgradeViaProxy() throws Exception { exercise("proxy-upgrade"); }
    // The desktop Conscrypt shim drops SSLParameters ALPN. Use JSSE for
    // the peer that requires both SNI and an actual HTTP/1.1 negotiation.
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void rawUpgradeInsideTls() throws Exception { exercise("proxy-upgrade-tls"); }
    @Test public void twoRawUpgradesInOneWrite() throws Exception { exercise("proxy-upgrade-extra101"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void twoRawUpgradesInsideTls() throws Exception { exercise("proxy-upgrade-extra101-tls"); }
    @Test public void tunnelReplyAfterClientReset() throws Exception { exercise("proxy-upgrade-extra200"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void tunnelReplyAfterClientResetInsideTls() throws Exception { exercise("proxy-upgrade-extra200-tls"); }
    @Test public void verifierOverTwoUpgrades() throws Exception { exercise("proxy-upgrade-extra101-verify"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void verifierAfterClientResetInsideTls() throws Exception { exercise("proxy-upgrade-extra200-verify-tls"); }
    @Test public void badRequestAfterUpgrade() throws Exception {
        exercise("proxy-upgrade-deny400", 400, ErrorCode.PROXY_CONNECT_REJECTED);
    }
    @Test public void forbiddenAfterUpgrade() throws Exception {
        exercise("proxy-upgrade-deny403", 403, ErrorCode.PAYLOAD_HTTP_FORBIDDEN);
    }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void proxyChallengeAfterUpgradeInsideTls() throws Exception {
        exercise("proxy-upgrade-deny407-tls", 407, ErrorCode.PROXY_AUTH_REQUIRED);
    }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void htmlAfterUpgradeInsideTls() throws Exception {
        exercise("proxy-upgrade-denyhtml-tls", 200, ErrorCode.PROXY_CONNECT_REJECTED);
    }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void secondHeaderOnlyAfterCompleteReplyInsideTls() throws Exception { exercise("proxy-upgrade-staged-tls"); }
    @Test public void verifiedAfterChunkedNotFound() throws Exception {
        exercise("proxy-upgrade-notfound-verify");
    }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void verifiedAfterChunkedNotFoundAndMiddleUpgradeInsideTls() throws Exception {
        exercise("proxy-upgrade-notfound-multi-verify-tls");
    }
    @Test public void verifiedAfterMultiPortResponse() throws Exception {
        exercise("proxy-upgrade-multiport-verify");
    }
    @Test public void upgradeEndsPayloadAtFirstHeader() throws Exception { exercise("proxy-upgrade-multi"); }
    @Test public void websocketGateway() throws Exception { exercise("proxy-rfc6455"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void websocketGatewayInsideTls() throws Exception { exercise("proxy-rfc6455-tls"); }
    @Test public void explicitConnectToSameEndpointBeforeTls() throws Exception { exercise("connect-same-tls"); }
    @Test public void encryptedProxyConnect() throws Exception { exercise("connect-https"); }
    @Test public void encryptedProxyPayload() throws Exception { exercise("proxy-upgrade-https"); }
    @Test public void encryptedProxyBeforeServerTls() throws Exception { exercise("connect-https-tls"); }
    @Test public void silentGatewayAfterUpgradeNeverAuthenticates() throws Exception { exercise("proxy-upgrade-silent"); }
    @Test public void wrongServiceAfterUpgradeNeverAuthenticates() throws Exception { exercise("proxy-upgrade-wrong"); }

    private static void exercise(String mode) throws Exception {
        exercise(mode, 0, null);
    }

    private static void exercise(String mode, int rejectedStatus, ErrorCode expectedError) throws Exception {
        String peer = System.getenv("VORTEX_INTEROP_PEER");
        String server = System.getenv("VORTEX_OPENVPN_SERVER");
        assertNotNull("Build the loopback peer with native/core/test.sh", peer);
        assertNotNull("Provide an OpenVPN 2.7 server binary", server);
        ProcessBuilder builder = new ProcessBuilder(peer, "-test.run=^TestOpenVPNXrayOutbound$", "-test.timeout=30s");
        builder.environment().clear();
        builder.environment().put("VORTEX_OPENVPN_SERVER", server);
        builder.environment().put("VORTEX_JAVA_LAYERS", mode);
        boolean verify = mode.contains("-verify");
        if (verify) builder.environment().put("VORTEX_TEST_VERIFIER", "1");
        Process process = builder.start();
        LocalTunnelEngine relay = null;
        AtomicReference<ErrorCode> failureCode = new AtomicReference<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                process.getInputStream(), StandardCharsets.UTF_8))) {
            String setup = reader.readLine();
            assertTrue("Temporary OpenVPN server did not start", setup != null && setup.startsWith("{"));
            JsonObject info = JsonParser.parseString(setup).getAsJsonObject();
            int front = info.get("frontPort").getAsInt();
            int backend = info.get("serverPort").getAsInt();
            OpenVpnSettings input = new OpenVpnSettings();
            input.ovpnConfig = info.get("profile").getAsString();
            input.username = info.get("user").getAsString();
            input.password = info.get("pass").getAsString();
            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = mode.contains("payload") || mode.contains("upgrade") || mode.contains("rfc6455");
            vt.useTls = mode.contains("tls");
            vt.allowInsecure = false;
            vt.sni = "server.test";
            vt.useProxy = mode.contains("proxy") || mode.contains("connect");
            if (mode.contains("payload")) {
                vt.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS;
                vt.customPayload = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
            } else if (vt.usePayload) {
                String path = vt.useTls || mode.contains("-extra") || mode.contains("-deny")
                        ? "/tunnel" : "/openvpn-test-stream";
                vt.customPayload = "GET " + path + " HTTP/1.1[crlf]Host: outer.test[crlf]"
                        + "Upgrade: websocket[crlf]Connection: Upgrade[crlf]"
                        + (mode.contains("rfc6455")
                            ? "Sec-WebSocket-Key: [ws_key][crlf]Sec-WebSocket-Version: 13[crlf]" : "")
                        + "[crlf]";
                if (mode.contains("multi")) {
                    vt.customPayload += "GET /unused HTTP/1.1[crlf]Host: [host][crlf][crlf]";
                }
                if (mode.contains("staged")) {
                    vt.customPayload = "GET /status HTTP/1.1[crlf]Host: outer.test[crlf][crlf][split]"
                            + vt.customPayload;
                }
                if (mode.contains("-notfound")) {
                    vt.customPayload = "GET " + path + " HTTP/1.1[crlf]Host: outer.test[crlf*2]" + vt.customPayload;
                }
            }
            if (vt.useProxy) {
                String scheme = mode.contains("https") ? "https://" : mode.contains("connect") ? "http://" : "";
                vt.remoteProxy = scheme + "127.0.0.1:" + front;
                if (mode.contains("same")) input.remoteHostPort = "127.0.0.1:" + front;
            } else {
                input.remoteHostPort = "127.0.0.1:" + front;
            }
            Outbound<OpenVpnSettings> original = new Outbound<>();
            original.settings = input;
            original.protocol = "openvpn";
            original.vortexTunnel = vt;
            OpenVpnProfile profile = OpenVpnProfile.prepare(input);
            assertEquals("tcp", profile.proto);
            assertEquals(vt.useProxy && !mode.contains("same") ? backend : front, profile.port);
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                    "openvpn", "openvpn", "none", vt);
            if (!mode.equals("direct")) {
                relay = new LocalTunnelEngine(null,
                        VortexVpnService.prepareEffectiveTunnelSettings(original, plan),
                        profile.host, profile.port, "openvpn", "", "/");
                relay.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                    @Override public void onHandshakeFailure(ErrorCode reason, String message) {
                        failureCode.compareAndSet(null, reason);
                    }
                });
                if (vt.useTls || mode.contains("https")) {
                    LoopbackTls.trust(relay, info.get("ca").getAsString().getBytes(StandardCharsets.US_ASCII));
                }
                profile.host = "127.0.0.1";
                profile.port = relay.start();
                profile.wrapped = true;
            }
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write(new Gson().toJson(profile).getBytes(StandardCharsets.UTF_8));
                if (verify) {
                    stdin.write('\n');
                    stdin.flush();
                    OpenVpnVerifierIntegrationTest.verifySession(reader, stdin);
                }
            }
            assertTrue(mode, process.waitFor(25, TimeUnit.SECONDS));
            assertEquals(mode, 0, process.exitValue());
            assertEquals(mode, "OK", reader.readLine());
            if (relay != null) {
                assertFalse(relay.isTunnelVerified());
                assertTrue(mode, relay.getTotalBytesUplink() > 0);
                if (mode.endsWith("silent")) {
                    assertEquals(0, relay.getTotalBytesDownlink());
                    assertEquals("OpenVPN client data sent, no reply from relay", relay.onOpenVpnStartupFailure());
                } else if (mode.endsWith("wrong")) {
                    assertEquals("Relay returned an SSH banner instead of OpenVPN", relay.onOpenVpnStartupFailure());
                } else if (expectedError != null) {
                    assertEquals("HTTP response entered the OpenVPN stream", 0, relay.getTotalBytesDownlink());
                    assertEquals(mode, expectedError, failureCode.get());
                    String failure = relay.onOpenVpnStartupFailure();
                    assertTrue(mode, failure.contains("HTTP " + rejectedStatus));
                    assertFalse(failure.contains("private-test"));
                    assertFalse(failure.contains("Denied"));
                } else {
                    assertNull(mode, failureCode.get());
                    assertTrue(mode, relay.getTotalBytesDownlink() > 0);
                }
            }
        } finally {
            if (relay != null) relay.stop();
            if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly();
        }
    }
}
