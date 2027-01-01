package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.google.gson.Gson;
import com.google.gson.JsonParser;
import com.google.gson.reflect.TypeToken;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.ConscryptMode;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Import a real .ovpn before exercising the relay and both data channels through the local server. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class OpenVpnFileProxyIntegrationTest {
    @Test public void connect() throws Exception { viaFile("file-connect"); }
    @Test public void connectSame() throws Exception { viaFile("file-connect-same"); }
    @Test public void connectTls() throws Exception { viaFile("file-connect-tls"); }
    @Test public void connectSameTls() throws Exception { viaFile("file-connect-same-tls"); }
    @Test public void payload() throws Exception { viaFile("file-proxy-upgrade"); }
    @Test public void payloadSame() throws Exception { viaFile("file-proxy-upgrade-same"); }
    @Test public void payloadSameTwoUpgrades() throws Exception { viaFile("file-proxy-upgrade-same-extra101"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void payloadTls() throws Exception { viaFile("file-proxy-upgrade-tls"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void payloadSameTls() throws Exception { viaFile("file-proxy-upgrade-same-tls"); }
    @ConscryptMode(ConscryptMode.Mode.OFF)
    @Test public void payloadSameTlsReplyAfterReset() throws Exception { viaFile("file-proxy-upgrade-same-extra200-tls"); }

    private static void viaFile(String mode) throws Exception {
        var builder = new ProcessBuilder(System.getenv("VORTEX_INTEROP_PEER"),
                "-test.run=^TestOpenVPNXrayOutbound$", "-test.timeout=30s");
        builder.environment().clear();
        builder.environment().put("VORTEX_OPENVPN_SERVER", System.getenv("VORTEX_OPENVPN_SERVER"));
        builder.environment().put("VORTEX_JAVA_LAYERS", mode);
        Process process = builder.start();
        LocalTunnelEngine relay = null;
        try (var reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String setup = reader.readLine();
            assertTrue("Temporary OpenVPN server did not start", setup != null && setup.startsWith("{"));
            var peer = JsonParser.parseString(setup).getAsJsonObject();
            int front = peer.get("frontPort").getAsInt();
            int server = peer.get("serverPort").getAsInt();
            String profile = peer.get("profile").getAsString();
            if (mode.contains("same")) {
                profile = profile.replace("remote 127.0.0.1 " + server, "remote 127.0.0.1 " + front);
            }
            profile += "\nhttp-proxy 127.0.0.1 " + front + "\nhttp-proxy-option AGENT \"Relay Check\"\n";
            var row = ShareEngine.inspectText(profile, List.of()).items.get(0).incomingProxy;
            var gson = new Gson();
            Outbound<OpenVpnSettings> original = gson.fromJson(row.config,
                    new TypeToken<Outbound<OpenVpnSettings>>() {}.getType());
            original.settings.username = peer.get("user").getAsString();
            original.settings.password = peer.get("pass").getAsString();

            var runtime = OpenVpnProfile.prepare(original.settings);
            assertEquals(mode.contains("same") ? front : server, runtime.port);
            assertFalse(runtime.profile.contains("http-proxy"));
            var tunnel = original.vortexTunnel;
            assertTrue(tunnel.isProxyActive());
            assertEquals("127.0.0.1:" + front, tunnel.remoteProxy);
            assertFalse(tunnel.allowInsecure);
            tunnel.useTls = mode.contains("tls");
            tunnel.sni = "server.test";
            tunnel.usePayload = mode.contains("upgrade");
            if (tunnel.usePayload) {
                String path = tunnel.useTls ? "/tunnel" : "/openvpn-test-stream";
                tunnel.customPayload = "GET " + path + " HTTP/1.1[crlf]Host: outer.test[crlf]"
                        + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
            }
            original.vortexTunnel = runtime.resolveTunnel(tunnel);
            var plan = LocalTunnelEngine.buildLayerPlan("openvpn", "openvpn", "none", original.vortexTunnel);
            var effective = VortexVpnService.prepareEffectiveTunnelSettings(original, plan);
            assertEquals(!tunnel.usePayload, effective.openVpnHttpProxy != null);
            relay = new LocalTunnelEngine(null, effective, runtime.host, runtime.port, "openvpn", "", "/");
            if (tunnel.useTls) {
                LoopbackTls.trust(relay, peer.get("ca").getAsString().getBytes(StandardCharsets.US_ASCII));
            }
            runtime.port = relay.start();
            runtime.host = "127.0.0.1";
            runtime.wrapped = true;
            try (var input = process.getOutputStream()) {
                input.write(gson.toJson(runtime).getBytes(StandardCharsets.UTF_8));
            }
            assertTrue(mode, process.waitFor(25, TimeUnit.SECONDS));
            assertEquals(mode, 0, process.exitValue());
            assertEquals(mode, "OK", reader.readLine());
            assertTrue(mode, relay.getTotalBytesUplink() > 0 && relay.getTotalBytesDownlink() > 0);
        } finally {
            if (relay != null) relay.stop();
            process.destroyForcibly();
        }
    }
}
