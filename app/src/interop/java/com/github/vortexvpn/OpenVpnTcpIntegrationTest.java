package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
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

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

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

    private static void exercise(String mode) throws Exception {
        String peer = System.getenv("VORTEX_INTEROP_PEER");
        String server = System.getenv("VORTEX_OPENVPN_SERVER");
        assertNotNull("Build the loopback peer with native/core/test.sh", peer);
        assertNotNull("Provide an OpenVPN 2.7 server binary", server);
        ProcessBuilder builder = new ProcessBuilder(peer, "-test.run=^TestOpenVPNXrayOutbound$", "-test.timeout=30s");
        builder.environment().clear();
        builder.environment().put("VORTEX_OPENVPN_SERVER", server);
        builder.environment().put("VORTEX_JAVA_LAYERS", mode);
        Process process = builder.start();
        LocalTunnelEngine relay = null;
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
            vt.usePayload = mode.contains("payload");
            vt.useTls = mode.contains("tls");
            vt.allowInsecure = false;
            vt.sni = "server.test";
            vt.useProxy = mode.contains("proxy") || mode.contains("connect");
            if (vt.usePayload) {
                vt.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS;
                vt.customPayload = "GET /prelude HTTP/1.1[crlf]Host: outer.test[crlf][crlf]";
            }
            if (vt.useProxy) {
                vt.remoteProxy = (mode.contains("connect") ? "http://" : "") + "127.0.0.1:" + front;
            } else {
                input.remoteHostPort = "127.0.0.1:" + front;
            }
            Outbound<OpenVpnSettings> original = new Outbound<>();
            original.settings = input;
            original.protocol = "openvpn";
            original.vortexTunnel = vt;
            OpenVpnProfile profile = OpenVpnProfile.prepare(input);
            assertEquals("tcp", profile.proto);
            assertEquals(vt.useProxy ? backend : front, profile.port);
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                    "openvpn", "openvpn", "none", vt);
            if (!mode.equals("direct")) {
                relay = new LocalTunnelEngine(null,
                        VortexVpnService.prepareEffectiveTunnelSettings(original, plan),
                        profile.host, profile.port, "openvpn", "", "/");
                if (vt.useTls) {
                    LoopbackTls.trust(relay, info.get("ca").getAsString().getBytes(StandardCharsets.US_ASCII));
                }
                profile.host = "127.0.0.1";
                profile.port = relay.start();
                profile.wrapped = true;
            }
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write(new Gson().toJson(profile).getBytes(StandardCharsets.UTF_8));
            }
            assertTrue(mode, process.waitFor(25, TimeUnit.SECONDS));
            assertEquals(mode, 0, process.exitValue());
            assertEquals(mode, "OK", reader.readLine());
            if (relay != null) assertFalse(relay.isTunnelVerified());
        } finally {
            if (relay != null) relay.stop();
            process.destroyForcibly();
        }
    }
}
