package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharing.ShareValidator;
import com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.PayloadFinalKind;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.google.gson.Gson;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.nio.charset.StandardCharsets;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class AcceptPayloadsTest {
    private static final String RESPONSE = "HTTP/1.1 101 <b>arbitrary text</b>\r\n"
            + "uPgRaDe: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";

    private static VortexTunnelSettings accept() {
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS;
        vt.customPayload = "GET / HTTP/1.1[crlf]Host: outer.test[crlf]Upgrade: websocket[crlf][crlf]";
        return vt;
    }

    private static LocalTunnelEngine engine(VortexTunnelSettings vt) {
        return new LocalTunnelEngine(null, vt, "inner.test", 443, "ws", "inner.test", "/inner");
    }

    @Test public void optInPersistsWithoutMigratingPublishedProfiles() {
        Gson gson = new Gson();
        var old = gson.fromJson("{'usePayload':true,'remoteProxy':'outer.test:80'}", VortexTunnelSettings.class);
        old.normalizeAndMigrate();
        assertTrue(old.isProxyActive());
        assertFalse(old.isAcceptPayloads());
        var vt = accept();
        vt.remoteProxy = "draft.test:8080";
        vt = gson.fromJson(gson.toJson(vt), VortexTunnelSettings.class);
        vt.normalizeAndMigrate();
        assertTrue(vt.isAcceptPayloads());
        assertFalse(vt.isProxyActive());
        vt.usePayload = false;
        assertFalse(vt.isAcceptPayloads());
        vt.remoteProxy = vt.customPayload = "";
        assertTrue(vt.hasAnyConfiguredValues());
        assertTrue(ShareValidator.hasAnyNonDefaultVortexTunnelField(vt));
    }

    @Test public void singleOpaqueHeaderDoesNotBecomeARealWebSocketRequest() throws Exception {
        var vt = accept();
        LocalTunnelEngine engine = engine(vt);
        var plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "tls", vt);
        assertEquals(PayloadFinalKind.OPAQUE_PREFACE, plan.payloadKind);
        assertFalse(plan.engineOwnsWebSocket);
        assertFalse(plan.engineOwnsHttpUpgrade);
        assertFalse(plan.engineOwnsTls);
        assertEquals("ws", plan.effectiveXrayNetwork);
        assertEquals("tls", plan.effectiveXraySecurity);
        var payload = engine.buildFormattedPayload(vt.customPayload, "inner.test", 443,
                null, "must-never-be-added", plan.payloadKind);
        assertNull(payload.expectedWsAccept);
        assertEquals(1, payload.expectedResponses);
        assertEquals("GET / HTTP/1.1\r\nHost: outer.test\r\nUpgrade: websocket\r\n\r\n", payload.payload);
        var connect = engine.buildFormattedPayload("CONNECT [host_port] HTTP/1.1[crlf]", "inner.test",
                443, null, null, plan.payloadKind);
        assertEquals("CONNECT inner.test:443 HTTP/1.1\r\n\r\n", connect.payload);
        engine.setPreWarmEnabled(true);
        assertFalse(engine.isPreWarmEnabled());
    }

    @Test public void preservesNextProtocolEvenWithSplitOrCoalescedResponse() throws Exception {
        var vt = accept();
        var engine = engine(vt);
        var fp = engine.buildFormattedPayload(vt.customPayload, "inner.test", 443, "", null,
                PayloadFinalKind.OPAQUE_PREFACE);
        for (int step : new int[]{1, 2, 5, 64, 4096}) {
            String next = "\u0000\u0016\u0003\u0003\u00ffHTTP/1.1 101\r\n\r\nSSH-2.0-test\r\n";
            byte[] data = (RESPONSE + next).getBytes(StandardCharsets.ISO_8859_1);
            var source = new ByteArrayInputStream(data) {
                @Override public int available() { return Math.min(step, super.available()); }
            };
            var stream = new PushbackInputStream(source, 65536);
            var reply = engine.consumeHttpHandshakeResponses(stream, fp, false);
            assertEquals(101, reply.finalStatusCode);
            assertEquals("PENDING_CORE_AUTH", reply.wsVerificationResult);
            assertFalse(reply.isWebSocketFramed);
            assertFalse(engine.isTunnelVerified());
            assertFalse(engine.isKeyExchangeVerified());
            assertArrayEquals(next.getBytes(StandardCharsets.ISO_8859_1), stream.readAllBytes());
        }
    }

    @Test public void rejectsWrongOrAmbiguousOuterReply() {
        var vt = accept();
        var engine = engine(vt);
        var fp = engine.buildFormattedPayload(vt.customPayload, "inner.test", 443, "", null,
                PayloadFinalKind.OPAQUE_PREFACE);
        for (String invalid : new String[]{"", "HTTP/1.1 101 Switching Protocols\r\n\r\n",
                RESPONSE.substring(0, RESPONSE.length() - 1), RESPONSE.replace("101", "200"),
                RESPONSE.replace("WebSocket", "h2c"), RESPONSE.replace("keep-alive", "close"),
                RESPONSE.replace("uPgRaDe:", "Sec-WebSocket-Accept: present\r\nUpgrade:"),
                RESPONSE.replace("uPgRaDe:", "Content-Length: 8\r\nUpgrade:"),
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" + RESPONSE,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".repeat(2),
                "HTTP/1.1 404 Not Found\r\n\r\n" + RESPONSE, "HTTP/1.1 407 Proxy Auth\r\n\r\n",
                "HTTP/1.1 101 " + "x".repeat(65536) + "\r\n\r\n"}) {
            var stream = new PushbackInputStream(new ByteArrayInputStream(
                    invalid.getBytes(StandardCharsets.ISO_8859_1)), 65536);
            var error = assertThrows(TunnelException.class, () -> engine.consumeHttpHandshakeResponses(stream, fp, false));
            if (invalid.contains("407")) assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, error.errorCode);
            if (invalid.startsWith("HTTP/1.1 403")) assertEquals(403, error.httpStatusCode);
            if (invalid.startsWith("HTTP/1.1 404")) assertEquals(404, error.httpStatusCode);
            assertFalse(engine.isTunnelVerified());
        }
    }

    @Test public void validatesWireSizeAndSingleHeaderAfterMacroExpansion() throws Exception {
        LocalTunnelEngine.validateAcceptPayload("X[split]Y[crlf][instant_split][crlf]");
        LocalTunnelEngine.validateAcceptPayload("x".repeat(65532));
        for (String invalid : new String[]{"[crlf][crlf]", "y".repeat(65533), "ش".repeat(32767),
                "A[crlf][crlf][split]B", "A[ssl_split]B", "X[crlf]Proxy-Authorization: test",
                "X[crlf]Proxy-[split]Authorization: test"}) {
            assertThrows(TunnelException.class, () -> LocalTunnelEngine.validateAcceptPayload(invalid));
        }
        for (String valid : new String[]{"outer.test:80", "[::1]:8080", "http://outer.test:8080", "socks5://outer.test:1080"}) {
            LocalTunnelEngine.validateAcceptProxy(valid);
        }
        for (String invalid : new String[]{"outer.test", "u:p@outer.test:80", "outer.test:0", "outer.test:90000",
                "ftp://outer.test:80", "https://outer.test:443", "http://outer.test:80/path"}) {
            assertThrows(TunnelException.class, () -> LocalTunnelEngine.validateAcceptProxy(invalid));
        }
    }

    @Test public void tlsAndTransportBelongToOneLayer() throws Exception {
        for (String n : new String[]{"tcp","ws","httpupgrade","xhttp","grpc"}) {
            var vt = accept();
            vt.sni = "inner.test";
            vt.tlsVersion = "TLSv1.3";
            vt.useTls = true;
            vt.allowInsecure = false;
            var plan = LocalTunnelEngine.buildLayerPlan("vless", n, "none", vt);
            var ob = new Outbound<>();
            ob.streamSettings = new StreamSettings();
            ob.vortexTunnel = vt;
            assertFalse(VortexVpnService.prepareEffectiveTunnelSettings(ob, plan).useTls);
            VortexVpnService.applyLayerPlanToOutboundStreamSettings(ob, "transport.test", "inner.test", "/svc", plan);
            assertEquals("tls", ob.streamSettings.security);
            assertEquals("inner.test", ob.streamSettings.tlsSettings.serverName);
            assertEquals("1.3", ob.streamSettings.tlsSettings.minVersion);
            assertEquals("1.3", ob.streamSettings.tlsSettings.maxVersion);
            assertEquals(n, ob.streamSettings.network);
        }
        for (String p : new String[]{"ssh","openvpn"}) {
            var vt = accept();
            vt.useTls = true;
            var plan = LocalTunnelEngine.buildLayerPlan(p, p, "none", vt);
            assertTrue(plan.engineOwnsTls);
            assertEquals("none", plan.effectiveXraySecurity);
        }
    }

    @Test public void scrubGsonTreeAfterPrivateHandoff() {
        var config = com.google.gson.JsonParser.parseString(
                "{'outbounds':[{'protocol':'openvpn','settings':{'profile':'sample-private',"
                        + "'username':'sample-private','password':'sample-private'}}],"
                        + "'inbounds':[{'settings':{'accounts':[{'user':'verify','pass':'sample-private'}]}}]}");
        assertEquals(5, ZeroStringFieldSanitizer.sanitizeOutboundSecrets(config));
        assertFalse(config.toString().contains("sample-private"));
        assertTrue(config.toString().contains("openvpn"));
    }

    @Test public void removesRuntimeProfileAndProbeCredentialsFromLogs() {
        for (String line : new String[]{"{\"profile\":\"sensitive-test\"}", "{\"ovpnConfig\":\"sensitive-test\"}",
                "{\"accounts\":[{\"pass\":\"sensitive-test\"}]}", "log: <auth-user-pass>\\nsensitive-test",
                "log: <tls-crypt>sensitive-test", "{\"username\":\"sensitive-test\"}",
                "-----BEGIN CERTIFICATE-----\\nsensitive-test"}) {
            assertFalse(VortexLogManager.redactSensitive(line).contains("sensitive-test"));
        }
        assertFalse(VortexLogManager.redactSensitive("{\"password\":\"quote\\\"sensitive-test\"}")
                .contains("sensitive-test"));
        String proxyPassword = java.util.UUID.randomUUID().toString();
        String filtered = VortexLogManager.redactSensitive("socks5://sensitive-test:" + proxyPassword + "@proxy.test:1080");
        assertFalse(filtered.contains("sensitive-test"));
        assertFalse(filtered.contains(proxyPassword));
        assertEquals("OpenVPN authentication rejected",
                VortexLogManager.redactSensitive("OpenVPN authentication rejected"));
    }

    @Test public void openVpnEndpointAndInlineCredentialsRemainConsistent() throws Exception {
        OpenVpnSettings s = new OpenVpnSettings();
        s.ovpnConfig = "client\r\ndev tun\r\nremote vpn.test 443 tcp-client\r\nproto udp\r\n"
                + "remote other.test 1194\r\n<auth-user-pass>\r\nuser\r\n; test  \r\n</auth-user-pass>\r\n"
                + "<ca>\r\nTEST-CA\r\n</ca>\r\n";
        var profile = OpenVpnProfile.prepare(s);
        assertEquals("vpn.test", profile.host);
        assertEquals(443, profile.port);
        assertEquals("tcp", profile.proto);
        assertEquals("; test  ", profile.password);
        assertFalse(profile.profile.contains("; test"));
        assertFalse(profile.profile.contains("other.test"));
        assertTrue(profile.profile.contains("remote-cert-tls server"));
        assertTrue(profile.profile.contains("\nping 5\n"));
        s.username = "manual";
        assertThrows(OpenVpnProfile.CredentialsRequired.class, () -> OpenVpnProfile.prepare(s));
        s.password = java.util.UUID.randomUUID().toString();
        s.customOptionsEnabled = true;
        s.customOptions = "ping 10\nping-restart 60";
        assertTrue(OpenVpnProfile.prepare(s).profile.contains("ping-restart 60"));
        assertFalse(OpenVpnProfile.prepare(s).profile.contains("\nping 5\n"));
        s.customOptions = "keepalive 15 90";
        assertFalse(OpenVpnProfile.prepare(s).profile.contains("\nping 5\n"));
        s.customOptions = "remote unwanted.test 443";
        assertThrows(IOException.class, () -> OpenVpnProfile.prepare(s));
    }
}
