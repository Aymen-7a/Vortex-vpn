package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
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

    @Test
    public void selectedProxyMismatchIsTerminalButOuterReadinessIsNotConnected() throws Exception {
        VortexVpnService service = new VortexVpnService();
        LocalTunnelEngine selected = new LocalTunnelEngine(null, settings(19080), "origin.example", 22, "ssh", "", "/");
        LocalTunnelEngine auxiliary = new LocalTunnelEngine(null, settings(19081), "aux.example", 22, "ssh", "", "/");
        setVerifierFixtureField(service, "selectedTransport", selected);
        setVerifierFixtureField(service, "currentCatchAllProtocol", "ssh");
        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.STARTING_LIBXI);
        java.lang.reflect.Method events = VortexVpnService.class.getDeclaredMethod("tunnelEventsFor", LocalTunnelEngine.class);
        events.setAccessible(true);
        LocalTunnelEngine.TunnelEventListener observer =
                (LocalTunnelEngine.TunnelEventListener) events.invoke(service, selected);
        LocalTunnelEngine.TunnelEventListener other =
                (LocalTunnelEngine.TunnelEventListener) events.invoke(service, auxiliary);
        observer.onPhaseChanged("PROXY_HANDSHAKE");
        observer.onRetryAfter(250);
        long retryWindow = (Long) getFixtureField(service, "retryNotBeforeMs");
        assertTrue(retryWindow > 0L);

        setVerifierFixtureField(service, "selectedTransport", auxiliary);
        observer.onPhaseChanged("TLS_HANDSHAKE");
        observer.onRetryAfter(120_000L);
        assertEquals(VortexVpnService.ConnectionPhase.PROXY_HANDSHAKE, service.getConnectionPhase());
        assertEquals(retryWindow, getFixtureField(service, "retryNotBeforeMs"));
        setVerifierFixtureField(service, "selectedTransport", selected);

        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.CONNECTED);
        observer.onPhaseChanged("TLS_HANDSHAKE");
        observer.onRetryAfter(120_000L);
        assertEquals(VortexVpnService.ConnectionPhase.PROXY_HANDSHAKE, service.getConnectionPhase());
        assertEquals(retryWindow, getFixtureField(service, "retryNotBeforeMs"));
        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.STARTING_LIBXI);

        observer.onHandshakeSuccess(LocalTunnelEngine.ConnectionMode.PROXY_PAYLOAD, false);
        observer.onPhaseChanged("CONNECTED");
        assertEquals(VortexVpnService.ConnectionPhase.PROXY_HANDSHAKE, service.getConnectionPhase());
        assertNull(service.getTransitionNotificationService().getLastRecord());

        java.lang.reflect.Method blocked = VortexVpnService.class.getDeclaredMethod("automaticReconnectBlocked");
        blocked.setAccessible(true);
        other.onHandshakeFailure(com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.HTTP_REDIRECT_UNSUPPORTED, "");
        observer.onHandshakeFailure(com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED, "");
        assertFalse((Boolean) blocked.invoke(service));

        observer.onHandshakeFailure(com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_RESPONSE_MISMATCH, "");
        assertTrue((Boolean) blocked.invoke(service));
        long starts = service.getWatchdogAutoReconnectTriggers();
        service.runWatchdogValidationCycle();
        service.onAirplaneModeEvent(true);
        java.lang.reflect.Method retry = VortexVpnService.class.getDeclaredMethod("scheduleAutoReconnect",
                com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.class, String.class, long.class);
        retry.setAccessible(true);
        retry.invoke(service, com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.CORE_EXITED, "test", 0L);
        assertEquals(starts, service.getWatchdogAutoReconnectTriggers());
        assertFalse(service.hasPendingReconnectAttempt());
        assertEquals(VortexVpnService.ConnectionPhase.PROXY_HANDSHAKE, service.getConnectionPhase());
        assertNull(service.getTransitionNotificationService().getLastRecord());
    }

    @Test
    public void rejectedProxyStatusesKeepTheirOwnEvidenceAndTheWorkingTcpPath() throws Exception {
        VortexTunnelSettings vt = settings(19080);
        vt.customPayload = "POST / HTTP/1.1[crlf]Host: proxy.example[crlf][crlf]" + OUTER;
        LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "origin.example", 22, "ssh", "", "/");
        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan("ssh", "ssh", "none", vt);
        assertEquals(LocalTunnelEngine.PayloadFinalKind.PROXY_PAYLOAD, plan.payloadKind);
        LocalTunnelEngine.FormattedPayloadResult fp = engine.buildFormattedPayload(
                vt.customPayload, "origin.example", 22, "", null, plan.payloadKind);
        assertEquals(2, fp.expectedResponses);
        String miss = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        String upgrade = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        String forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        String redirect = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://unrelated.example/\r\nContent-Length: 0\r\n\r\n";
        assertProxyRejects(engine, fp, miss + upgrade, 101,
                com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_RESPONSE_MISMATCH, false);
        assertProxyRejects(engine, fp, forbidden + upgrade, 403,
                com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.HTTP_TUNNEL_FORBIDDEN, false);
        assertProxyRejects(engine, fp, redirect, 301,
                com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.HTTP_REDIRECT_UNSUPPORTED, false);
        assertProxyRejects(engine, fp, "", -1,
                com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED, true);

        // A 403 consumed as an intermediate response by the established RAW TCP
        // upgrade path must not be reclassified as its final outcome.
        LocalTunnelEngine tcp = new LocalTunnelEngine(null, vt, "origin.example", 443, "tcp", "", "/");
        LocalTunnelEngine.FormattedPayloadResult legacy = tcp.buildFormattedPayload(
                vt.customPayload, "origin.example", 443, "", null, LocalTunnelEngine.PayloadFinalKind.WEBSOCKET_UPGRADE);
        assertEquals(101, tcp.consumeHttpHandshakeResponses(new PushbackInputStream(
                new ByteArrayInputStream(ascii(forbidden + upgrade)), 65536), legacy, false).finalStatusCode);
        assertFalse(tcp.isTunnelVerified());
    }

    private static void assertProxyRejects(LocalTunnelEngine engine, LocalTunnelEngine.FormattedPayloadResult fp,
                                          String response, int status,
                                          com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode code,
                                          boolean retryable) {
        LocalTunnelEngine.TunnelException failure = assertThrows(LocalTunnelEngine.TunnelException.class,
                () -> engine.consumeHttpHandshakeResponses(new PushbackInputStream(
                        new ByteArrayInputStream(ascii(response)), 65536), fp, false));
        assertEquals(status, failure.httpStatusCode);
        assertEquals(code, failure.errorCode);
        assertEquals(retryable, failure.errorCode.isRetryable());
        assertFalse(engine.isTunnelVerified());
        assertFalse(engine.isKeyExchangeVerified());
    }

    @Test
    public void nativeOpenVpnVerifierTokensAreExactTypedAndRespectRecoveryPolicy() throws Exception {
        String[] tokens = {"openvpn_profile_invalid", "openvpn_local_credentials", "openvpn_auth_failed",
                "openvpn_tls_verify_failed", "openvpn_endpoint_dns_failed", "openvpn_connect_timeout"};
        ErrorCode[] codes = {ErrorCode.PROFILE_INVALID, ErrorCode.OPENVPN_LOCAL_CREDENTIALS_UNAVAILABLE,
                ErrorCode.PROTOCOL_AUTH_FAILED, ErrorCode.OPENVPN_TLS_VERIFICATION_FAILED,
                ErrorCode.DNS_RESOLUTION_FAILED, ErrorCode.REMOTE_TIMEOUT};

        for (int i = 0; i < tokens.length; i++) {
            VortexVpnService service = openVpnVerifierFixture();
            long generation = sessionGeneration(service).get();
            acceptOpenVpnFixtureSignal(service, tokens[i], generation);
            assertEquals(tokens[i], codes[i], getFixtureField(service,
                    codes[i].isRetryable() ? "retryableOpenVpnVerifierFailure" : "terminalFailure"));
            assertNull(getFixtureField(service,
                    codes[i].isRetryable() ? "terminalFailure" : "retryableOpenVpnVerifierFailure"));
            assertNull("A failure never announces success", service.getTransitionNotificationService().getLastRecord());
        }
    }

    @Test
    public void nativeOpenVpnVerifierIgnoresUnscopedUnknownAndStaleSignals() throws Exception {
        VortexVpnService service = openVpnVerifierFixture();
        long stale = sessionGeneration(service).get();
        long active = sessionGeneration(service).incrementAndGet();
        java.net.Socket liveVerifier = new java.net.Socket();
        setActiveVerifierFixture(service, liveVerifier);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed", stale);
        assertFalse("A stale core cannot close the selected generation's verifier", liveVerifier.isClosed());
        setVerifierFixtureField(service, "isXrayConfigStale", true);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed", active);
        assertFalse("A superseded verifier is not closed by an IPC event", liveVerifier.isClosed());
        setVerifierFixtureField(service, "isXrayConfigStale", false);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed extra", active);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed ", active);
        acceptOpenVpnFixtureSignal(service, " openvpn_auth_failed", active);
        acceptOpenVpnFixtureSignal(service, "openvpn_unclassified", active);
        setVerifierFixtureField(service, "currentCatchAllProtocol", "vless");
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed", active);
        setVerifierFixtureField(service, "currentCatchAllProtocol", "openvpn");
        setVerifierFixtureField(service, "currentVerifierPort", 0);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed", active);
        setVerifierFixtureField(service, "currentVerifierPort", 1);
        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.CONNECTED);
        acceptOpenVpnFixtureSignal(service, "openvpn_auth_failed", active);
        assertNull(getFixtureField(service, "terminalFailure"));
        assertNull(getFixtureField(service, "retryableOpenVpnVerifierFailure"));
        assertFalse(liveVerifier.isClosed());
        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.STARTING_LIBXI);
        acceptOpenVpnFixtureSignal(service, "openvpn_tls_verify_failed", active);
        assertTrue("A terminal signal closes exactly the captured current verifier", liveVerifier.isClosed());
        assertEquals(ErrorCode.OPENVPN_TLS_VERIFICATION_FAILED, getFixtureField(service, "terminalFailure"));
    }

    private static void setActiveVerifierFixture(VortexVpnService service, java.net.Socket socket) throws Exception {
        @SuppressWarnings("unchecked")
        java.util.concurrent.atomic.AtomicReference<java.net.Socket> slot =
                (java.util.concurrent.atomic.AtomicReference<java.net.Socket>) getFixtureField(service, "activeVerifierSocket");
        slot.set(socket);
    }

    @Test
    public void terminalEvidenceAfterPositiveVerifyCleansUpOnlyTheCurrentAttempt() throws Exception {
        VortexVpnService service = org.robolectric.Robolectric.buildService(VortexVpnService.class).get();
        configureOpenVpnVerifierFixture(service);
        long old = sessionGeneration(service).get();
        long current = sessionGeneration(service).incrementAndGet();
        acceptOpenVpnFixtureSignal(service, "openvpn_profile_invalid", current);
        java.lang.reflect.Method finish = VortexVpnService.class.getDeclaredMethod(
                "finishStartupVerification", long.class, long.class, boolean.class);
        finish.setAccessible(true);

        finish.invoke(service, 0L, old, true);
        assertEquals("Stale completion must not tear down the new generation",
                VortexVpnService.VPNState.STARTING_LIBXI, getFixtureField(service, "vpnState"));

        finish.invoke(service, 0L, current, true);
        assertEquals(VortexVpnService.VPNState.DISCONNECTED, getFixtureField(service, "vpnState"));
        assertEquals(VortexVpnService.ConnectionPhase.FAILED, service.getConnectionPhase());
        assertEquals(ErrorCode.PROFILE_INVALID, getFixtureField(service, "terminalFailure"));
        assertNull(service.getTransitionNotificationService().getLastRecord());
        assertFalse(service.hasPendingReconnectAttempt());
        service.onDestroy();

        VortexVpnService expired = org.robolectric.Robolectric.buildService(VortexVpnService.class).get();
        configureOpenVpnVerifierFixture(expired);
        setVerifierFixtureField(expired, "activeProtectedExpiryMillis", 1L);
        finish.invoke(expired, 0L, sessionGeneration(expired).get(), true);
        assertEquals(VortexVpnService.VPNState.DISCONNECTED, getFixtureField(expired, "vpnState"));
        assertEquals(VortexVpnService.ConnectionPhase.FAILED, expired.getConnectionPhase());
        assertEquals(ErrorCode.PROTECTED_PROFILE_EXPIRED, getFixtureField(expired, "terminalFailure"));
        assertNull(expired.getTransitionNotificationService().getLastRecord());
        expired.onDestroy();
    }

    @Test
    public void obsoleteScheduledReconnectCannotQueueWorkForNewerCore() throws Exception {
        VortexVpnService service = openVpnVerifierFixture();
        long stale = sessionGeneration(service).get();
        long active = sessionGeneration(service).incrementAndGet();
        java.lang.reflect.Method enqueue = VortexVpnService.class.getDeclaredMethod(
                "enqueueReconnectIfCurrent", long.class);
        enqueue.setAccessible(true);

        enqueue.invoke(service, stale);
        assertEquals(false, getFixtureField(service, "isXrayConfigStale"));
        enqueue.invoke(service, active);
        assertEquals(true, getFixtureField(service, "isXrayConfigStale"));
    }

    private static VortexVpnService openVpnVerifierFixture() throws Exception {
        VortexVpnService service = new VortexVpnService();
        configureOpenVpnVerifierFixture(service);
        return service;
    }

    private static void configureOpenVpnVerifierFixture(VortexVpnService service) throws Exception {
        setVerifierFixtureField(service, "currentCatchAllProtocol", "openvpn");
        setVerifierFixtureField(service, "vpnState", VortexVpnService.VPNState.STARTING_LIBXI);
        setVerifierFixtureField(service, "verifierToken", "isolated-local-test");
        setVerifierFixtureField(service, "currentVerifierPort", 1);
        setVerifierFixtureField(service, "vortexCoreProcess", new Process() {
            @Override public boolean isAlive() { return true; }
            @Override public java.io.OutputStream getOutputStream() { return java.io.OutputStream.nullOutputStream(); }
            @Override public java.io.InputStream getInputStream() { return java.io.InputStream.nullInputStream(); }
            @Override public java.io.InputStream getErrorStream() { return java.io.InputStream.nullInputStream(); }
            @Override public int waitFor() { throw new AssertionError("Fixture must not wait indefinitely"); }
            @Override public boolean waitFor(long timeout, java.util.concurrent.TimeUnit unit) { return true; }
            @Override public int exitValue() { throw new IllegalThreadStateException("Fixture is live"); }
            @Override public void destroy() { }
        });
    }

    private static void acceptOpenVpnFixtureSignal(VortexVpnService service, String line, long generation) throws Exception {
        java.lang.reflect.Method method = VortexVpnService.class.getDeclaredMethod(
                "recordOpenVpnVerifierFailure", String.class, long.class);
        method.setAccessible(true);
        method.invoke(service, line, generation);
    }

    private static Object getFixtureField(VortexVpnService service, String name) throws Exception {
        java.lang.reflect.Field field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(service);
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
