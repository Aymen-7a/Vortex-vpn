package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.HeartbeatChecks;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.google.gson.Gson;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelVerificationTest {
    @Test public void activeTrafficCannotDeferTheSelectedProofForever() {
        var traffic = new VortexVpnService.HeartbeatTraffic();
        traffic.lastProofAt = 100;
        traffic.update(55, 66, 0, 0, 30000);
        assertTrue(traffic.recentlyActive(30099, 8000, 0));
        assertFalse(traffic.recentlyActive(30100, 8000, 0));
        traffic.lastProofAt = 30300;
        assertTrue(traffic.recentlyActive(30301, 8000, 0));
        assertFalse(traffic.recentlyActive(30301, 8000, 1));
    }

    @Test public void heartbeatSchedulerCoalescesBurstsAndInvalidatesPreviousNetwork() {
        var queue = new java.util.ArrayDeque<Runnable>();
        var checks = new HeartbeatChecks(queue::add);
        var events = new java.util.ArrayList<String>();
        checks.request(false, active -> {
            assertTrue(checks.current(active));
            events.add("probe");
            checks.request(false, ignored -> fail("overlapping probe"));
            checks.request(true, ignored -> fail("intermediate network"));
            assertFalse(checks.current(active));
            checks.request(true, refreshed -> {
                assertTrue(checks.current(refreshed));
                events.add("refresh");
            });
        });
        for (int i = 0; i < 50; i++) checks.request(false, ignored -> fail("timer pileup"));
        assertEquals(1, queue.size());
        queue.remove().run();
        assertTrue(queue.isEmpty());
        assertEquals(List.of("probe", "refresh"), events);
    }

    @Test public void cancelledAndRejectedPulsesCannotBlockANewSession() {
        var queue = new java.util.ArrayDeque<Runnable>();
        var reject = new java.util.concurrent.atomic.AtomicBoolean(true);
        var checks = new HeartbeatChecks(task -> {
            if (reject.getAndSet(false)) throw new java.util.concurrent.RejectedExecutionException();
            queue.add(task);
        });
        checks.request(false, ticket -> fail());
        checks.request(false, ticket -> fail());
        checks.invalidate();
        queue.remove().run();
        checks.request(false, ticket -> { throw new IllegalStateException(); });
        queue.remove().run();
        boolean[] ran = {false};
        checks.request(false, ticket -> ran[0] = checks.current(ticket));
        queue.remove().run();
        assertTrue(ran[0]);
    }

    private static com.google.gson.JsonObject runtime(String json) {
        var config = new Gson().fromJson(json, com.google.gson.JsonObject.class);
        VortexVpnService.sanitizeXrayV26RemovedFields(config);
        return config;
    }

    @Test public void nonDefaultLevelsInheritIdleAndHalfCloseButKeepOverrides() {
        var json = runtime("{'policy':{'levels':{'0':{'connIdle':86400,'downlinkOnly':120},'4':{'connIdle':700}}},"
                + "'outbounds':[{'protocol':'vless','settings':{'vnext':[{'users':[{'level':7}]}]}},"
                + "{'protocol':'trojan','settings':{'servers':[{'level':4}]}}]}");
        var levels = json.getAsJsonObject("policy").getAsJsonObject("levels");
        assertEquals(86400, levels.getAsJsonObject("7").get("connIdle").getAsInt());
        assertEquals(120, levels.getAsJsonObject("7").get("downlinkOnly").getAsInt());
        assertEquals(700, levels.getAsJsonObject("4").get("connIdle").getAsInt());
        assertNotSame(levels.get("0"), levels.get("7"));
    }

    @Test public void chainAndXhttpDownloadKeepTheirOwnSocketOptions() {
        var json = runtime("{'outbounds':[{'protocol':'vless','streamSettings':{'network':'xhttp',"
                + "'sockopt':{'dialerProxy':'route','tcpKeepAliveIdle':12},"
                + "'xHttpSettings':{'extra':{'downloadSettings':{'sockopt':{'tcpUserTimeout':15000}}}}}}]}");
        var ss = json.getAsJsonArray("outbounds").get(0).getAsJsonObject().getAsJsonObject("streamSettings");
        var sock = ss.getAsJsonObject("sockopt");
        assertEquals("route", sock.get("dialerProxy").getAsString());
        assertEquals(12, sock.get("tcpKeepAliveIdle").getAsInt());
        assertEquals(4, sock.get("tcpKeepAliveInterval").getAsInt());
        assertEquals(20000, sock.get("tcpUserTimeout").getAsInt());
        var down = ss.getAsJsonObject("xHttpSettings").getAsJsonObject("extra")
                .getAsJsonObject("downloadSettings").getAsJsonObject("sockopt");
        assertEquals(15000, down.get("tcpUserTimeout").getAsInt());
        assertEquals(8, down.get("tcpKeepAliveIdle").getAsInt());
        assertEquals(4, down.get("tcpKeepAliveInterval").getAsInt());
    }

    @Test public void explicitGrpcTimersAndDisabledTcpKeepaliveArePreserved() {
        var json = runtime("{'outbounds':[{'protocol':'vmess','streamSettings':{'network':'grpc',"
                + "'sockopt':{'tcpKeepAliveIdle':-1},'grpcSettings':{'idle_timeout':450,"
                + "'health_check_timeout':23,'permit_without_stream':true}}}]}");
        var ss = json.getAsJsonArray("outbounds").get(0).getAsJsonObject().getAsJsonObject("streamSettings");
        var grpc = ss.getAsJsonObject("grpcSettings");
        assertEquals(450, grpc.get("idle_timeout").getAsInt());
        assertEquals(23, grpc.get("health_check_timeout").getAsInt());
        assertTrue(grpc.get("permit_without_stream").getAsBoolean());
        assertEquals(-1, ss.getAsJsonObject("sockopt").get("tcpKeepAliveIdle").getAsInt());
        assertFalse(ss.getAsJsonObject("sockopt").has("tcpKeepAliveInterval"));
    }

    @Test public void quicAndWireguardKeepaliveRespectUserValues() {
        for (int seconds : new int[]{-1, 0, 25}) {
            String setting = seconds < 0 ? "" : "'keepAlivePeriod':" + seconds;
            var config = runtime("{'outbounds':[{'protocol':'hysteria','streamSettings':"
                    + "{'network':'hysteria','finalmask':{'quicParams':{" + setting + "}}}}]}");
            var quic = config.getAsJsonArray("outbounds").get(0).getAsJsonObject()
                    .getAsJsonObject("streamSettings").getAsJsonObject("finalmask").getAsJsonObject("quicParams");
            assertEquals(seconds < 0 ? 10 : seconds, quic.get("keepAlivePeriod").getAsInt());
        }
        assertEquals(25, new com.github.vortexvpn.xrayconfig.WireguardPeer().keepAlive);
        assertEquals(0, new Gson().fromJson("{'keepAlive':0}",
                com.github.vortexvpn.xrayconfig.WireguardPeer.class).keepAlive);
    }

    @Test public void mixedAlpnOffersTcpAlternativesForThePrefaceOnly() throws Exception {
        var config = new Gson().fromJson("{'network':'xhttp','security':'tls',"
                + "'tlsSettings':{'alpn':['h3','h2','http/1.1']}}", StreamSettings.class);
        String[] source = config.tlsSettings.alpn;
        VortexVpnService.preparePrefaceTransport(config);
        assertArrayEquals(new String[]{"h2","http/1.1"}, config.tlsSettings.alpn);
        assertEquals("h3", source[0]);
    }

    @Test public void h3OnlyCannotBeSentOverATcpRelay() {
        var config = new Gson().fromJson("{'network':'xhttp','security':'tls',"
                + "'tlsSettings':{'alpn':['h3']}}", StreamSettings.class);
        var error = assertThrows(LocalTunnelEngine.TunnelException.class,
                () -> VortexVpnService.preparePrefaceTransport(config));
        assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, error.errorCode);
    }

    private static final PayloadStartup.Progress IDLE =
            new PayloadStartup.Progress(0, false, false, 0, 0, 0);

    @Test public void setupWaitsForNewMilestonesButCapsTheWholeAttempt() {
        var noRoute = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, IDLE);
        assertFalse(noRoute.expired(4499, IDLE, null, false));
        assertTrue(noRoute.expired(4500, IDLE, null, false));
        var live = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, IDLE);
        var tcp = new PayloadStartup.Progress(1, false, true, 0, 0, 0);
        var tls = new PayloadStartup.Progress(2, false, true, 0, 0, 0);
        var stage = new PayloadStartup.Progress(3, false, true, 0, 0, 0);
        var handoff = new PayloadStartup.Progress(3, true, true, 0, 0, 0);
        var sent = new PayloadStartup.Progress(3, true, true, 1, 0, 0);
        var received = new PayloadStartup.Progress(3, true, true, 64, 128, 0);
        assertFalse(live.expired(3700, tcp, null, false));
        assertFalse(live.expired(5500, tls, null, false));
        assertFalse(live.expired(7800, stage, null, false));
        assertFalse(live.expired(9500, handoff, null, false));
        assertFalse(live.expired(10700, sent, null, false));
        assertFalse(live.expired(13200, received, null, false));
        assertFalse(live.expired(15999, received, null, true));
        assertTrue(live.expired(16000, received, null, true));
        var repeated = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, IDLE);
        assertFalse(repeated.expired(500, stage, null, false));
        assertFalse(repeated.expired(4100, stage, null, false));
        assertTrue(repeated.expired(5000, stage, null, false));
    }

    @Test public void refusedSetupEndsEarlyAndDoesNotInterruptAParallelDial() {
        var timer = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, IDLE);
        var pending = new PayloadStartup.Progress(1, false, true, 0, 0, 0);
        var opened = new PayloadStartup.Progress(3, true, true, 2, 1, 0);
        ErrorCode error = ErrorCode.PROXY_CONNECT_REJECTED;
        assertFalse(timer.expired(500, IDLE, error, false));
        assertFalse(timer.expired(600, pending, error, false));
        assertFalse(timer.expired(1100, pending, error, false));
        assertFalse(timer.expired(1250, opened, error, false));
        assertFalse(timer.expired(7100, opened, error, false));
        assertTrue(timer.expired(7101, opened, ErrorCode.CERTIFICATE_VERIFY_FAILED, false));
        var refused = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, IDLE);
        assertFalse(refused.expired(100, IDLE, error, false));
        assertTrue(refused.expired(300, IDLE, error, false));
    }

    @Test public void retriesRespectCooldownAndBackOffAfterEarlyAttempts() {
        var failure = ErrorCode.REMOTE_TIMEOUT;
        assertEquals(400, PayloadStartup.reconnectDelay(0, 0, 0, failure));
        assertEquals(999, PayloadStartup.reconnectDelay(1, 199, 0, failure));
        assertEquals(1600, PayloadStartup.reconnectDelay(2, 0, 0, failure));
        assertEquals(30000, PayloadStartup.reconnectDelay(Integer.MAX_VALUE, 199, 0, failure));
        assertEquals(5000, PayloadStartup.reconnectDelay(0, 0, 0, ErrorCode.RATE_LIMITED));
        assertEquals(92000, PayloadStartup.reconnectDelay(0, 0, 92000, ErrorCode.SERVER_ERROR));
    }

    @Test public void proofMustUseFreshTrafficInBothDirectionsDuringThisProbe() {
        var start = new PayloadStartup.Progress(2, true, true, 19, 31, 0);
        assertFalse(PayloadStartup.passed(start, start));
        assertFalse(PayloadStartup.passed(start, new PayloadStartup.Progress(2, true, true, 20, 31, 0)));
        assertFalse(PayloadStartup.passed(start, new PayloadStartup.Progress(2, true, true, 19, 32, 0)));
        assertFalse(PayloadStartup.passed(start, new PayloadStartup.Progress(2, false, true, 20, 32, 0)));
        assertTrue(PayloadStartup.passed(start, new PayloadStartup.Progress(2, true, true, 20, 32, 0)));
        var next = new PayloadStartup.Window(0, PayloadStartup.MAX_MS, start);
        assertTrue(next.expired(4500, start, null, false));
    }

    @Test public void adaptiveStartupOnlyAppliesToTheSelectedCustomRoute() throws Exception {
        var vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf*2]";
        var legacy = new LocalTunnelEngine(null, vt, "server.test", 443);
        assertNull(PayloadStartup.selected(List.of()));
        assertNull(PayloadStartup.selected(List.of(legacy)));
        var payload = V2RayPayload.create("server.test", 443, vt, "", false, 0, null);
        var custom = new LocalTunnelEngine(null, vt, payload.host, payload.port, "ws", "", "/", payload);
        var setup = PayloadStartup.selected(List.of(legacy, custom));
        assertNotNull(setup);
        assertNull(setup.begin(true, ErrorCode.PROXY_AUTH_REQUIRED));
        assertNull(setup.begin(true, ErrorCode.RATE_LIMITED));
        assertNull(setup.begin(false, ErrorCode.PROXY_CONNECT_REJECTED));
        var probe = setup.begin(true, null);
        assertNotNull(probe);
        assertFalse(probe.passedTraffic());
        probe.httpsReady();
        assertFalse(probe.passedTraffic());
        assertFalse(custom.isKeyExchangeVerified());
    }

    @Test public void rejectedProxyClosesOnlyTheBlockedStartupProbe() throws Exception {
        var service = new VortexVpnService();
        var vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf*2]";
        var route = V2RayPayload.create("server.test", 443, vt, "", false, 0, null);
        var engine = new LocalTunnelEngine(null, vt, route.host, route.port, "grpc", "", "/", route);
        var setup = PayloadStartup.selected(List.of(engine));
        var method = VortexVpnService.class.getDeclaredMethod("probeViaLocalSocks5",
                int.class, String.class, int.class, String.class, boolean.class, int.class, PayloadStartup.Probe.class);
        method.setAccessible(true);
        var listener = VortexVpnService.class.getDeclaredMethod("selectedRouteListener");
        listener.setAccessible(true);
        var current = (LocalTunnelEngine.TunnelEventListener) listener.invoke(service);
        var runner = Executors.newSingleThreadExecutor();
        try (var socks = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            socks.setSoTimeout(5000);
            var result = runner.submit(() -> (boolean) method.invoke(service, socks.getLocalPort(), "proof.test",
                    443, "/generate_204", true, PayloadStartup.MAX_MS, setup.begin(true, null)));
            try (var blocked = socks.accept()) {
                blocked.setSoTimeout(5000);
                assertArrayEquals(new byte[]{5, 1, 0}, blocked.getInputStream().readNBytes(3));
                current.onHandshakeFailure(ErrorCode.PROXY_CONNECT_REJECTED, "");
                assertFalse(result.get(3, TimeUnit.SECONDS));
                assertEquals(-1, blocked.getInputStream().read());
                assertFalse(engine.isTunnelVerified());
            }
        } finally {
            runner.shutdownNow();
            var timers = VortexVpnService.class.getDeclaredField("probeTimeouts");
            timers.setAccessible(true);
            ((ScheduledExecutorService) timers.get(service)).shutdownNow();
        }
    }

    private static boolean verified(String reply) throws Exception {
        return VortexVpnService.readNoContentResponse(
                new ByteArrayInputStream(reply.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test public void requiresCompleteNoContentReply() throws Exception {
        assertTrue(verified("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"));
        assertTrue(verified("HTTP/1.0 204\r\nContent-Length: 0\r\n\r\n"));
        for (String invalid : new String[]{
                "", "HTTP/1.1 204", "HTTP/1.1 204 No Content\r\n", "HTTP/1.1 204\n\n",
                "HTTP/1.1 2040 No Content\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\n\r\n",
                "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n",
                "HTTP/1.1 204\r\nContent-Length: 5\r\n\r\n", "HTTP/1.1 204\r\nTransfer-Encoding: chunked\r\n\r\n",
                "HTTP/1.1 204\r\nX-Large: " + "x".repeat(8192) + "\r\n\r\n"
        }) assertFalse(verified(invalid));
    }

    @Test public void failedCheckBytesNeverDeferNextHeartbeat() {
        var traffic = new VortexVpnService.HeartbeatTraffic();
        traffic.update(250, 400, 250, 400, 1000);
        assertEquals(0, traffic.uplink);
        assertEquals(0, traffic.downlink);
        assertFalse(traffic.recentlyActive(1001, 8000, 0));
        traffic.update(260, 440, 250, 400, 1500);
        assertEquals(10, traffic.uplink);
        assertEquals(40, traffic.downlink);
        assertTrue(traffic.recentlyActive(9499, 8000, 0));
        traffic.update(510, 840, 500, 800, 9000);
        assertFalse(traffic.recentlyActive(9500, 8000, 0));
        traffic.lastProofAt = 10000;
        assertTrue(traffic.recentlyActive(10001, 8000, 0));
        assertFalse(traffic.recentlyActive(10001, 8000, 1));
        traffic.reset();
        assertFalse(traffic.recentlyActive(10002, 8000, 0));
        assertEquals(0, traffic.uplink);
        assertEquals(0, traffic.downlink);
    }

    @Test public void failedOrStoppedOpenVpnCannotBecomeReadyFromLateEvents() {
        OpenVpnTunnelEngine session = new OpenVpnTunnelEngine();
        assertFalse(session.isSessionReady());
        session.acceptEvent("CONNECTED");
        assertTrue(session.isSessionReady());
        session.acceptEvent("RECONNECTING");
        assertFalse(session.isSessionReady());
        session.acceptEvent("CONNECTED");
        assertTrue(session.isSessionReady());
        session.acceptEvent("AUTH_FAILED");
        session.acceptEvent("DISCONNECTED");
        session.acceptEvent("CONNECTED");
        assertFalse(session.isSessionReady());
        assertEquals(ErrorCode.OPENVPN_AUTH_REJECTED, session.failure());
        assertFalse(session.failure().isRetryable());
        OpenVpnTunnelEngine stopped = new OpenVpnTunnelEngine();
        stopped.stop();
        stopped.acceptEvent("CONNECTED");
        assertFalse(stopped.isSessionReady());
        assertNull(stopped.failure());
    }

    @Test public void expiredListenerCannotChangeNewAttempt() throws Exception {
        VortexVpnService service = new VortexVpnService();
        var factory = VortexVpnService.class.getDeclaredMethod("selectedRouteListener");
        factory.setAccessible(true);
        var stale = (LocalTunnelEngine.TunnelEventListener) factory.invoke(service);
        Field generation = VortexVpnService.class.getDeclaredField("sessionGeneration");
        generation.setAccessible(true);
        generation.setLong(service, 1);
        Field failure = VortexVpnService.class.getDeclaredField("setupFailure");
        failure.setAccessible(true);
        stale.onHandshakeFailure(ErrorCode.PROXY_AUTH_REQUIRED, "");
        assertNull(failure.get(service));
        var active = (LocalTunnelEngine.TunnelEventListener) factory.invoke(service);
        active.onHandshakeFailure(ErrorCode.REMOTE_TIMEOUT, "");
        active.onHandshakeFailure(ErrorCode.CERTIFICATE_VERIFY_FAILED, "");
        active.onHandshakeFailure(ErrorCode.PROXY_CONNECT_REJECTED, "");
        assertEquals(ErrorCode.CERTIFICATE_VERIFY_FAILED, failure.get(service));
    }

    @Test public void guardRejectsIncompatibleTcpLayers() throws Exception {
        Gson gson = new Gson();
        for (String json : new String[]{
                "{'network':'xhttp','security':'tls','tlsSettings':{'alpn':['h2,h3']}}",
                "{'network':'tcp','tcpSettings':{'header':{'type':'http'}}}",
                "{'network':'raw','rawSettings':{'header':{'type':'http'}}}",
                "{'network':'ws','security':'reality'}"
        }) {
            StreamSettings stream = gson.fromJson(json, StreamSettings.class);
            var error = assertThrows(LocalTunnelEngine.TunnelException.class,
                    () -> VortexVpnService.validatePrefaceTransport(stream));
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, error.errorCode);
        }
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.fragmentEnabled = true;
        assertThrows(LocalTunnelEngine.TunnelException.class,
                () -> LocalTunnelEngine.buildLayerPlan("openvpn-udp", "udp", "none", vt));
        vt.fragmentEnabled = false;
        assertEquals(LocalTunnelEngine.ConnectionMode.DIRECT,
                LocalTunnelEngine.buildLayerPlan("openvpn-udp", "udp", "none", vt).mode);
    }
}
