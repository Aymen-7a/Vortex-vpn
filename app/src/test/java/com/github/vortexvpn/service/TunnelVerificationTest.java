package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.HeartbeatChecks;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.XrayHeartbeatPolicy;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelVerificationTest {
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

    @Test public void continuousUnrelatedTrafficCannotSuppressSelectedRouteChecks() {
        var traffic = new VortexVpnService.HeartbeatTraffic();
        traffic.verified("www.google.com", 1000);
        assertEquals(2, traffic.preferredTarget);
        for (long now = 2000; now < 16_000; now += 1000) {
            traffic.update(now, now, 0, 0, now);
            assertTrue(traffic.recentlyActive(now, 8000, 0));
        }
        assertFalse(traffic.recentlyActive(16_000, 8000, 0));
        // Continue asserting the previous 30-second ceiling too.
        assertFalse(traffic.recentlyActive(31_000, 8000, 0));
        assertEquals(1000, traffic.lastProofAt);
        traffic.verified("cp.cloudflare.com", 32_000);
        assertEquals(1, traffic.preferredTarget);
        assertTrue(traffic.recentlyActive(39_999, 8000, 0));
        assertFalse(traffic.recentlyActive(40_000, 8000, 0));
        traffic.reset();
        assertEquals(0, traffic.preferredTarget);
        assertEquals(0, traffic.lastProofAt);
    }

    @Test public void oneDayCadenceSeparatesTunneledProofFromOrdinaryTraffic() {
        long tick = 1000L * VortexVpnService.ANTI_IDLE_PULSE_INTERVAL_SECONDS;
        assertEquals(5000, tick);
        assertTrue(tick >= VortexVpnService.HEARTBEAT_MIN_EVAL_INTERVAL_MS);
        assertTrue((long) LocalTunnelEngine.DEFAULT_MAX_IDLE_RENEWALS
                * LocalTunnelEngine.DEFAULT_RELAY_IDLE_TIMEOUT_MS >= 86_400_000L);
        for (boolean otherTraffic : new boolean[]{false, true}) {
            var traffic = new VortexVpnService.HeartbeatTraffic();
            traffic.verified("www.google.com", 1000);
            long proofs = 0;
            for (long elapsed = tick; elapsed <= 86_400_000L; elapsed += tick) {
                long now = 1000 + elapsed;
                long bytes = otherTraffic ? 2 * elapsed : elapsed;
                traffic.update(bytes, bytes, elapsed, elapsed, now);
                assertTrue(now - traffic.lastProofAt <= 15_000);
                boolean skip = traffic.recentlyActive(now,
                        VortexVpnService.ANTI_IDLE_QUIET_WINDOW_MS, 0);
                assertEquals(otherTraffic && elapsed % 15_000 != 0, skip);
                assertFalse(traffic.recentlyActive(now, VortexVpnService.ANTI_IDLE_QUIET_WINDOW_MS, 1));
                if (!skip) {
                    traffic.verified("www.google.com", now, now + 250);
                    proofs++;
                }
            }
            assertEquals(otherTraffic ? 5760 : 17280, proofs);
        }
    }

    private static Field serviceField(String name) throws Exception {
        Field field = VortexVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    @Test public void stopDetachesTlsBeforeCloseAndCannotRetireAnotherSession() throws Exception {
        var stop = VortexVpnService.class.getDeclaredMethod("stopKeepAliveHeartbeat");
        stop.setAccessible(true);
        var service = new VortexVpnService();
        var prior = new HeartbeatChecks(Runnable::run, ignored -> fail());
        var wire = new java.net.Socket();
        var caller = Thread.currentThread();
        var closingThread = new java.util.concurrent.atomic.AtomicReference<Thread>();
        var entered = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var done = new java.util.concurrent.CountDownLatch(1);
        var tls = new java.net.Socket() {
            @Override public java.io.InputStream getInputStream() { return new ByteArrayInputStream(new byte[0]); }
            @Override public java.io.OutputStream getOutputStream() { return new java.io.ByteArrayOutputStream(); }
            @Override public void close() throws java.io.IOException {
                if (Thread.currentThread() == caller) throw new android.os.NetworkOnMainThreadException();
                closingThread.set(Thread.currentThread());
                entered.countDown();
                try {
                    if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("STOP blocked on TLS close");
                    super.close();
                } catch (InterruptedException stopped) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            }
        };
        serviceField("heartbeatChecks").set(service, prior);
        serviceField("heartbeatRoute").set(service, new HeartbeatChannel(wire, tls, "proof.test", prior, 1));
        var next = new HeartbeatChecks(Runnable::run, ignored -> fail());
        try (var nextWire = new java.net.Socket()) {
            try {
                stop.invoke(service);
                stop.invoke(service);
                assertNull(serviceField("heartbeatRoute").get(service));
                assertNull(serviceField("heartbeatChecks").get(service));
                assertFalse(prior.current());
                assertTrue(entered.await(3, TimeUnit.SECONDS));
                assertTrue(wire.isClosed());
                assertNotSame(caller, closingThread.get());
                serviceField("heartbeatChecks").set(service, next);
                serviceField("activeHeartbeat").set(service, next);
                serviceField("activeVerifierSocket").set(service, nextWire);
            } finally {
                release.countDown();
            }
            assertTrue(done.await(3, TimeUnit.SECONDS));
            assertTrue(tls.isClosed());
            assertFalse(nextWire.isClosed());
            assertSame(nextWire, serviceField("activeVerifierSocket").get(service));
            stop.invoke(service);
            assertNull(serviceField("activeVerifierSocket").get(service));
            assertNull(serviceField("activeHeartbeat").get(service));
        }
    }

    @Test public void routeChangeCancelsOldPulseButLeavesStartupVerificationAlone() throws Exception {
        var changed = VortexVpnService.class.getDeclaredMethod("requestHeartbeatCheck", boolean.class);
        changed.setAccessible(true);
        var service = new VortexVpnService();
        var queue = new ArrayDeque<Runnable>();
        var seen = new ArrayList<Boolean>();
        var checks = new HeartbeatChecks(queue::add, seen::add);
        serviceField("heartbeatChecks").set(service, checks);
        var closed = new java.util.concurrent.CountDownLatch(1);
        var pending = new java.net.Socket() {
            @Override public void close() throws java.io.IOException {
                super.close();
                closed.countDown();
            }
        };
        serviceField("activeHeartbeat").set(service, checks);
        serviceField("activeVerifierSocket").set(service, pending);
        changed.invoke(service, true);
        assertTrue(closed.await(3, TimeUnit.SECONDS));
        assertNull(serviceField("activeVerifierSocket").get(service));
        assertFalse(checks.current());
        try (var startup = new java.net.Socket()) {
            serviceField("activeVerifierSocket").set(service, startup);
            changed.invoke(service, true);
            assertSame(startup, serviceField("activeVerifierSocket").get(service));
            assertEquals(1, queue.size());
            queue.remove().run();
            assertEquals(List.of(true), seen);
            assertTrue(checks.current());
            assertFalse(startup.isClosed());
        }
    }

    @Test public void heartbeatCoalescesTicksAndSupersedesOldRouteWithoutBlocking() {
        var queue = new ArrayDeque<Runnable>();
        var seen = new ArrayList<Boolean>();
        var checks = new HeartbeatChecks[1];
        checks[0] = new HeartbeatChecks(queue::add, refresh -> {
            assertTrue(checks[0].current());
            seen.add(refresh);
            if (!refresh) {
                for (int i = 0; i < 100; i++) checks[0].request(false);
                assertTrue(checks[0].current());
                checks[0].request(true);
                checks[0].request(true);
                assertFalse(checks[0].current());
                assertTrue(queue.isEmpty());
            }
        });
        for (int i = 0; i < 100; i++) checks[0].request(false);
        assertEquals(1, queue.size());
        queue.remove().run();
        assertEquals(1, queue.size());
        queue.remove().run();
        assertEquals(List.of(false, true), seen);
        assertTrue(queue.isEmpty());
        checks[0].request(true);
        checks[0].close();
        queue.remove().run();
        checks[0].request(false);
        assertFalse(checks[0].current());
        assertTrue(queue.isEmpty());
        assertEquals(2, seen.size());
    }

    @Test public void interruptedOrRejectedMaintenanceCanRunOnNextTick() {
        var queue = new ArrayDeque<Runnable>();
        var once = new java.util.concurrent.atomic.AtomicBoolean(true);
        var seen = new ArrayList<Boolean>();
        var checks = new HeartbeatChecks(task -> {
            if (once.getAndSet(false)) throw new java.util.concurrent.RejectedExecutionException();
            queue.add(task);
        }, refresh -> {
            seen.add(refresh);
            if (refresh) throw new IllegalStateException("test failure");
        });
        checks.request(true);
        assertTrue(queue.isEmpty());
        checks.request(false);
        assertThrows(IllegalStateException.class, () -> queue.remove().run());
        checks.request(false);
        queue.remove().run();
        assertEquals(List.of(true, false), seen);
        checks.close();
    }

    @Test public void importedHeartbeatUsesOnlyTheDefaultTunnelAndKeepsUserRules() {
        for (String protocol : List.of("vless", "vmess", "trojan", "shadowsocks", "socks", "http",
                "wireguard", "hysteria", "freedom", "blackhole", "dns")) {
            JsonObject config = JsonParser.parseString("""
                {"outbounds":[{"protocol":"%s"},{"protocol":"vless","tag":"other"}],
                 "routing":{"rules":[{"network":"tcp","outboundTag":"other"}]}}
                """.formatted(protocol)).getAsJsonObject();
            var before = config.deepCopy();
            String selected = VortexVpnService.pinImportedVerifier(config);
            if (!VortexVpnService.requiresTunnelVerification(protocol)) {
                assertNull(selected);
                assertEquals(before, config);
                continue;
            }
            assertEquals(protocol, selected);
            String tag = config.getAsJsonArray("outbounds").get(0).getAsJsonObject().get("tag").getAsString();
            var routes = config.getAsJsonObject("routing").getAsJsonArray("rules");
            assertEquals(2, routes.size());
            assertEquals(tag, routes.get(0).getAsJsonObject().get("outboundTag").getAsString());
            assertEquals("verifier-in", routes.get(0).getAsJsonObject().getAsJsonArray("inboundTag").get(0).getAsString());
            assertEquals(before.getAsJsonObject("routing").getAsJsonArray("rules").get(0), routes.get(1));
        }
        var ambiguous = JsonParser.parseString("""
                {"outbounds":[{"protocol":"vless","tag":"one"},{"protocol":"freedom","tag":"one"}],
                 "routing":{"rules":[]}}
                """).getAsJsonObject();
        assertNull(VortexVpnService.pinImportedVerifier(ambiguous));
        assertEquals(0, ambiguous.getAsJsonObject("routing").getAsJsonArray("rules").size());
    }

    @Test public void userLevelsKeepFullIdleAndHalfCloseGraceWithoutReplacingExistingPolicy() {
        var config = JsonParser.parseString("""
            {"policy":{"levels":{"0":{"connIdle":86400,"uplinkOnly":120,"downlinkOnly":120},"7":{"connIdle":900}}},
             "outbounds":[
                {"settings":{"vnext":[{"users":[{"level":7},{"level":19}]}]}},
                {"settings":{"servers":[{"level":8}]}},
                {"settings":{"level":42}}, {"settings":{"level":-1}}, {"settings":{"level":4294967296}},
                {"settings":{"level":"9"}}
             ]}
            """).getAsJsonObject();
        XrayHeartbeatPolicy.apply(config);
        var levels = config.getAsJsonObject("policy").getAsJsonObject("levels");
        assertEquals(5, levels.size());
        assertEquals(900, levels.getAsJsonObject("7").get("connIdle").getAsInt());
        for (var level : List.of("19", "8", "42")) {
            assertEquals(levels.get("0"), levels.get(level));
            assertNotSame(levels.get("0"), levels.get(level));
        }
        var once = config.deepCopy();
        XrayHeartbeatPolicy.apply(config);
        assertEquals(once, config);
    }

    @Test public void partialSocketSettingsKeepDialerAndExplicitValuesOnBothXhttpLegs() {
        for (String protocol : List.of("vless", "vmess", "trojan", "shadowsocks", "socks", "http",
                "wireguard", "freedom", "blackhole", "dns", "openvpn")) {
            var implicit = JsonParser.parseString("""
                    {"policy":{"levels":{"0":{}}},"outbounds":[{"protocol":"%s"}]}
                    """.formatted(protocol)).getAsJsonObject();
            XrayHeartbeatPolicy.apply(implicit);
            var outbound = implicit.getAsJsonArray("outbounds").get(0).getAsJsonObject();
            if (V2RayPayload.supports(protocol)) {
                var options = outbound.getAsJsonObject("streamSettings").getAsJsonObject("sockopt");
                assertEquals(8, options.get("tcpKeepAliveIdle").getAsInt());
                assertEquals(4, options.get("tcpKeepAliveInterval").getAsInt());
            } else {
                assertFalse(outbound.has("streamSettings"));
            }
        }
        JsonObject config = JsonParser.parseString("""
            {"policy":{"levels":{"0":{}}},"outbounds":[
              {"streamSettings":{"network":"xhttp","sockopt":{"dialerProxy":"chain","tcpKeepAliveIdle":12},
                "xHttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","sockopt":{"tcpUserTimeout":31000}}}}}},
              {"streamSettings":{"network":"ws","sockopt":{"tcpKeepAliveInterval":-1}}},
              {"streamSettings":{"network":"kcp"}},
              {"streamSettings":{"network":"grpc"}}
            ]}
            """).getAsJsonObject();
        XrayHeartbeatPolicy.apply(config);
        var out = config.getAsJsonArray("outbounds");
        var stream = out.get(0).getAsJsonObject().getAsJsonObject("streamSettings");
        var up = stream.getAsJsonObject("sockopt");
        assertEquals("chain", up.get("dialerProxy").getAsString());
        assertEquals(12, up.get("tcpKeepAliveIdle").getAsInt());
        assertEquals(4, up.get("tcpKeepAliveInterval").getAsInt());
        assertEquals(20000, up.get("tcpUserTimeout").getAsInt());
        var down = stream.getAsJsonObject("xHttpSettings").getAsJsonObject("extra")
                .getAsJsonObject("downloadSettings").getAsJsonObject("sockopt");
        assertEquals(8, down.get("tcpKeepAliveIdle").getAsInt());
        assertEquals(4, down.get("tcpKeepAliveInterval").getAsInt());
        assertEquals(31000, down.get("tcpUserTimeout").getAsInt());
        var disabled = out.get(1).getAsJsonObject().getAsJsonObject("streamSettings").getAsJsonObject("sockopt");
        assertEquals(1, disabled.size());
        assertEquals(-1, disabled.get("tcpKeepAliveInterval").getAsInt());
        assertFalse(out.get(2).getAsJsonObject().getAsJsonObject("streamSettings").has("sockopt"));
        assertEquals(8, out.get(3).getAsJsonObject().getAsJsonObject("streamSettings")
                .getAsJsonObject("sockopt").get("tcpKeepAliveIdle").getAsInt());
    }

    @Test public void importedXhttpAliasesKeepBothSocketPoliciesAndRespectDisabledIdle() {
        for (String key : List.of("xHttpSettings", "xhttpSettings", "splithttpSettings")) {
            var config = JsonParser.parseString("""
                {"policy":{"levels":{"0":{}}},"outbounds":[
                    {"streamSettings":{"network":"splithttp","%s":{"downloadSettings":{
                        "network":"splithttp","sockopt":{"tcpUserTimeout":15000}}}}},
                    {"streamSettings":{"network":"grpc","sockopt":{"tcpKeepAliveIdle":-1},
                        "grpcSettings":{"idle_timeout":450,"health_check_timeout":23,"permit_without_stream":true}}}
                ]}
                """.formatted(key)).getAsJsonObject();
            var out = config.getAsJsonArray("outbounds");
            var grpc = out.get(1).getAsJsonObject().getAsJsonObject("streamSettings");
            var before = grpc.deepCopy();
            XrayHeartbeatPolicy.apply(config);
            var stream = out.get(0).getAsJsonObject().getAsJsonObject("streamSettings");
            assertEquals(8, stream.getAsJsonObject("sockopt").get("tcpKeepAliveIdle").getAsInt());
            var down = stream.getAsJsonObject(key).getAsJsonObject("downloadSettings").getAsJsonObject("sockopt");
            assertEquals(8, down.get("tcpKeepAliveIdle").getAsInt());
            assertEquals(4, down.get("tcpKeepAliveInterval").getAsInt());
            assertEquals(15000, down.get("tcpUserTimeout").getAsInt());
            assertEquals(before, grpc);
        }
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

    @Test public void rejectedOpenVpnHandoffCancelsTheCurrentProbeEvenWhenRetryable() throws Exception {
        var service = new VortexVpnService();
        var nativeSession = new OpenVpnTunnelEngine();
        serviceField("selectedOpenVpn").set(service, nativeSession);
        var relay = new LocalTunnelEngine(null, new VortexTunnelSettings(), "vpn.test", 1194,
                "openvpn", "", "/") {
            @Override public ErrorCode getOpenVpnHandoffFailure() { return ErrorCode.SERVER_ERROR; }
        };
        var factory = VortexVpnService.class.getDeclaredMethod("selectedRouteListener");
        factory.setAccessible(true);
        var current = (LocalTunnelEngine.TunnelEventListener) factory.invoke(service);
        try (var probe = new java.net.Socket(); var next = new java.net.Socket()) {
            serviceField("activeVerifierSocket").set(service, probe);
            current.onHandshakeFailure(ErrorCode.SERVER_ERROR, "");
            assertFalse(probe.isClosed());
            serviceField("selectedRelays").set(service, List.of(relay));
            current.onHandshakeFailure(ErrorCode.SERVER_ERROR, "");
            assertTrue(probe.isClosed());
            assertEquals(ErrorCode.SERVER_ERROR, serviceField("setupFailure").get(service));
            assertFalse(nativeSession.isSessionReady());
            assertNull(nativeSession.failure());
            serviceField("sessionGeneration").setLong(service, 1);
            serviceField("activeVerifierSocket").set(service, next);
            current.onHandshakeFailure(ErrorCode.PROXY_AUTH_REQUIRED, "");
            assertFalse(next.isClosed());
            assertEquals(ErrorCode.SERVER_ERROR, serviceField("setupFailure").get(service));
        }
    }

    @Test public void nativeQuicAndWireguardUseTheirOwnCadenceAndRespectOptOut() {
        var config = JsonParser.parseString("""
            {"policy":{"levels":{"0":{}}},"outbounds":[
              {"streamSettings":{"network":"hysteria","finalmask":{"udp":[]}}},
              {"streamSettings":{"network":"hysteria","finalmask":{"quicParams":{"keepAlivePeriod":0}}}},
              {"streamSettings":{"network":"hysteria","finalmask":{"quicParams":{"keepAlivePeriod":18}}}}
            ]}
            """).getAsJsonObject();
        XrayHeartbeatPolicy.apply(config);
        var out = config.getAsJsonArray("outbounds");
        int[] periods = {10, 0, 18};
        for (int i = 0; i < periods.length; i++) {
            var stream = out.get(i).getAsJsonObject().getAsJsonObject("streamSettings");
            assertFalse(stream.has("sockopt"));
            var mask = stream.getAsJsonObject("finalmask");
            if (i == 0) assertTrue(mask.has("udp"));
            assertEquals(periods[i], mask.getAsJsonObject("quicParams").get("keepAlivePeriod").getAsInt());
        }
        var gson = new Gson();
        var type = com.github.vortexvpn.xrayconfig.WireguardPeer.class;
        assertEquals(25, gson.fromJson("{}", type).keepAlive);
        assertEquals(0, gson.fromJson("{'keepAlive':0}", type).keepAlive);
        assertEquals(31, gson.fromJson("{'keepAlive':31}", type).keepAlive);
    }

    @Test public void grpcExplicitTimingSurvivesRuntimePreparation() {
        var config = JsonParser.parseString("""
            {"outbounds":[{"streamSettings":{"network":"grpc","grpcSettings":{
                    "idle_timeout":600,"health_check_timeout":24,"permit_without_stream":true}}}]}
            """).getAsJsonObject();
        var before = config.deepCopy();
        VortexVpnService.sanitizeXrayV26RemovedFields(config);
        assertEquals(before, config);
    }

    @Test public void tcpPrefaceOffersOnlyCompatibleFallbacksWithoutMutatingSavedAlpn() throws Exception {
        String[] preset = {"h3", "h2", "http/1.1"};
        for (String transport : List.of("ws", "httpupgrade", "grpc", "xhttp")) {
            StreamSettings stream = new StreamSettings();
            stream.network = transport;
            stream.security = "tls";
            stream.tlsSettings = new com.github.vortexvpn.xrayconfig.TLSSettings();
            stream.tlsSettings.alpn = preset;
            VortexVpnService.preparePrefaceTransport(stream);
            assertArrayEquals(switch (transport) {
                case "ws", "httpupgrade" -> new String[]{"http/1.1"};
                case "grpc" -> new String[]{"h2"};
                default -> new String[]{"h2", "http/1.1"};
            }, stream.tlsSettings.alpn);
            assertArrayEquals(new String[]{"h3", "h2", "http/1.1"}, preset);
            stream.tlsSettings.alpn = new String[]{"h3"};
            var incompatible = assertThrows(LocalTunnelEngine.TunnelException.class,
                    () -> VortexVpnService.preparePrefaceTransport(stream));
            assertEquals(ErrorCode.UNSUPPORTED_COMBINATION, incompatible.errorCode);
        }
    }

    @Test public void standardTcpRelayReceivesTheConfiguredAlpnOnlyAtRuntime() throws Exception {
        var outbound = new com.github.vortexvpn.xrayconfig.Outbound<>();
        outbound.protocol = "vless";
        outbound.streamSettings = new StreamSettings();
        outbound.streamSettings.network = "tcp";
        outbound.streamSettings.security = "tls";
        outbound.streamSettings.tlsSettings = new com.github.vortexvpn.xrayconfig.TLSSettings();
        outbound.streamSettings.tlsSettings.alpn = new String[]{"h2", "http/1.1"};
        var plan = LocalTunnelEngine.buildLayerPlan("vless", "tcp", "tls", new VortexTunnelSettings());
        assertTrue(plan.engineOwnsTls);
        var tunnel = VortexVpnService.prepareEffectiveTunnelSettings(outbound, plan);
        assertArrayEquals(new String[]{"h2", "http/1.1"}, tunnel.streamAlpn);
        assertFalse(new Gson().toJsonTree(tunnel).getAsJsonObject().has("streamAlpn"));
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
