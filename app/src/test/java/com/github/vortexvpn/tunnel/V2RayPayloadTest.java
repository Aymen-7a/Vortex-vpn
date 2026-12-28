package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class V2RayPayloadTest {
    private static final String SWITCH = "HTTP/1.1 101 local listener\r\n"
            + "Connection: Keep-Alive, Upgrade\r\nUpgrade: websocket\r\n\r\n";
    private static final String CONNECTED = "HTTP/1.1 200 Connection established\r\n\r\n";
    private static final String ONE = "GET /literal [protocol][crlf]Host: [HoSt][crlf*2]";
    private static final String TWO = ONE + "[delay_split]GET /second HTTP/1.1[crlf*2]";
    private static final String FIRST = "GET /literal HTTP/1.1\r\nHost: server.test\r\n\r\n";

    private static V2RayPayload route(String proxy, String text) throws IOException {
        return new V2RayPayload("server.test", 8443, proxy, "sni.test", false, text, 0,
                host -> "192.0.2.7");
    }

    private static V2RayPayload.Requests requests(V2RayPayload route) throws IOException {
        return route.requests(route.candidates().get(0), route.nextTurn(), "inner.test", "/inner");
    }

    private static String wire(String text) throws IOException {
        return V2RayTemplate.unmarked(requests(route("", text)).stages.get(0));
    }

    private static PushbackInputStream input(String data) {
        return new PushbackInputStream(new ByteArrayInputStream(data.getBytes(StandardCharsets.ISO_8859_1)), 65536);
    }

    @Test public void expandsAllEndpointAliasesWithoutRewritingRequest() throws Exception {
        String target = "server.test:8443";
        for (String protocol : new String[]{"ssh", "vpn", "openvpn", "v2ray", "psiphon",
                "udp_custom", "udpcustom", "slowdns", "slow"}) {
            assertEquals(target + "|server.test|8443\r\n\r\n",
                    wire("[" + protocol + "]|[" + protocol + "_host]|[" + protocol + "_port]"));
        }
        var route = route("listener.test:9443", "[host]|[SERVER]|[port]|[HOST_port]|[ip]|[IP_PORT]"
                + "|[proxy]|[proxy_Host]|[proxy_port]|[sni]|[sni_host]|[sni_port]|[WS_HOST]|[path]");
        assertEquals("server.test|server.test|8443|server.test:8443|192.0.2.7|192.0.2.7:8443"
                + "|listener.test:9443|listener.test|9443|sni.test|sni.test|8443|inner.test|/inner\r\n\r\n",
                requests(route).stages.get(0));
        assertEquals(FIRST, wire(ONE));
        assertEquals("GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\nUpgrade: websocket\r\n\r\n",
                wire("GET / [protocol]\\r\\nHost: a.test[cr][lf]Host: b.test[crlf]Upgrade: websocket[crlf]*2"));
        assertEquals("x\n\ry\r\n\r\n", wire("x[lfcr]y"));
    }

    @Test public void expandsRequestAliasesAndGeneratesAPerDialNonce() throws Exception {
        String line = "CONNECT server.test:8443 HTTP/1.1";
        for (String macro : new String[]{"raw", "real_raw"}) {
            assertEquals(line + "\r\nHost: server.test:8443\r\n\r\n", wire("[" + macro + "]"));
        }
        for (String macro : new String[]{"realData", "NETDATA"}) {
            assertEquals(line + "\r\n\r\n", wire("[" + macro + "]"));
        }
        assertEquals(line + "\r\n\r\n", wire("[method] [host_port] [protocol]"));
        assertEquals(LocalTunnelEngine.DEFAULT_USER_AGENT + "\r\n\r\n", wire("[ua]"));
        var route = route("", "[ws-key] [ws_key]");
        var first = requests(route).stages.get(0).trim().split(" ");
        assertEquals(16, Base64.getDecoder().decode(first[0]).length);
        assertEquals(first[0], first[1]);
        assertFalse(requests(route).stages.get(0).contains(first[0]));
    }

    @Test public void resolvesDependenciesWithoutDnsUnlessIpIsRequested() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        var route = new V2RayPayload("[sni_host]", 1234, "[server]:[port]", "a.test",
                false, "[proxy_host]|[sni_port]|[ip]|[ip_port]", 0, host -> {
                    assertEquals("a.test", host);
                    calls.incrementAndGet();
                    return "2001:db8::5";
                });
        assertEquals(0, calls.get());
        assertEquals("a.test|1234|2001:db8::5|[2001:db8::5]:1234\r\n\r\n", requests(route).stages.get(0));
        requests(route);
        assertEquals(1, calls.get());
        V2RayPayload.validate("[proxy_host]", 443, "edge.test:1443", "[host]", false, ONE);
        assertThrows(TunnelException.class, () ->
                V2RayPayload.validate("[proxy_host]", 443, "[sni_host]:80", "[host]", true, ONE));
        assertThrows(TunnelException.class, () ->
                V2RayPayload.validate("[server]", 443, "", "", false, ONE));
    }

    @Test public void legacyWritesHonorAllSplitAliasesBetweenNonEmptySegments() throws Exception {
        var settings = new VortexTunnelSettings();
        settings.usePayload = true;
        settings.customPayload = "[delay]a[split]b[splitNoDelay]c[instant_split]d"
                + "[delay]e[DELAY_split][split]f[split_delay]g[delay]";
        var engine = new LocalTunnelEngine(null, settings, "server.test", 443, "tcp", "", "");
        List<String> events = new ArrayList<>();
        var out = new ByteArrayOutputStream() {
            @Override public void write(byte[] b, int off, int len) {
                events.add(new String(b, off, len, StandardCharsets.UTF_8));
                super.write(b, off, len);
            }
        };
        engine.sendPayload(out, settings.customPayload, () -> events.add("wait"));
        assertEquals(List.of("a", "b", "c", "d", "wait", "e", "wait", "f", "wait", "g"), events);
        assertEquals("abcdefg", out.toString("UTF-8"));
        assertEquals(List.of("GET", "HEAD"), LocalTunnelEngine.extractRequestMethods(
                "GET / HTTP/1.1\r\n[splitNoDelay]\r\n[delay]HEAD / HTTP/1.1\r\n[split_delay]\r\n"));
        assertThrows(InterruptedException.class,
                () -> engine.sendPayload(out, "h[delay]i", () -> { throw new InterruptedException(); }));
        assertEquals("abcdefgh", out.toString("UTF-8"));
    }

    @Test public void packetRangeCountsSingleByteWritesAndNeverChangesUnselectedData() throws Exception {
        var settings = new VortexTunnelSettings();
        settings.fragmentEnabled = true;
        settings.fragmentPackets = "2-3";
        settings.fragmentLength = "3";
        settings.fragmentInterval = "0";
        List<Integer> sizes = new ArrayList<>();
        var out = new ByteArrayOutputStream() {
            @Override public void write(byte[] b, int off, int len) {
                sizes.add(len);
                super.write(b, off, len);
            }
        };
        var writer = new LocalTunnelEngine.FragmentingOutputStream(out, settings);
        byte[] bytes = "0123456789".getBytes(StandardCharsets.UTF_8);
        writer.write('A');
        writer.write(bytes, 2, 0);
        writer.write(bytes, 1, 8);
        writer.write(bytes, 3, 5);
        writer.write(bytes);
        assertEquals(List.of(3, 3, 2, 3, 2, 10), sizes);
        assertEquals("A12345678345670123456789", out.toString("UTF-8"));
        assertThrows(IndexOutOfBoundsException.class, () -> writer.write(bytes, 7, 5));
        sizes.clear();
        settings.fragmentPackets = "tlshello";
        new LocalTunnelEngine.FragmentingOutputStream(out, settings).write(bytes);
        assertEquals(List.of(10), sizes);
    }

    @Test public void payloadFragmentationIsIndependentOfExplicitWriteBoundaries() throws Exception {
        var settings = new VortexTunnelSettings();
        settings.fragmentEnabled = true;
        settings.usePayload = true;
        settings.customPayload = "Aبcd[split]12345";
        settings.fragmentLength = "2-2";
        settings.fragmentInterval = "0";
        List<Integer> sizes = new ArrayList<>();
        var out = new ByteArrayOutputStream() {
            @Override public void write(byte[] b, int off, int len) {
                sizes.add(len);
                super.write(b, off, len);
            }
        };
        for (boolean split : new boolean[]{true, false}) {
            settings.payloadFragmentation = split;
            var engine = new LocalTunnelEngine(null, settings, "server.test", 443, "tcp", "", "");
            engine.sendPayload(out, settings.customPayload, () -> fail("unexpected delay"));
            assertEquals(split ? List.of(2, 2, 1, 2, 2, 1) : List.of(5, 5), sizes);
            assertEquals("Aبcd12345", out.toString("UTF-8"));
            out.reset();
            sizes.clear();
        }
    }

    @Test public void malformedFragmentRangesFailBeforeOpeningAnySocket() throws Exception {
        var settings = new VortexTunnelSettings();
        settings.fragmentEnabled = true;
        for (String invalid : List.of("0", "1-", "-2", "3-1", "1-2-3", "5x", "99999999999999999999")) {
            settings.fragmentPackets = invalid;
            assertThrows(TunnelException.class,
                    () -> LocalTunnelEngine.buildLayerPlan("vless", "tcp", "none", settings));
        }
        settings.fragmentPackets = "TLSHELLO";
        settings.fragmentInterval = "3-5001";
        assertThrows(TunnelException.class,
                () -> LocalTunnelEngine.buildLayerPlan("ssh", "tcp", "none", settings));
        settings.fragmentInterval = "0";
        settings.fragmentLength = "12-13-";
        assertThrows(TunnelException.class,
                () -> LocalTunnelEngine.buildLayerPlan("openvpn", "tcp", "none", settings));
        settings.fragmentLength = " 1 - 16384 ";
        assertTrue(LocalTunnelEngine.buildLayerPlan("vless", "tcp", "tls", settings).useFragment);
    }

    @Test public void splitIsAWriteBoundaryAndDelayOccursOnlyBetweenParts() throws Exception {
        var route = route("", "[delay]a[split]b[splitNoDelay]c[instant_split]d"
                + "[delay]e[DELAY_split]f[split_delay]g[crlf][split][crlf][delay]");
        List<String> writes = new ArrayList<>();
        var first = requests(route);
        assertEquals(1, first.stages.size());
        V2RayTemplate.send(first.stages.get(0), false, writes::add, () -> writes.add("wait"));
        assertEquals(List.of("a", "b", "c", "d", "wait", "e", "wait", "f",
                "wait", "g\r\n", "\r\n"), writes);
        assertEquals("GET / HTTP/1.1\nHost: server.test\r\n\r\n",
                wire("GET / [protocol][lf]Host: [host][lf][split][lf]"));
        assertEquals("GET / HTTP/1.1\r\nX: y\r\n\r\n",
                wire("GET / [protocol][cr][split][lf]X: y[crlf*2]"));
    }

    @Test public void rotatesAndShufflesAlternativesWithoutEditingSavedInput() throws Exception {
        var route = route("", "a[ROTATE]b[rotate]c");
        assertEquals(List.of("a", "b", "c"), route.candidates());
        var shuffled = route("", "a[random]b[random]c").candidates();
        shuffled.sort(String::compareTo);
        assertEquals(List.of("a", "b", "c"), shuffled);
        var dynamic = route("", "[rotate=a;b;c]-[random=x;y]");
        for (String letter : new String[]{"a", "b", "c", "a"}) {
            assertTrue(requests(dynamic).stages.get(0).trim().matches(letter + "-[xy]"));
        }
        var end = new V2RayPayload("[rotate=h1;h2].test", 8080, "a.test[rotate]b.test",
                "[rotate=s1;s2].test", false, ONE, 1, ignored -> failDns());
        assertEquals("h2.test", end.host);
        assertEquals("s2.test", end.sni);
        assertEquals("b.test", end.proxy.host);
        var up = route("[random=a;b;c].test:[port]", "[rotate=a;b;c]");
        assertEquals("a\r\n\r\n", requests(up).stages.get(0));
        var down = up.forDownload("dl.test", 9001, "", false);
        assertEquals(up.proxy.host, down.proxy.host);
        assertEquals(9001, down.proxy.port);
        assertEquals("b\r\n\r\n", requests(down).stages.get(0));
    }

    private static String failDns() { throw new AssertionError("Unexpected DNS lookup"); }

    @Test public void boundsTextAfterExpansionAndRejectsBrokenTemplates() throws Exception {
        for (String text : new String[]{"[crlf*2]", "[host*70000]", "[host*0]", "[host*3]*2",
                "[crlf*999999]", "x[split*513]", "[random]x", "x[rotate]", "[rotate=a;;c]",
                "x\u0000y", "x\u0002", "[unknown]", "[host", "ش".repeat(32767), "x".repeat(65533)}) {
            assertThrows(TunnelException.class, () -> wire(text));
        }
        assertEquals(65536, wire("x".repeat(65532)).length());
    }

    @Test public void endpointsAndDefaultsAreSchemeSpecific() throws Exception {
        assertEquals(80, V2RayProxy.parse("remote.test", false).port);
        assertEquals(443, V2RayProxy.parse("remote.test", true).port);
        assertEquals(80, V2RayProxy.parse("http://remote.test", true).port);
        assertEquals(443, V2RayProxy.parse("https://remote.test", false).port);
        assertEquals(3443, V2RayProxy.parse("HTTPS://remote.test:3443", false).port);
        for (String scheme : new String[]{"socks", "socks4", "socks4a", "socks5"}) {
            assertEquals(1080, V2RayProxy.parse(scheme + "://remote.test", false).port);
        }
        assertEquals("2001:db8::1", V2RayProxy.parse("[2001:db8::1]:5600", false).host);
        for (String invalid : new String[]{"remote.test:0", "remote.test:65536", "ftp://remote.test",
                "remote.test:-9", "http://remote.test/path", "http://test@remote.test?query", "https://",
                "socks5://u%0d:p@remote.test", "socks4://u:p@remote.test", "u:private@bad space:12"}) {
            var ex = assertThrows(TunnelException.class, () -> V2RayProxy.parse(invalid, false));
            assertFalse(ex.toString().contains("private"));
            assertNull(ex.getCause());
        }
    }

    @Test public void authorizationIsConfinedToTheFirstProxyRequest() throws Exception {
        String auth = "Proxy-Authorization: Basic " + Base64.getEncoder()
                .encodeToString("sample:p@ss".getBytes(StandardCharsets.UTF_8));
        String endpoint = "sample:p%40ss@proxy.test:8080";
        for (String syntax : new String[]{"[auth]", "Proxy-Authorization: [auth]"}) {
            var r = requests(route("http://" + endpoint,
                    "CONNECT [host_port] [protocol][crlf]" + syntax + "[crlf*2]" + ONE));
            assertFalse(r.forwardConnect);
            assertEquals("CONNECT server.test:8443 HTTP/1.1\r\n" + auth + "\r\n\r\n", r.stages.get(0));
            assertEquals(FIRST, r.stages.get(1));
        }
        assertEquals("GET / HTTP/1.1\r\n\r\n", wire("GET / HTTP/1.1[crlf][auth][crlf*2]"));
        var basic = requests(route(endpoint, TWO));
        assertTrue(basic.stages.get(0).contains(auth));
        assertFalse(basic.stages.get(1).contains("Authorization"));
        var forward = requests(route("https://" + endpoint, ONE));
        assertTrue(forward.forwardConnect);
        assertTrue(forward.stages.get(0).contains(auth));
        assertEquals(FIRST, forward.stages.get(1));
        assertThrows(TunnelException.class, () -> wire("GET / HTTP/1.1[crlf]Proxy-[split]Authorization: test"));
        assertThrows(TunnelException.class, () -> wire("GET /[auth] HTTP/1.1"));
    }

    @Test public void stopsAtFirstOpeningWithoutReadingOrWritingNativeBytes() throws Exception {
        String nativeBytes = "\0\u0016\u0003\u0003\u00ffHTTP/1.1 200 OK\r\n\r\n";
        var stream = input("HTTP/1.1 100 Continue\r\n\r\n" + SWITCH + nativeBytes);
        var writes = new ArrayList<String>();
        var reply = V2RayHandshake.exchange(requests(route("", TWO)), stream, writes::add,
                () -> fail("No delay after the listener opens"), false);
        assertEquals(List.of(FIRST), writes);
        assertFalse(reply.isWebSocketFramed);
        assertEquals("PENDING_CORE_AUTH", reply.wsVerificationResult);
        assertEquals(101, reply.finalStatusCode);
        assertArrayEquals(nativeBytes.getBytes(StandardCharsets.ISO_8859_1), stream.readAllBytes());
    }

    @Test public void retriesBeforeHandoffAndKeepsTheSameNativeStreamAcrossIdleTimeouts() throws Exception {
        InetAddress local = InetAddress.getByName("127.0.0.1");
        try (ServerSocket listener = new ServerSocket(0, 2, local)) {
            listener.setSoTimeout(5000);
            var settings = new VortexTunnelSettings();
            settings.usePayload = true;
            settings.customPayload = "GET /first [protocol][crlf*2][rotate]" + TWO;
            settings.useProxy = true;
            settings.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
            var payload = V2RayPayload.create("server.test", 8443, settings, "", false, 0, null);
            var engine = new LocalTunnelEngine(null, settings, payload.host, payload.port,
                    "ws", "inner.test", "/inner", payload);
            engine.setRelayIdleTimeoutMs(100, 50);
            engine.setPreWarmEnabled(true);
            assertFalse(engine.isPreWarmEnabled());
            try (Socket client = new Socket(local, engine.start())) {
                client.setSoTimeout(5000);
                client.getOutputStream().write(0x16);
                try (Socket first = listener.accept()) {
                    first.setSoTimeout(5000);
                    assertEquals("GET /first HTTP/1.1\r\n\r\n",
                            LocalTunnelEngine.readSingleHttpHeader(first.getInputStream()));
                    first.getOutputStream().write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    assertEquals(-1, first.getInputStream().read());
                }
                try (Socket next = listener.accept()) {
                    next.setSoTimeout(5000);
                    assertEquals(FIRST, LocalTunnelEngine.readSingleHttpHeader(next.getInputStream()));
                    next.getOutputStream().write((SWITCH + "N").getBytes(StandardCharsets.US_ASCII));
                    assertEquals('N', client.getInputStream().read());
                    assertEquals(0x16, next.getInputStream().read());
                    assertFalse(engine.isTunnelVerified());
                    // Idle across three relay timeouts. No injected request, ping or frame.
                    next.setSoTimeout(350);
                    assertThrows(SocketTimeoutException.class, () -> next.getInputStream().read());
                    next.setSoTimeout(5000);
                    client.getOutputStream().write(0xff);
                    assertEquals(0xff, next.getInputStream().read());
                    next.getOutputStream().write(0x00);
                    assertEquals(0, client.getInputStream().read());
                }
            } finally {
                engine.stop();
            }
        }
    }

    @Test public void handlesDelimitedIntermediateRepliesBeforeNextStage() throws Exception {
        for (String body : new String[]{"Content-Length: 3\r\n\r\nabc",
                "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"}) {
            var stream = input("HTTP/1.1 404 Not Found\r\n" + body + SWITCH);
            var events = new ArrayList<String>();
            var result = V2RayHandshake.exchange(requests(route("", TWO)), stream,
                    events::add, () -> events.add("wait"), false);
            assertEquals(List.of(FIRST, "wait", "GET /second HTTP/1.1\r\n\r\n"), events);
            assertEquals(101, result.finalStatusCode);
        }
    }

    @Test public void conflictIsOnlyAnIntermediateResponseAndPreservesNativeBytes() throws Exception {
        for (String body : new String[]{"Content-Length: 0\r\n\r\n", "Content-Length: 4\r\n\r\nbusy",
                "Transfer-Encoding: chunked\r\n\r\n4\r\nbusy\r\n0\r\n\r\n"}) {
            var stream = input("HTTP/1.1 409 Conflict\r\n" + body + SWITCH + "N");
            var events = new ArrayList<String>();
            var result = V2RayHandshake.exchange(requests(route("proxy.test:80", TWO)), stream,
                    events::add, () -> events.add("wait"), false, true, n -> events.add("completed " + n));
            assertEquals(List.of(FIRST, "completed 1", "wait", "GET /second HTTP/1.1\r\n\r\n"), events);
            assertEquals(2, result.requestNumber);
            assertEquals("PAYLOAD_2", result.responseLayer);
            assertEquals(101, result.finalStatusCode);
            assertEquals("PENDING_CORE_AUTH", result.wsVerificationResult);
            assertEquals('N', stream.read());
        }
    }

    @Test public void neverTreatsConflictAsAnOpeningOrRescansAmbiguousReplies() throws Exception {
        String conflict = "HTTP/1.1 409 Conflict\r\n";
        String end = "Content-Length: 0\r\n\r\n";
        assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests(route("", TWO)),
                input(conflict + end + SWITCH), ignored -> {}, () -> fail("TCP order changed"), false,
                false, n -> fail("TCP must keep the previous stage policy")));
        for (String header : new String[]{"\r\n", "Connection: close\r\n" + end, "Location: /new\r\n" + end,
                "WWW-Authenticate: Basic\r\n" + end, "Proxy-Authenticate: Basic\r\n" + end,
                "Content-Length: 0\r\n" + end, "Transfer-Encoding: chunked\r\n" + end,
                "Content-Type: text/html\r\n" + end, "Content-Length: 5\r\n\r\n<html"}) {
            var sent = new ArrayList<String>();
            assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests(route("", TWO)),
                    input(conflict + header + SWITCH), sent::add, () -> fail("No second stage"), false));
            assertEquals(List.of(FIRST), sent);
        }
        for (var query : List.of(requests(route("", ONE)), requests(route("http://proxy.test", TWO)),
                requests(route("", "CONNECT [host_port] [protocol][crlf*2]" + TWO)))) {
            var sent = new ArrayList<String>();
            var error = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(query,
                    input(conflict + end + SWITCH), sent::add, () -> fail("No second stage"), false));
            assertEquals(409, error.httpStatusCode);
            assertEquals(1, sent.size());
        }
    }

    private static final String INFO = "GET /status HTTP/1.1[crlf]Host: [proxy_host][crlf*2]";
    private static final String SERVICE = "GET /stream HTTP/1.1[crlf]Host: [host][crlf]"
            + "Connection: Upgrade[crlf]Upgrade: websocket[crlf*2]";
    private static final String FORBIDDEN = "HTTP/1.1 403 Forbidden\r\n";
    private static final String EMPTY = "Content-Length: 0\r\n\r\n";

    private static final String DIRECTORY = "GET /status HTTP/1.1[crlf]Host: info.test[crlf*2]";

    @Test public void independentResourceUsesItsOwnAuthorityAndReply() throws Exception {
        String page = "<html><body>Unavailable</body></html>";
        for (String reply : List.of(FORBIDDEN + EMPTY, FORBIDDEN + htmlReply(page),
                "HTTP/1.1 400 Bad Request\r\n" + EMPTY, "HTTP/1.1 404 Not Found\r\n" + htmlReply(page),
                "HTTP/1.1 409 Conflict\r\n" + htmlReply(page), "HTTP/1.1 200 OK\r\n" + htmlReply(page))) {
            var pair = requests(route("proxy.test:443", DIRECTORY + SERVICE));
            var in = input(reply);
            var events = new ArrayList<String>();
            var result = V2RayHandshake.exchange(pair, in, part -> {
                if (events.isEmpty()) assertEquals("GET /status HTTP/1.1\r\nHost: info.test\r\n\r\n", part);
                else {
                    assertEquals(0, in.available());
                    assertEquals(List.of("write", "done 1"), events);
                    assertTrue(part.startsWith("GET /stream HTTP/1.1\r\nHost: server.test\r\n"));
                    in.unread((SWITCH + "N").getBytes(StandardCharsets.US_ASCII));
                }
                events.add("write");
            }, () -> fail("No delay requested"), false, true, n -> events.add("done " + n));
            assertEquals(List.of("write", "done 1", "write"), events);
            assertEquals(2, result.requestNumber);
            assertEquals("PENDING_CORE_AUTH", result.wsVerificationResult);
            assertEquals('N', in.read());
        }
    }

    @Test public void redirectsAreConsumedWithoutFollowingOrRewritingTheNextRequest() throws Exception {
        for (int code : new int[]{301, 302, 303, 307, 308}) {
            var pair = requests(route("proxy.test:80", DIRECTORY + "[delay]" + SERVICE));
            var in = input("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 " + code + " Moved\r\n"
                    + "Location: https://unrelated.test/never\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + "4\r\ngone\r\n0\r\n\r\n");
            var sent = new ArrayList<String>();
            var result = V2RayHandshake.exchange(pair, in, part -> {
                sent.add(part);
                if (sent.size() == 3) {
                    assertEquals(0, in.available());
                    in.unread((CONNECTED + "N").getBytes(StandardCharsets.US_ASCII));
                }
            }, () -> sent.add("pause"), false);
            assertEquals(List.of("GET /status HTTP/1.1\r\nHost: info.test\r\n\r\n", "pause",
                    "GET /stream HTTP/1.1\r\nHost: server.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), sent);
            assertEquals(200, result.finalStatusCode);
            assertEquals(2, result.requestNumber);
            assertEquals('N', in.read());
        }
    }

    @Test public void threeRequestsRequireThreeSeparateFinalResponses() throws Exception {
        var q = requests(route("proxy.test:443", INFO + DIRECTORY.replace("/status", "/index") + SERVICE));
        for (String last : List.of(SWITCH, CONNECTED)) {
            var in = input("");
            var writes = new AtomicInteger();
            var stages = new ArrayList<Integer>();
            var result = V2RayHandshake.exchange(q, in, part -> {
                assertEquals(0, in.available());
                String reply = switch (writes.incrementAndGet()) {
                    case 1 -> "HTTP/1.1 200 OK\r\n" + EMPTY;
                    case 2 -> "HTTP/1.1 400 Bad Request\r\n" + EMPTY;
                    case 3 -> "HTTP/1.1 100 Continue\r\n\r\n" + last + "N";
                    default -> throw new AssertionError("Extra request");
                };
                in.unread(reply.getBytes(StandardCharsets.US_ASCII));
            }, () -> fail("Unexpected delay"), false, true, stages::add);
            assertEquals(List.of(1, 2), stages);
            assertEquals(3, result.requestNumber);
            assertEquals(3, writes.get());
            assertEquals('N', in.read());
        }
    }

    @Test public void aFinalErrorCannotBeReplacedByALaterUnsolicitedStatus() throws Exception {
        var pair = requests(route("proxy.test:443", DIRECTORY + SERVICE));
        for (String suffix : List.of(SWITCH, CONNECTED)) {
            var in = input("HTTP/1.1 200 OK\r\n" + EMPTY);
            var sent = new ArrayList<String>();
            var failure = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(pair, in, part -> {
                sent.add(part);
                if (sent.size() == 2) in.unread(("HTTP/1.1 400 Invalid\r\n" + EMPTY + suffix)
                        .getBytes(StandardCharsets.US_ASCII));
            }, () -> fail(), false));
            assertEquals(400, failure.httpStatusCode);
            assertEquals(2, sent.size());
            assertEquals(suffix.length(), in.available());
        }
    }

    @Test public void serviceNeedsAnExplicitHandoffAndLogsOnlyItsStage() throws Exception {
        var q = requests(route("proxy.test:443", DIRECTORY + SERVICE));
        for (int status : new int[]{200, 209, 301, 400, 401, 403, 404, 407, 409, 429, 503}) {
            var in = input("HTTP/1.1 200 OK\r\n" + EMPTY);
            var sent = new ArrayList<String>();
            var failure = assertThrows(V2RayHandshake.StageFailure.class, () -> V2RayHandshake.exchange(
                    q, in, part -> {
                        sent.add(part);
                        if (sent.size() == 2) in.unread(("HTTP/1.1 " + status + " private.test\r\n"
                                + "Retry-After: 6\r\n" + EMPTY).getBytes(StandardCharsets.US_ASCII));
                    }, () -> fail(), false));
            assertEquals(2, sent.size());
            assertEquals(6000L, failure.retryAfterMs);
            assertTrue(failure.getMessage().contains("Stage 2/2 HTTP " + status));
            assertFalse(failure.getMessage().contains("private.test"));
            if (status == 401 || status == 407) assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, failure.errorCode);
            if (status == 403) assertEquals(ErrorCode.PAYLOAD_HTTP_FORBIDDEN, failure.errorCode);
            if (status == 429) assertEquals(ErrorCode.RATE_LIMITED, failure.errorCode);
            if (status == 503) assertEquals(ErrorCode.SERVER_ERROR, failure.errorCode);
        }
    }

    @Test public void invalidAuthoritiesAndPolicyRepliesRemainTerminal() throws Exception {
        for (String authority : List.of("", "info.test:", "info.test:65536", "user@info.test",
                "info.test/page", "a,b", "info.test[crlf]Host: other.test", "info.test#part")) {
            assertTerminal403(requests(route("proxy.test:443",
                    DIRECTORY.replace("info.test", authority) + SERVICE)), FORBIDDEN + EMPTY);
        }
        assertTerminal403(requests(route("proxy.test:443", DIRECTORY + SERVICE.replace("[host]", "other.test"))),
                FORBIDDEN + EMPTY);
        for (String status : List.of("301 Moved\r\nLocation: /elsewhere", "400 Invalid", "403 Forbidden")) {
            for (String framing : List.of(EMPTY + SWITCH, "\r\n", "Connection: close\r\n" + EMPTY,
                    "WWW-Authenticate: Basic\r\n" + EMPTY, "Retry-After: 6\r\n" + EMPTY,
                    "Proxy-Authenticate: Basic\r\n" + EMPTY, "Set-Cookie: x=1\r\n" + EMPTY,
                    "Location: /duplicate\r\n" + EMPTY, "Content-Length: 3\r\n\r\nhi",
                    "Transfer-Encoding: chunked\r\n" + EMPTY, htmlReply("<html>Access denied</html>"))) {
                var pair = requests(route("proxy.test:443", DIRECTORY + SERVICE));
                var sent = new ArrayList<String>();
                assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(pair,
                        input("HTTP/1.1 " + status + "\r\n" + framing), sent::add, () -> fail(), false));
                assertEquals(1, sent.size());
            }
        }
    }

    @Test public void independentResourcesGetTheirOwnResponsesOnOneListener() throws Exception {
        for (String body : new String[]{EMPTY, "Content-Type: text/plain\r\nContent-Length: 4\r\n\r\nnone",
                "Transfer-Encoding: chunked\r\n\r\n4\r\nnone\r\n0\r\n\r\n"}) {
            var requests = requests(route("proxy.test:443", INFO + "[delay]" + SERVICE));
            var stream = input(FORBIDDEN + body);
            var events = new ArrayList<String>();
            var result = V2RayHandshake.exchange(requests, stream, part -> {
                events.add(part);
                if (events.size() == 3) {
                    // This reply exists only after the distinct service request was written.
                    stream.unread((SWITCH + "N").getBytes(StandardCharsets.US_ASCII));
                }
            }, () -> events.add("wait"), false);
            assertEquals(List.of("GET /status HTTP/1.1\r\nHost: proxy.test\r\n\r\n", "wait",
                    "GET /stream HTTP/1.1\r\nHost: server.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), events);
            assertEquals(2, result.requestNumber);
            assertEquals("PENDING_CORE_AUTH", result.wsVerificationResult);
            assertEquals('N', stream.read());
        }
    }

    private static String htmlReply(String page) {
        return "Content-Type: text/html; charset=UTF-8\r\nContent-Length: "
                + page.getBytes(StandardCharsets.US_ASCII).length + "\r\n\r\n" + page;
    }

    @Test public void framedResourcePageDoesNotConsumeOrAuthorizeTheIndependentService() throws Exception {
        String page = "<!doctype html>\r\n<html><head><title>403 Forbidden</title></head>"
                + "<body><h1>403 Forbidden</h1></body></html>\r\n";
        String chunks = "Content-Type: Text/HTML\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "5\r\n" + page.substring(0, 5) + "\r\n"
                + Integer.toHexString(page.length() - 5) + "\r\n" + page.substring(5) + "\r\n0\r\n\r\n";
        for (String body : new String[]{htmlReply(page), chunks, htmlReply(page.replace("<body>",
                "<body bgcolor=\"white\">") + "<!-- padding -->\r\n")}) {
            var requests = requests(route("proxy.test:443", INFO + SERVICE.replace("GET ", "CUSTOM ")));
            var stream = input(FORBIDDEN + body);
            var sent = new ArrayList<String>();
            var completed = new ArrayList<Integer>();
            var result = V2RayHandshake.exchange(requests, stream, part -> {
                sent.add(part);
                if (sent.size() == 2) {
                    assertEquals(0, stream.available());
                    assertEquals(List.of(1), completed);
                    stream.unread((SWITCH + "N").getBytes(StandardCharsets.US_ASCII));
                }
            }, () -> fail("Unrequested pause"), false, true, completed::add);
            assertEquals(2, sent.size());
            assertTrue(sent.get(1).startsWith("CUSTOM /stream HTTP/1.1\r\n"));
            assertEquals(101, result.finalStatusCode);
            assertEquals(2, result.requestNumber);
            assertEquals("PENDING_CORE_AUTH", result.wsVerificationResult);
            assertEquals('N', stream.read());
        }
    }

    @Test public void resourcePageCannotOverrideATerminalDenialOrPolicy() throws Exception {
        String page = "<html><body>403 Forbidden</body></html>";
        String framed = htmlReply(page);
        var requests = requests(route("proxy.test:443", INFO + SERVICE));
        for (String body : new String[]{framed + SWITCH, framed.substring(0, framed.length() - 1),
                "Proxy-Authenticate: Basic\r\n" + framed, "CF-Mitigated: challenge\r\n" + framed,
                "Content-Type: text/html\r\n" + framed, "Connection: close\r\n" + framed,
                "Transfer-Encoding: chunked\r\n" + framed, "Transfer-Encoding: identity\r\n" + framed,
                "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + Integer.toHexString(page.length()) + "\r\n" + page + "\r\n0\r\nSet-Cookie: x=1\r\n\r\n",
                htmlReply("<html>"), htmlReply("<html><body>Access denied</body></html>"),
                "Content-Length: 13\r\n\r\nAccess denied",
                htmlReply("<html><body>HTTP/1.1 101 Switching Protocols</body></html>"),
                htmlReply("<html><body>" + " ".repeat(1200) + "<form></form></body></html>")}) {
            assertTerminal403(requests, FORBIDDEN + body);
        }
        assertTerminal403(requests(route("proxy.test:443", SERVICE)), FORBIDDEN + framed);
        assertTerminal403(requests(route("proxy.test:443", INFO + INFO)), FORBIDDEN + framed);
        var stream = input(FORBIDDEN + framed);
        var sent = new ArrayList<String>();
        var error = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests, stream, part -> {
            sent.add(part);
            if (sent.size() == 2) stream.unread((FORBIDDEN + framed).getBytes(StandardCharsets.US_ASCII));
        }, () -> fail(), false));
        assertEquals(2, sent.size());
        assertEquals(ErrorCode.PAYLOAD_HTTP_FORBIDDEN, error.errorCode);
        assertTrue(error.getMessage().contains("2/2 HTTP 403"));
        assertFalse(error.errorCode.isRetryable());
    }

    @Test public void denialOfTheActualTunnelOrSameResourceIsPermanent() throws Exception {
        for (String template : new String[]{INFO, SERVICE + INFO, INFO + INFO, INFO + SERVICE.replace("/stream", "/status?x"),
                INFO.replace("/status", "/") + SERVICE.replace("/stream", "/"),
                "CONNECT [host_port] HTTP/1.1[crlf*2]" + SERVICE,
                INFO.replace("[crlf*2]", "[crlf]Cookie: test[crlf*2]") + SERVICE,
                INFO.replace("[crlf*2]", "[crlf]Authorization: test[crlf*2]") + SERVICE,
                INFO.replace("[crlf*2]", "[crlf]Connection: close[crlf*2]") + SERVICE}) {
            assertTerminal403(requests(route("proxy.test:443", template)), FORBIDDEN + EMPTY);
        }
        for (String endpoint : new String[]{"", "http://proxy.test", "https://proxy.test", "socks5://proxy.test"}) {
            assertTerminal403(requests(route(endpoint, INFO + SERVICE)), FORBIDDEN + EMPTY);
        }
    }

    @Test public void aSeparateHeaderStillNeedsItsOwnSuccessfulReply() throws Exception {
        var requests = requests(route("proxy.test:443", INFO.replace("GET ", "HEAD ")
                + SERVICE.replace("GET ", "CUSTOM ")));
        var stream = input(FORBIDDEN + "Content-Length: 42\r\n\r\n");
        var sent = new ArrayList<String>();
        var refusal = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests, stream,
                part -> {
                    sent.add(part);
                    if (sent.size() == 2) {
                        stream.unread(("HTTP/1.1 403 private.test\r\n" + EMPTY).getBytes(StandardCharsets.US_ASCII));
                    }
                }, () -> fail("No delay requested"), false));
        assertEquals(2, sent.size());
        assertTrue(sent.get(1).startsWith("CUSTOM /stream HTTP/1.1\r\n"));
        assertEquals(ErrorCode.PAYLOAD_HTTP_FORBIDDEN, refusal.errorCode);
        assertTrue(refusal.getMessage().contains("2/2 HTTP 403"));
        assertFalse(refusal.getMessage().contains("private.test"));
    }

    @Test public void blockedOrUnframedResponsesNeverTriggerASecondRequest() throws Exception {
        var requests = requests(route("proxy.test:443", INFO + SERVICE));
        for (String body : new String[]{"\r\n", "Content-Length: 5\r\n\r\nabc",
                "Content-Length: 0\r\n" + EMPTY, "Connection: close\r\n" + EMPTY,
                "Connection: keep-alive\r\nConnection: close\r\n" + EMPTY,
                "Proxy-Authenticate: Basic\r\n" + EMPTY, "WWW-Authenticate: Basic\r\n" + EMPTY,
                "Retry-After: 30\r\n" + EMPTY, "Location: /notice\r\n" + EMPTY,
                "Content-Type: text/html\r\n" + EMPTY, "Content-Length: 6\r\n\r\n<html>",
                "Content-Encoding: gzip\r\n" + EMPTY, "Transfer-Encoding: chunked\r\n" + EMPTY,
                "Proxy-Status: test\r\n" + EMPTY, "Set-Cookie: test=1\r\n" + EMPTY, EMPTY + SWITCH}) {
            assertTerminal403(requests, FORBIDDEN + body);
        }
        assertTerminal403(requests, "HTTP/1.0 403 Forbidden\r\n" + EMPTY);
        var legacy = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests,
                input(FORBIDDEN + EMPTY), ignored -> {}, () -> {}, false, false, n -> fail()));
        assertEquals(ErrorCode.PROXY_CONNECT_REJECTED, legacy.errorCode);
    }

    private static void assertTerminal403(V2RayPayload.Requests requests, String response) {
        var sent = new ArrayList<String>();
        var denial = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests,
                input(response), sent::add, () -> fail("No second request"), false, true, n -> fail()));
        assertEquals(1, sent.size());
        assertEquals(403, denial.httpStatusCode);
        assertFalse(denial.errorCode.isRetryable());
        assertFalse(denial.getMessage().contains("proxy.test"));
    }

    @Test public void finalDenialStopsReplaysFromTheCoreUntilANewSession() throws Exception {
        InetAddress local = InetAddress.getByName("127.0.0.1");
        try (var listener = new ServerSocket(0, 3, local)) {
            listener.setSoTimeout(4000);
            var vt = new VortexTunnelSettings();
            vt.usePayload = vt.useProxy = true;
            vt.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
            vt.customPayload = SERVICE + "[rotate]" + INFO;
            var route = V2RayPayload.create("server.test", 443, vt, "", false, 0, null);
            var engine = new LocalTunnelEngine(null, vt, route.host, route.port, "ws", "", "/", route);
            var errors = new LinkedBlockingQueue<ErrorCode>();
            engine.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                @Override public void onHandshakeFailure(ErrorCode reason, String message) {
                    errors.add(reason);
                }
            });
            try {
                int port = engine.start();
                try (var client = new Socket(local, port); var peer = listener.accept()) {
                    peer.setSoTimeout(3000);
                    client.setSoTimeout(3000);
                    assertTrue(LocalTunnelEngine.readSingleHttpHeader(peer.getInputStream()).startsWith("GET /stream "));
                    peer.getOutputStream().write((FORBIDDEN + EMPTY).getBytes(StandardCharsets.US_ASCII));
                    assertEquals(ErrorCode.PAYLOAD_HTTP_FORBIDDEN, errors.poll(2, TimeUnit.SECONDS));
                    String detail = VortexLogManager.getLastErrorMessage();
                    assertTrue(detail.contains("Stage 1/1 HTTP 403"));
                    assertFalse(detail.contains("server.test"));
                    assertFalse(detail.contains("127.0.0.1"));
                    assertEquals(-1, client.getInputStream().read());
                }
                try (var repeated = new Socket(local, port)) {
                    repeated.setSoTimeout(3000);
                    assertEquals(-1, repeated.getInputStream().read());
                }
                listener.setSoTimeout(300);
                assertThrows(SocketTimeoutException.class, listener::accept);
                assertFalse(engine.hasPayloadHandoff());
                assertEquals(0, engine.getTotalBytesUplink());
                assertEquals(0, engine.getTotalBytesDownlink());
                assertTrue(errors.isEmpty());
            } finally {
                engine.stop();
            }
        }
    }

    @Test public void bareListenerUsesTheCardAndDefaultsToItsOwnHostname() throws Exception {
        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = vt.useProxy = vt.useTls = true;
        vt.remoteProxy = "proxy.test";
        vt.customPayload = TWO;
        for (String transport : new String[]{"ws", "httpupgrade", "grpc", "xhttp", "splithttp"}) {
            for (String security : new String[]{"none", "tls"}) {
                var plan = LocalTunnelEngine.buildLayerPlan("vmess", transport, security, vt);
                assertEquals(LocalTunnelEngine.ConnectionMode.PROXY_TLS_PAYLOAD, plan.mode);
                assertTrue(plan.engineOwnsTls);
                assertEquals(security, plan.effectiveXraySecurity);
                var route = V2RayPayload.create("server.test", 8080, vt, "", false, 0, null);
                assertEquals("proxy.test", route.sni);
                assertEquals(443, route.proxy.port);
            }
        }
        vt.remoteProxy = "proxy.test:8443";
        assertEquals(8443, V2RayPayload.create("server.test", 8080, vt, "", false, 0, null).proxy.port);
        for (String proxy : new String[]{"http://proxy.test", "https://proxy.test", "socks5://proxy.test"}) {
            vt.remoteProxy = proxy;
            var plan = LocalTunnelEngine.buildLayerPlan("vless", "ws", "none", vt);
            assertFalse(plan.engineOwnsTls);
            assertEquals("tls", plan.effectiveXraySecurity);
        }
    }

    @Test public void retryAfterPausesTheListenerAndDoesNotAdvanceThePayload() throws Exception {
        for (int status : new int[]{409, 429, 503}) {
            var sent = new ArrayList<String>();
            String reply = "HTTP/1.1 " + status + " Stop\r\nRetry-After: 17\r\nContent-Length: 0\r\n\r\n";
            var failure = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(
                    requests(route("proxy.test:80", TWO)), input(reply + SWITCH), sent::add,
                    () -> fail("No second request during cooldown"), false));
            assertEquals(List.of(FIRST), sent);
            assertEquals(17_000L, failure.retryAfterMs);
            assertEquals(status, failure.httpStatusCode);
        }
    }

    @Test public void invalidListenerTlsNeverFallsBackToPlainPayload() throws Exception {
        InetAddress local = InetAddress.getByName("127.0.0.1");
        try (ServerSocket listener = new ServerSocket(0, 2, local)) {
            listener.setSoTimeout(5000);
            var settings = new VortexTunnelSettings();
            settings.usePayload = settings.useProxy = settings.useTls = true;
            settings.customPayload = TWO;
            settings.allowInsecure = false;
            settings.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
            var route = V2RayPayload.create("inner.test", 8443, settings, "proxy.test", false, 0, null);
            var relay = new LocalTunnelEngine(null, settings, route.host, route.port, "grpc", "", "/", route);
            try (Socket client = new Socket(local, relay.start()); Socket peer = listener.accept()) {
                client.setSoTimeout(5000);
                peer.setSoTimeout(5000);
                client.getOutputStream().write(0x41);
                var input = new java.io.DataInputStream(peer.getInputStream());
                assertEquals(0x16, input.readUnsignedByte());
                input.readUnsignedShort();
                int length = input.readUnsignedShort();
                assertTrue(length > 0 && length < 16384);
                input.readFully(new byte[length]);
                peer.getOutputStream().write(SWITCH.getBytes(StandardCharsets.US_ASCII));
                peer.shutdownOutput();
                assertEquals(-1, client.getInputStream().read());
                assertFalse(relay.hasPayloadHandoff());
                assertEquals(0, relay.getTotalBytesUplink());
                assertEquals(0, relay.getTotalBytesDownlink());
                assertEquals(1, relay.getPayloadMilestone());
            } finally {
                relay.stop();
            }
        }
    }

    @Test public void separateProxyAndListenerResponses() throws Exception {
        var forward = requests(route("http://proxy.test", TWO));
        var events = new ArrayList<String>();
        var reply = V2RayHandshake.exchange(forward, input(CONNECTED + SWITCH), events::add,
                () -> fail("Unsent second header"), false);
        assertEquals(2, events.size());
        assertTrue(events.get(0).startsWith("CONNECT server.test:8443 HTTP/1.1\r\n"));
        assertEquals(FIRST, events.get(1));
        assertEquals(101, reply.finalStatusCode);
        events.clear();
        var direct = input(SWITCH + "N");
        assertEquals(101, V2RayHandshake.exchange(forward, direct, events::add,
                () -> fail("No delay"), false).finalStatusCode);
        assertEquals(1, events.size());
        assertEquals('N', direct.read());
        var custom = requests(route("http://proxy.test", "CONNECT [host_port] [protocol][crlf*2]" + ONE));
        events.clear();
        assertEquals(200, V2RayHandshake.exchange(custom, input(CONNECTED), events::add,
                () -> fail("No delay"), false).finalStatusCode);
        assertEquals(1, events.size());
    }

    @Test public void ambiguousAndTerminalResponsesDoNotOpenOrTriggerAnotherHeader() throws Exception {
        for (String data : new String[]{"HTTP/1.1 302 Found\r\nLocation: /different\r\n\r\n",
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 401 Unauthorized\r\n\r\n",
                "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
                "HTTP/1.1 429 Rate Limited\r\n\r\n", "HTTP/1.1 404 Unknown body\r\n\r\n",
                "HTTP/1.1 404 HTML\r\nContent-Length: 0\r\nContent-Type: text/html\r\n\r\n",
                "HTTP/1.1 101 Unknown\r\n\r\n", SWITCH.replace("Keep-Alive", "close"),
                SWITCH.replace("Upgrade: websocket", "Upgrade: websocket\r\nSec-WebSocket-Accept: present"),
                SWITCH.replace("Upgrade: websocket", "Upgrade: websocket\r\nContent-Length: 1"),
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"}) {
            var sent = new ArrayList<String>();
            var query = requests(route("", data.contains("200 OK") ? ONE : TWO));
            var failure = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(
                    query, input(data + SWITCH), sent::add, () -> fail("Refusal is terminal"), false));
            assertEquals(List.of(FIRST), sent);
            if (data.contains("407")) assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, failure.errorCode);
            if (data.contains("302")) assertEquals(ErrorCode.HTTP_REDIRECT_UNSUPPORTED, failure.errorCode);
        }
        var error = assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests(route("", ONE)),
                input("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"), x -> {}, () -> {}, false));
        assertEquals(404, error.httpStatusCode);
        assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(requests(route("", "[raw]")),
                input("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"), x -> {}, () -> {}, false));
    }

    private static final class TestSocket extends Socket {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final ByteArrayInputStream in;
        TestSocket(String incoming) { in = new ByteArrayInputStream(incoming.getBytes(StandardCharsets.ISO_8859_1)); }
        @Override public ByteArrayOutputStream getOutputStream() { return out; }
        @Override public ByteArrayInputStream getInputStream() { return in; }
        String written() { return out.toString(StandardCharsets.ISO_8859_1); }
    }

    @Test public void socks4And4aUseTheCorrectAddressAndUserid() throws Exception {
        for (boolean remote : new boolean[]{true, false}) {
            var socket = new TestSocket("\0\132\0\0\0\0\0\0N");
            var proxy = V2RayProxy.parse((remote ? "socks4a" : "socks4") + "://id@edge.test", false);
            proxy.openSocks(socket, remote ? "inner.test" : "127.0.0.1", 443, null);
            assertEquals("\4\1\1\273" + (remote ? "\0\0\0\1id\0inner.test\0" : "\177\0\0\1id\0"), socket.written());
            assertEquals('N', socket.in.read());
        }
    }

    @Test public void socks5ChecksAuthenticationAndLeavesSubsequentBytes() throws Exception {
        var socket = new TestSocket("\5\2\1\0\5\0\0\3\1x\0\0N");
        var proxy = V2RayProxy.parse("socks5://u:p@edge.test:1080", false);
        proxy.openSocks(socket, "inner.test", 443, null);
        assertEquals("\5\1\2\1\1u\1p\5\1\0\3\12inner.test\1\273", socket.written());
        assertEquals('N', socket.in.read());
        var downgrade = new TestSocket("\5\0");
        var failure = assertThrows(TunnelException.class, () -> proxy.openSocks(downgrade, "inner.test", 443, null));
        assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, failure.errorCode);
        assertEquals("\5\1\2", downgrade.written());
    }
}
