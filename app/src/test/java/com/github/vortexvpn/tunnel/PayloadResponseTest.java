package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.HandshakeResult;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** A peer can answer a request only once the relay has written that request. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class PayloadResponseTest {
    private static final String GET = "GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n";
    private static final String SERVICE = "STREAM / HTTP/1.1\r\nHost: relay.test\r\n"
            + "Upgrade: websocket\r\nConnection: Keep-Alive\r\nUpgrade: websocket\r\n\r\n";
    private static final String UPGRADE = "HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    private static final String RELAY = "HTTP/1.1 101 Multi Port Proxy\r\nContent-Length: 0\r\n\r\n";
    private static final String CONNECTED = "HTTP/1.1 200 Connection Established\r\n\r\n";
    private static final String HTML = "HTTP/1.1 404 Not Found\r\nConnection: keep-alive\r\n"
            + "Content-Type: text/html; charset=utf-8\r\n";
    private static final String PAGE = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
            + "<center><h1>404 Not Found</h1></center>\r\n<hr><center>local</center>\r\n</body>\r\n</html>\r\n";
    private static final String CHUNKED = "Transfer-Encoding: chunked\r\n\r\n";
    private static final String PACKET = "\000\003\100\001\002";

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    private static String chunk(String body) { return Integer.toHexString(bytes(body).length) + "\r\n" + body + "\r\n"; }
    private static String fixed(String body) { return "Content-Length: " + bytes(body).length + "\r\n\r\n" + body; }

    private enum Client { OPENVPN, XRAY, XRAY_TCP }

    private static final class Peer extends InputStream {
        final List<String> sent = new ArrayList<>();
        final PushbackInputStream input = new PushbackInputStream(this, 65536);
        final int burst;
        ByteArrayInputStream wire = new ByteArrayInputStream(new byte[0]);

        Peer(int burst) { this.burst = burst; }
        @Override public int available() { return Math.min(wire.available(), burst); }
        @Override public int read() { return wire.read(); }
        @Override public int read(byte[] b, int off, int len) { return wire.read(b, off, Math.min(len, burst)); }

        HandshakeResult exchange(Client client, String payload, String... replies) throws Exception {
            V2RayTemplate.Writer output = request -> {
                assertEquals("unread data before sending request", 0, input.available());
                assertTrue("unplanned write", sent.size() < replies.length);
                wire = new ByteArrayInputStream(bytes(replies[sent.size()]));
                sent.add(request);
            };
            V2RayTemplate.Delay delay = () -> fail("unrequested delay");
            if (client == Client.OPENVPN) return OpenVpnPayload.exchange(payload, input, output, delay, false);
            var route = new V2RayPayload("relay.test", 8443, "relay.test:443", "relay.test", true,
                    payload, 0, ignored -> failDns());
            return V2RayHandshake.exchange(route.requests(route.candidates().get(0), 0, "", "/"),
                    input, output, delay, false, client == Client.XRAY, ignored -> {});
        }
    }

    private static void complete(Client client, String first) throws Exception {
        for (int burst : new int[]{1, 7, 4096}) {
            Peer peer = new Peer(burst);
            var reply = peer.exchange(client, GET + SERVICE, first, UPGRADE + PACKET);
            assertEquals(List.of(GET, SERVICE), peer.sent);
            assertEquals(2, reply.requestNumber);
            assertEquals(101, reply.finalStatusCode);
            assertFalse(reply.isWebSocketFramed);
            assertArrayEquals(bytes(PACKET), peer.input.readAllBytes());
        }
    }

    @Test public void openVpnConsumesTheCompleteChunkedPageOnOneSocket() throws Exception {
        assertEquals(0x92, bytes(PAGE).length);
        complete(Client.OPENVPN, HTML + CHUNKED + chunk(PAGE) + "0\r\n\r\n");
    }

    @Test public void xraySeparatesResourceAndUpgradeOnTheSamePath() throws Exception {
        complete(Client.XRAY, HTML + CHUNKED + chunk(PAGE) + "0\r\n\r\n");
        complete(Client.XRAY_TCP, HTML + fixed(PAGE));
    }

    @Test public void handlesInterimHeadersAndMultipleChunksAtAnyStage() throws Exception {
        String page = HTML + CHUNKED + chunk(PAGE.substring(0, 8)) + chunk(PAGE.substring(8)) + "0\r\n\r\n";
        for (Client client : Client.values()) {
            var peer = new Peer(3);
            String first = GET.replace(" / ", " /info ");
            var reply = peer.exchange(client, first + GET + SERVICE + GET,
                    "HTTP/1.1 200 OK\r\n" + fixed("{}"), "HTTP/1.1 103 Early Hints\r\n\r\n" + page,
                    "HTTP/1.1 100 Continue\r\n\r\n" + UPGRADE + PACKET);
            assertEquals(List.of(first, GET, SERVICE), peer.sent);
            assertEquals(3, reply.requestNumber);
            assertArrayEquals(bytes(PACKET), peer.input.readAllBytes());
        }
    }

    @Test public void explicitLengthsAndStaticResourcesEndAtTheDeclaredBoundary() throws Exception {
        for (Client client : Client.values()) {
            complete(client, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + fixed("{}"));
            complete(client, HTML.replace("404 Not Found", "200 OK") + fixed(PAGE));
            complete(client, HTML + fixed(PAGE));
        }
    }

    @Test public void chunkExtensionsAreMetadataAndHaveAFiniteBudget() throws Exception {
        for (Client client : Client.values()) {
            complete(client, HTML + CHUNKED + "92;note=\"a;b\";end\r\n" + PAGE + "\r\n0;last=1\r\n\r\n");
            String five = ("1;x=" + "a".repeat(3500) + "\r\nX\r\n").repeat(5);
            for (String invalid : List.of("92;bad=\r\n" + PAGE + "\r\n0\r\n\r\n",
                    "92;bad=\"\r\n" + PAGE + "\r\n0\r\n\r\n", five + "0\r\n\r\n",
                    chunk("data") + "0\r\nConnection: close\r\n\r\n")) {
                var peer = new Peer(4096);
                assertThrows(IOException.class, () -> peer.exchange(client, GET + SERVICE,
                        "HTTP/1.1 200 OK\r\n" + CHUNKED + invalid));
                assertEquals(List.of(GET), peer.sent);
            }
        }
    }

    private static void checkResourceHost(V2RayPayload route, String configured, String next, boolean allowed)
            throws Exception {
        var plan = route.requests(route.candidates().get(0), 0, configured, "/inner");
        var in = new PushbackInputStream(new ByteArrayInputStream(bytes(HTML + fixed(PAGE))), 65536);
        var sent = new ArrayList<String>();
        V2RayTemplate.Writer output = request -> {
            sent.add(request);
            if (sent.size() == 2) in.unread(bytes(UPGRADE + PACKET));
        };
        if (allowed) {
            assertEquals(101, V2RayHandshake.exchange(plan, in, output, () -> fail(), false).finalStatusCode);
            assertEquals(List.of(GET, next), sent);
            assertArrayEquals(bytes(PACKET), in.readAllBytes());
        } else {
            assertThrows(TunnelException.class, () -> V2RayHandshake.exchange(plan, in, output, () -> fail(), false));
            assertEquals(List.of(GET), sent);
        }
    }

    @Test public void directXrayCanFinishAnInertPageOnlyForTheConfiguredDestination() throws Exception {
        for (String host : List.of("relay.test", "other.test")) {
            String next = SERVICE.replace("relay.test", host);
            var route = new V2RayPayload("relay.test", 8443, "", "", false,
                    GET + next, 0, ignored -> failDns());
            checkResourceHost(route, "", next, host.equals("relay.test"));
        }
    }

    @Test public void downloadAuthorityMustMatchTheConfiguredTransport() throws Exception {
        String template = SERVICE.replace("relay.test", "[ws_host]");
        var uplink = new V2RayPayload("upload.test", 443, "relay.test:443", "outer.test", true,
                GET + template, 0, ignored -> failDns());
        var download = uplink.forDownload("192.0.2.1", 8443, "outer.test", true);
        for (String host : List.of("inner.test", "inner.test:8443")) {
            checkResourceHost(download, host, SERVICE.replace("relay.test", host), true);
        }
        for (String host : List.of("inner.test", "other.test", "inner.test:8443", "inner.test.invalid",
                "upload.test", "user@inner.test")) {
            String next = SERVICE.replace("relay.test", host);
            var route = new V2RayPayload("upload.test", 443, "relay.test:443", "outer.test", true,
                    GET + next, 0, ignored -> failDns());
            checkResourceHost(route.forDownload("192.0.2.1", 8443, "outer.test", true), "INNER.test", next,
                    "inner.test".equals(host));
        }
    }

    private static String failDns() { throw new AssertionError("unexpected DNS"); }

    @Test public void firstUpgradeDoesNotConsumeTheNativeResponseOrSendAnotherRequest() throws Exception {
        for (Client client : Client.values()) {
            Peer peer = new Peer(4096);
            String nativeData = client == Client.OPENVPN ? PACKET : UPGRADE + PACKET;
            var reply = peer.exchange(client, GET + SERVICE, UPGRADE + nativeData);
            assertEquals(List.of(GET), peer.sent);
            assertEquals(1, reply.requestNumber);
            assertArrayEquals(bytes(nativeData), peer.input.readAllBytes());
        }
    }

    @Test public void xraySeparatesTwoPartRelayAcknowledgementFromNativeHttp() throws Exception {
        for (Client client : List.of(Client.XRAY, Client.XRAY_TCP)) {
            for (int burst : new int[]{1, 9, 4096}) {
                Peer peer = new Peer(burst);
                String nativeData = "HTTP/1.1 200 OK\r\n" + fixed("data");
                var reply = peer.exchange(client, GET + SERVICE, RELAY + CONNECTED + nativeData);
                assertEquals(List.of(GET), peer.sent);
                assertEquals(1, reply.requestNumber);
                assertEquals("PENDING_CORE_AUTH", reply.wsVerificationResult);
                assertFalse(reply.isWebSocketFramed);
                assertArrayEquals(bytes(nativeData), peer.input.readAllBytes());
            }
        }
    }

    @Test public void incompleteAcknowledgementOrPageCannotAuthorizeXray() {
        for (String after : List.of("", PACKET, UPGRADE, "HTTP/1.1 200 OK\r\n\r\n",
                "HTTP/1.1 200 Connection established\r\nContent-Length: 2\r\n\r\n{}",
                "HTTP/1.1 403 Forbidden\r\n\r\n" + CONNECTED)) {
            var peer = new Peer(1);
            assertThrows(IOException.class, () -> peer.exchange(Client.XRAY, GET + SERVICE, RELAY + after));
            assertEquals(List.of(GET), peer.sent);
        }
    }

    @Test public void challengeOrBadFramingStopsBeforeWritingAnythingElse() {
        for (String body : List.of("Connection: close\r\n" + fixed(PAGE), "Retry-After: 30\r\n" + fixed(PAGE),
                "WWW-Authenticate: Basic\r\n" + fixed(PAGE), "Set-Cookie: x=1\r\n" + fixed(PAGE),
                "Content-Length: 0\r\n" + CHUNKED + chunk(PAGE) + "0\r\n\r\n",
                "Content-Length: 90000\r\n\r\n", CHUNKED + "10001\r\n", CHUNKED + chunk(PAGE) + "0\r\n",
                CHUNKED + chunk(PAGE) + "0\r\nProxy-Authenticate: Basic\r\n\r\n",
                fixed("<html><body>HTTP/1.1 101 Switching Protocols</body></html>"),
                fixed("<html><body><form></form></body></html>"), fixed("<html>Access denied</html>"))) {
            for (Client client : Client.values()) {
                var peer = new Peer(4096);
                assertThrows(IOException.class, () -> peer.exchange(client, GET + SERVICE, HTML + body));
                assertEquals(List.of(GET), peer.sent);
            }
        }
    }

    @Test public void incompleteResourceReportsOnlyTheStageStatusAndLocalReason() {
        for (Client client : Client.values()) {
            var peer = new Peer(3);
            String reply = HTML.replace("Not Found", "private.test") + "X-Note: private\r\n"
                    + CHUNKED + "92\r\n<html>private";
            var failure = assertThrows(PayloadHttp.StageFailure.class,
                    () -> peer.exchange(client, GET + SERVICE, reply));
            assertEquals("Stage 1/2 HTTP 404 (truncated response body)", failure.getMessage());
            assertEquals(List.of(GET), peer.sent);
        }
    }

    @Test public void noUpgradeAfterTheLastRequestOrAfterAuthenticationFailure() {
        for (Client client : Client.values()) {
            for (int status : new int[]{401, 403, 404, 407, 429, 503}) {
                var peer = new Peer(4096);
                var error = assertThrows(TunnelException.class, () -> peer.exchange(client, SERVICE,
                        HTML.replace("404", Integer.toString(status)) + fixed(PAGE) + UPGRADE));
                assertEquals(status, error.httpStatusCode);
                if (status == 401 || status == 407) assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, error.errorCode);
                assertEquals(List.of(SERVICE), peer.sent);
            }
        }
    }

    @Test public void responseDeadlineIncludesTheBodyButNotTheNativeStream() throws Exception {
        var clock = new AtomicLong();
        try (var socket = new Socket() {
            @Override public InputStream getInputStream() {
                return new ByteArrayInputStream(bytes(HTML + fixed(PAGE) + UPGRADE + PACKET));
            }
        }) {
            socket.setSoTimeout(1000);
            var input = new PayloadInput(socket, 65536, clock::get);
            PayloadInput.beginResponse(input);
            var reply = PayloadHttp.readResponse(input);
            clock.set(TimeUnit.MILLISECONDS.toNanos(900));
            assertEquals(404, reply.code());
            PayloadHttp.drainIntermediate(input, reply.header(), reply.code(), false, true);
            assertEquals(100, socket.getSoTimeout());
            clock.set(TimeUnit.SECONDS.toNanos(6)); // A configured delay before the next request.
            PayloadInput.beginResponse(input);
            assertEquals(101, PayloadHttp.readResponse(input).code());
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(400));
            assertEquals(0, input.read());
            assertEquals(600, socket.getSoTimeout());
            PayloadInput.finish(input);
            assertEquals(1000, socket.getSoTimeout());
            clock.addAndGet(TimeUnit.HOURS.toNanos(24));
            assertEquals(3, input.read());
        }
    }

    @Test public void slowDripDoesNotRenewTheBudgetWithEachByte() throws Exception {
        var clock = new AtomicLong();
        try (var socket = new Socket() {
            @Override public InputStream getInputStream() {
                return new ByteArrayInputStream(bytes(HTML + CHUNKED + chunk(PAGE) + "0\r\n\r\n"));
            }
        }) {
            socket.setSoTimeout(1000);
            var input = new PayloadInput(socket, 65536, clock::get);
            PayloadInput.beginResponse(input);
            var reply = PayloadHttp.readResponse(input);
            clock.set(TimeUnit.MILLISECONDS.toNanos(950));
            assertEquals('9', input.read());
            input.unread('9');
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(51));
            assertThrows(SocketTimeoutException.class,
                    () -> PayloadHttp.drainIntermediate(input, reply.header(), reply.code(), false, true));
        }
    }

    @Test public void onlyIndependentRequestsMayFollowAnInertPage() {
        for (Client client : Client.values()) {
            for (String request : List.of(GET + GET, GET + SERVICE.replace("Host:", "Cookie: session\r\nHost:"),
                    SERVICE + GET, GET.replace("Host:", "Authorization: test\r\nHost:") + SERVICE,
                    GET + SERVICE.replace("Upgrade: websocket", "Upgrade: "))) {
                var peer = new Peer(4);
                assertThrows(IOException.class, () -> peer.exchange(client, request, HTML + fixed(PAGE)));
                assertEquals(1, peer.sent.size());
            }
        }
    }

    @Test public void openingHeadersCannotContainAChallengeOrAnInterimBody() {
        for (Client client : Client.values()) {
            for (String data : List.of(UPGRADE.replace("Connection:", "WWW-Authenticate: Basic\r\nConnection:"),
                    "HTTP/1.1 103 Early Hints\r\n" + fixed("X") + UPGRADE,
                    "HTTP/1.1 100 Continue\r\n\r\n".repeat(9) + UPGRADE,
                    UPGRADE.replace("Connection:", "Connection: close\r\nConnection:"))) {
                var peer = new Peer(1);
                assertThrows(IOException.class, () -> peer.exchange(client, GET + SERVICE, data));
                assertEquals(List.of(GET), peer.sent);
            }
        }
    }

    @Test public void loopbackHandoffDoesNotReplayRequestsOrCountHttpAsNativeTraffic() throws Exception {
        var local = InetAddress.getByName("127.0.0.1");
        for (String network : List.of("openvpn", "tcp", "ws", "httpupgrade", "xhttp", "grpc")) {
            try (ServerSocket listener = new ServerSocket(0, 1, local)) {
                listener.setSoTimeout(5000);
                var settings = new VortexTunnelSettings();
                settings.useProxy = settings.usePayload = true;
                settings.customPayload = GET + SERVICE;
                settings.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
                boolean vpn = network.equals("openvpn");
                var route = vpn ? null : V2RayPayload.create("relay.test", 8443, settings, "", false, 0, null);
                var engine = new LocalTunnelEngine(null, settings, "relay.test", 8443, network, "", "/", route);
                try (var client = new Socket(local, engine.start()); var peer = listener.accept()) {
                    peer.setSoTimeout(5000);
                    client.setSoTimeout(5000);
                    client.getOutputStream().write(0x16);
                    var in = peer.getInputStream();
                    var out = peer.getOutputStream();
                    assertEquals(GET, LocalTunnelEngine.readSingleHttpHeader(in));
                    out.write(bytes(HTML + CHUNKED + chunk(PAGE) + "0\r\n"));
                    out.write(bytes("\r\n"));
                    assertEquals(SERVICE, LocalTunnelEngine.readSingleHttpHeader(in));
                    String data = vpn ? PACKET : UPGRADE + PACKET;
                    out.write(bytes((vpn ? RELAY + CONNECTED : UPGRADE) + data));
                    assertEquals(0x16, in.read());
                    assertArrayEquals(bytes(data), client.getInputStream().readNBytes(data.length()));
                    assertEquals(data.length(), engine.getTotalBytesDownlink());
                    assertFalse(engine.isTunnelVerified());
                    assertFalse(engine.isKeyExchangeVerified());
                } finally {
                    engine.stop();
                }
            }
        }
    }
}
