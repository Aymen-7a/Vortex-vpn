package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.SocketProtect;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class OpenVpnPayloadTest {
    private static final String GET = "GET / HTTP/1.1\r\nHost: outer.test\r\n"
            + "Connection: Upgrade\r\nUpgrade: websocket\r\n";
    private static final String SWITCH = "HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\nUpgrade: websocket\r\n";
    private static final String KEY = Base64.getEncoder().encodeToString(new SecureRandom().generateSeed(16));
    private static final String CLIENT = GET + "Sec-WebSocket-Key: " + KEY + "\r\nSec-WebSocket-Version: 13\r\n\r\n";
    private static final String ACCEPT = "Sec-WebSocket-Accept: " + LocalTunnelEngine.computeWebSocketAccept(KEY) + "\r\n";

    private final List<String> writes = new ArrayList<>();
    private final AtomicInteger delays = new AtomicInteger();
    private PushbackInputStream input;

    private static final byte[] RESET = {0, 3, 56, 1, 2};
    private static final byte[] REPLY = {0, 3, 64, 3, 4};

    private static final class Session implements AutoCloseable {
        final LocalTunnelEngine relay;
        final Socket client;
        final Socket gateway;
        final OutputStream wire;
        final DataInputStream reader;
        final LinkedBlockingQueue<VortexLogManager.ErrorCode> errors = new LinkedBlockingQueue<>();

        Session() throws Exception {
            var loopback = InetAddress.getByName("127.0.0.1");
            try (var listener = new ServerSocket(0, 1, loopback)) {
                listener.setSoTimeout(5000);
                var options = new VortexTunnelSettings();
                options.usePayload = options.useProxy = true;
                options.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
                options.customPayload = GET + "\r\n";
                relay = new LocalTunnelEngine(null, options, "vpn.test", 1194, "openvpn", "", "/");
                relay.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                    @Override public void onHandshakeFailure(VortexLogManager.ErrorCode code, String message) {
                        errors.add(code);
                    }
                });
                client = new Socket(loopback, relay.start());
                gateway = listener.accept();
                client.setSoTimeout(5000);
                gateway.setSoTimeout(5000);
                reader = new DataInputStream(client.getInputStream());
                wire = gateway.getOutputStream();
                assertEquals(options.customPayload, LocalTunnelEngine.readSingleHttpHeader(gateway.getInputStream()));
            }
        }

        void initialUpgrade() throws Exception {
            wire.write((SWITCH + "\r\n").getBytes(StandardCharsets.US_ASCII));
            // Some listeners do not send the next header until the client starts OpenVPN.
            client.getOutputStream().write(RESET);
            byte[] upstream = new byte[RESET.length];
            new DataInputStream(gateway.getInputStream()).readFully(upstream);
            assertArrayEquals(RESET, upstream);
        }

        void expectPacket(byte[] expected) throws Exception {
            byte[] actual = new byte[expected.length];
            reader.readFully(actual);
            assertArrayEquals(expected, actual);
            assertTrue(errors.isEmpty());
            assertFalse(relay.isKeyExchangeVerified());
            assertFalse(relay.isTunnelVerified());
        }

        @Override public void close() throws IOException {
            try (client; gateway) { relay.stop(); }
        }
    }

    @Test public void delayedSecondUpgradeDoesNotLeakIntoOpenVpn() throws Exception {
        try (Session session = new Session()) {
            session.initialUpgrade();
            session.wire.write((SWITCH + "\r\n").getBytes(StandardCharsets.US_ASCII));
            session.wire.write(REPLY);
            session.expectPacket(REPLY);
            assertEquals(REPLY.length, session.relay.getTotalBytesDownlink());
            assertEquals(RESET.length, session.relay.getTotalBytesUplink());
        }
    }

    @Test public void stopDuringPartialReplyDoesNotReportAnErrorOrStartAnotherDial() throws Exception {
        try (Session session = new Session()) {
            session.initialUpgrade();
            session.wire.write("HTTP/1.".getBytes(StandardCharsets.US_ASCII));
            session.relay.stop();
            assertEquals(-1, session.reader.read());
            assertNull(session.relay.getOpenVpnHandoffFailure());
            assertTrue(session.errors.isEmpty());
            assertEquals(0, session.relay.getTotalBytesDownlink());
        }
    }

    @Test public void replyTimeoutIsBoundedAndAppliesOnlyToTheUnfinishedHeader() throws Exception {
        try (var socket = new Socket()) {
            socket.setSoTimeout(7300);
            var wire = new java.io.InputStream() {
                boolean first = true;
                @Override public int read() { throw new AssertionError(); }
                @Override public int read(byte[] b, int offset, int len) throws IOException {
                    if (first) {
                        first = false;
                        b[offset] = 'H';
                        return 1;
                    }
                    assertTrue(socket.getSoTimeout() > 0 && socket.getSoTimeout() <= 1000);
                    throw new java.net.SocketTimeoutException();
                }
            };
            assertThrows(OpenVpnHandoff.Failure.class,
                    () -> OpenVpnHandoff.readFirst(wire, socket, new byte[128], 101, 1000));
            assertEquals(7300, socket.getSoTimeout());
        }
    }

    @Test public void coalescedConnectReplyEndsBeforeFirstBinaryPacket() throws Exception {
        try (Session session = new Session()) {
            var all = new java.io.ByteArrayOutputStream();
            all.write((SWITCH + "\r\nHTTP/1.0 200 Connection established\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            all.write(REPLY);
            session.wire.write(all.toByteArray());
            session.expectPacket(REPLY);
            assertEquals(REPLY.length, session.relay.getTotalBytesDownlink());
        }
    }

    @Test public void secondHttpRefusalAbortsBeforeTimeoutAndNeverLeaksThePage() throws Exception {
        try (Session session = new Session()) {
            session.initialUpgrade();
            session.wire.write(("HTTP/1.1 403 untrusted\r\nX-Note: private\r\n"
                    + "Content-Type: text/html\r\nContent-Length: 4\r\n\r\npage")
                    .getBytes(StandardCharsets.US_ASCII));
            assertEquals(VortexLogManager.ErrorCode.PAYLOAD_HTTP_FORBIDDEN,
                    session.errors.poll(3, TimeUnit.SECONDS));
            assertEquals(-1, session.reader.read());
            assertEquals(0, session.relay.getTotalBytesDownlink());
            String reason = session.relay.onOpenVpnStartupFailure();
            assertTrue(reason.contains("HTTP 403"));
            assertFalse(reason.contains("private") || reason.contains("untrusted"));
        }
    }

    private static byte[] readHandoff(String input, int chunk) throws Exception {
        var wire = new ByteArrayInputStream(input.getBytes(StandardCharsets.ISO_8859_1)) {
            @Override public int available() { return 0; }
            @Override public synchronized int read(byte[] out, int start, int count) {
                return super.read(out, start, Math.min(chunk, count));
            }
        };
        try (var socket = new Socket()) {
            socket.setSoTimeout(7300);
            byte[] data = new byte[LocalTunnelEngine.RELAY_BUFFER_SIZE];
            try {
                int n = OpenVpnHandoff.readFirst(wire, socket, data, 101, 2000);
                var accepted = new java.io.ByteArrayOutputStream();
                if (n > 0) accepted.write(data, 0, n);
                wire.transferTo(accepted);
                return accepted.toByteArray();
            } finally {
                assertEquals(7300, socket.getSoTimeout());
            }
        }
    }

    @Test public void arbitraryReadBoundariesPreserveBinaryAndNeverSearchInsideIt() throws Exception {
        String packet = "\000\022\100HTTP/1.1 403\r\n\r\n\377";
        String input = "HTTP/1.1 103 Early Hints\r\n\r\n" + SWITCH + "\r\n" + packet;
        for (int chunk = 1; chunk <= input.length(); chunk++) {
            assertArrayEquals(packet.getBytes(StandardCharsets.ISO_8859_1), readHandoff(input, chunk));
        }
        for (String binary : List.of(packet, "H\000", "HTT\377", "HTTP\000", "\000\001\100")) {
            assertArrayEquals(binary.getBytes(StandardCharsets.ISO_8859_1), readHandoff(binary, 1));
        }
    }

    @Test public void laterRejectionAlwaysWinsWithoutForwardingHttpOrBinary() throws Exception {
        for (int code : List.of(301, 400, 401, 403, 407, 429, 502, 503)) {
            String wire = SWITCH + "\r\nHTTP/1.1 " + code + " text\r\nRetry-After: 6\r\n\r\n"
                    + SWITCH + "\r\n\000\003\100\001\002";
            var failure = assertThrows(OpenVpnHandoff.Failure.class, () -> readHandoff(wire, 1));
            assertEquals(code, failure.httpStatusCode);
            assertFalse(failure.getMessage().contains("text"));
            assertEquals(code == 503 || code == 429 ? 6000L : 0L, failure.retryAfterMs);
            assertEquals(code == 403 ? VortexLogManager.ErrorCode.PAYLOAD_HTTP_FORBIDDEN
                    : LocalTunnelEngine.rejectedStageCode(code), failure.errorCode);
        }
    }

    @Test public void additionalHeadersCannotChangeFramingOrImplyAuthentication() {
        String ok = "HTTP/1.1 200 Connection established\r\n";
        for (String reply : List.of("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n",
                "HTTP/1.1 204 No Content\r\n", "HTTP/1.1 100 Continue\r\n",
                SWITCH + ACCEPT, SWITCH + "Sec-WebSocket-Protocol: other\r\n",
                SWITCH + "Connection: close\r\n", SWITCH + "Upgrade: other\r\n",
                SWITCH + "Content-Length: 4\r\n", SWITCH + "Transfer-Encoding: chunked\r\n",
                ok + "Content-Type: application/json\r\n", ok + "Location: /redirect\r\n",
                ok + "Proxy-Authenticate: Basic\r\n", ok + "Proxy-Connection: close\r\n",
                ok + "Content-Length: 0\r\nContent-Length: 0\r\n", "HTTP/1.1 2000 OK\r\n")) {
            assertThrows(OpenVpnHandoff.Failure.class,
                    () -> readHandoff(reply + "\r\n\000\003\100\001\002", 2));
        }
    }

    @Test public void boundedHeaderParsingFailsOnTruncationOrExcessiveResponses() {
        for (String reply : List.of("HTTP/1.1 101", SWITCH, SWITCH + "\r\n",
                (SWITCH + "\r\n").repeat(5) + "\000", SWITCH + "X-Pad: " + "x".repeat(16500) + "\r\n\r\n\000")) {
            assertThrows(OpenVpnHandoff.Failure.class, () -> readHandoff(reply, 256));
        }
    }

    @Test public void evenOneByteAtATimeAnHtmlPageIsNeverNativeTraffic() throws Exception {
        for (String page : List.of("<html>error", "<!DOCTYPE html>", "<HEAD>", "<script>", "<body>")) {
            assertThrows(OpenVpnHandoff.Failure.class, () -> readHandoff(page, 1));
            assertThrows(OpenVpnHandoff.Failure.class, () -> readHandoff(SWITCH + "\r\n" + page, 1));
        }
        assertArrayEquals(new byte[]{'<', 0, 64}, readHandoff("<\000\100", 1));
    }

    @Test public void resumingNativeTrafficRestoresOriginalTimeoutBeforeBlocking() throws Exception {
        byte[] response = (SWITCH + "\r\n").getBytes(StandardCharsets.US_ASCII);
        try (var socket = new Socket()) {
            socket.setSoTimeout(7300);
            var wire = new ByteArrayInputStream(response) {
                @Override public int available() { return 0; }
                @Override public synchronized int read(byte[] b, int off, int len) {
                    if (pos == response.length) {
                        try {
                            assertEquals(7300, socket.getSoTimeout());
                        } catch (IOException e) {
                            throw new AssertionError(e);
                        }
                        System.arraycopy(REPLY, 0, b, off, REPLY.length);
                        return REPLY.length;
                    }
                    return super.read(b, off, 1);
                }
            };
            byte[] data = new byte[256];
            assertEquals(REPLY.length, OpenVpnHandoff.readFirst(wire, socket, data, 101, 1000));
            assertArrayEquals(REPLY, java.util.Arrays.copyOf(data, REPLY.length));
        }
    }

    @Test public void proxyErrorBeforeClientHelloCannotBeDiscardedWithThePushbackStream() throws Exception {
        var vt = new VortexTunnelSettings();
        vt.usePayload = vt.useTls = true;
        vt.customPayload = "CONNECT vpn.test:1194 HTTP/1.1\r\nHost: vpn.test\r\n\r\n";
        var relay = new LocalTunnelEngine(null, vt, "vpn.test", 1194, "openvpn", "", "/");
        var request = new LocalTunnelEngine.FormattedPayloadResult(vt.customPayload, 1,
                LocalTunnelEngine.PayloadFinalKind.HTTP_CONNECT, null);
        var exchange = LocalTunnelEngine.class.getDeclaredMethod("exchangeBeforeTls",
                Socket.class, LocalTunnelEngine.FormattedPayloadResult.class, boolean.class);
        exchange.setAccessible(true);
        try (var socket = new Socket() {
            @Override public java.io.InputStream getInputStream() {
                return new ByteArrayInputStream(("HTTP/1.1 200 Connection established\r\n\r\n"
                        + "HTTP/1.1 403 Forbidden\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            }
            @Override public OutputStream getOutputStream() { return new java.io.ByteArrayOutputStream(); }
        }) {
            var thrown = assertThrows(java.lang.reflect.InvocationTargetException.class,
                    () -> exchange.invoke(relay, socket, request, false));
            assertTrue(thrown.getCause() instanceof LocalTunnelEngine.TunnelException);
        } finally {
            relay.stop();
        }
    }

    @Test public void truncatedRefusalKeepsItsStatusAndNeverFallsThroughAsNative() {
        var failure = assertThrows(OpenVpnHandoff.Failure.class,
                () -> readHandoff("HTTP/1.1 407 Proxy Authentication Required\r\nX-Note: private", 1));
        assertEquals(VortexLogManager.ErrorCode.PROXY_AUTH_REQUIRED, failure.errorCode);
        assertEquals(407, failure.httpStatusCode);
        assertFalse(failure.getMessage().contains("private"));
    }

    @Test public void statusAndRetryHintSurviveAProxyCloseWithoutReplayingUplink() throws Exception {
        try (Session session = new Session()) {
            session.initialUpgrade();
            session.wire.write(("HTTP/1.1 503 Busy\r\nRetry-After: 13\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            session.gateway.shutdownOutput();
            assertEquals(VortexLogManager.ErrorCode.SERVER_ERROR, session.errors.poll(3, TimeUnit.SECONDS));
            assertEquals(13_000L, session.relay.getPayloadRetryAfterMs());
            assertEquals(0, session.relay.getTotalBytesDownlink());
            assertEquals(-1, session.gateway.getInputStream().read());
            assertEquals(RESET.length, session.relay.getTotalBytesUplink());
        }
    }

    @Test public void laterPacketsAreAlwaysForwardedVerbatim() throws Exception {
        try (Session session = new Session()) {
            session.initialUpgrade();
            session.wire.write(REPLY);
            session.expectPacket(REPLY);
            byte[] next = "HTTP/1.1 403 sample inside binary\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            session.wire.write(next);
            session.expectPacket(next);
            assertNull(session.relay.getOpenVpnHandoffFailure());
        }
    }

    private LocalTunnelEngine.HandshakeResult exchange(String payload, String responses) throws Exception {
        input = new PushbackInputStream(new ByteArrayInputStream(responses.getBytes(StandardCharsets.ISO_8859_1)), 65536);
        return OpenVpnPayload.exchange(payload, input, writes::add, delays::incrementAndGet, false);
    }

    @Test public void rawHandoffStopsBeforeSuffixAndPreservesCoalescedBinary() throws Exception {
        String packet = "\000\016\100\000\001\002\003\004\005\006\007\010\011\012\013\014";
        var result = exchange(GET + "\r\n[delay]HTTP/1.1\r\n\r\n", SWITCH + "\r\n" + packet);
        assertEquals(1, result.requestNumber);
        assertFalse(result.isWebSocketFramed);
        assertEquals(List.of(GET + "\r\n"), writes);
        assertEquals(0, delays.get());
        assertArrayEquals(packet.getBytes(StandardCharsets.ISO_8859_1), input.readAllBytes());
    }

    @Test public void splitWritesAndDelayedStagesRespectTheResponseBoundary() throws Exception {
        String first = "GET /status HTTP/1.1\r\nHost: outer.test\r\n\r\n";
        var result = exchange(first.replace("Host", "Ho[split]st") + "[delay]" + GET + "\r\n",
                "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "2\r\nOK\r\n0\r\n\r\n" + SWITCH + "\r\n");
        assertEquals(first + GET + "\r\n", String.join("", writes));
        assertEquals(3, writes.size());
        assertEquals(1, delays.get());
        assertEquals(2, result.requestNumber);
    }

    @Test public void framesRequireTheAcceptForTheRequestActuallySent() throws Exception {
        assertTrue(exchange(CLIENT + GET + "\r\n", SWITCH + ACCEPT + "\r\n").isWebSocketFramed);
        assertEquals(List.of(CLIENT), writes);
        assertThrows(IOException.class, () -> exchange(GET + "\r\n" + CLIENT, SWITCH + ACCEPT + "\r\n"));
        assertThrows(IOException.class, () -> exchange(CLIENT, SWITCH + ACCEPT + ACCEPT + "\r\n"));
        assertThrows(IOException.class, () -> exchange(CLIENT,
                SWITCH + "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n"));
        assertThrows(IOException.class, () -> exchange(CLIENT,
                SWITCH + "Sec-WebSocket-Extensions: permessage-deflate\r\n" + ACCEPT + "\r\n"));
    }

    @Test public void missingAcceptDoesNotDowngradeAnExplicitWebSocket() {
        assertThrows(IOException.class, () -> exchange(CLIENT, SWITCH + "\r\n"));
    }

    @Test public void plainSuccessCannotAnswerAnExplicitWebSocket() {
        assertThrows(IOException.class, () -> exchange(CLIENT, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    }

    @Test public void emptyJsonResourceCannotStartOpenVpn() {
        assertThrows(IOException.class, () -> exchange(GET + "\r\n",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n"));
    }

    @Test public void challengeIsNotATunnelEvenWithAnUpgradeCode() {
        assertThrows(IOException.class, () -> exchange(GET + "\r\n", SWITCH + "Proxy-Authenticate: Basic\r\n\r\n"));
    }

    @Test public void connectConsumesOnlyTheFinalHeadersAndRejectsResourceResponses() throws Exception {
        var wire = new ByteArrayInputStream(("HTTP/1.1 100 Continue\r\n\r\n"
                + "HTTP/1.0 200 Connection established\r\n\r\n\000\016\100").getBytes(StandardCharsets.US_ASCII));
        assertEquals(200, OpenVpnPayload.readConnectResponse(wire).finalStatusCode);
        assertEquals(3, wire.available());
        for (String line : List.of("204 No Content", "206 Partial Content", "407 Proxy Authentication Required",
                "200 OK\r\nContent-Length: 1", "200 OK\r\nContent-Type: text/html", "101 Upgrade")) {
            assertThrows(IOException.class, () -> OpenVpnPayload.readConnectResponse(new ByteArrayInputStream(
                    ("HTTP/1.1 " + line + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII))));
        }
    }

    @Test public void unverifiedUpgradeDoesNotPinSilentAddressForReconnect() throws Exception {
        InetAddress one = InetAddress.getByName("127.0.0.1");
        InetAddress two = InetAddress.getByName("127.0.0.2");
        String host = "relay-only.test";
        SocketProtect resolver = new SocketProtect() {
            @Override public void protectFd(int fd) {}
            @Override public void protectSocket(Socket socket) {}
            @Override public InetAddress[] resolveOnUnderlyingNetwork(String name) {
                assertEquals(host, name);
                return new InetAddress[]{one, two};
            }
        };
        LocalTunnelEngine.invalidateHostCache(host);
        try (ServerSocket listener = new ServerSocket(0, 1, one)) {
            listener.setSoTimeout(5000);
            var vt = new VortexTunnelSettings();
            vt.usePayload = vt.useProxy = true;
            vt.remoteProxy = host + ":" + listener.getLocalPort();
            vt.customPayload = GET + "\r\n";
            var relay = new LocalTunnelEngine(resolver, vt, "vpn.test", 1194, "openvpn", "", "/");
            try (Socket client = new Socket(one, relay.start()); Socket peer = listener.accept()) {
                peer.setSoTimeout(5000);
                assertEquals(vt.customPayload, LocalTunnelEngine.readSingleHttpHeader(peer.getInputStream()));
                peer.getOutputStream().write((SWITCH + "\r\n").getBytes(StandardCharsets.US_ASCII));
                client.getOutputStream().write(0);
                assertEquals(0, peer.getInputStream().read());
                assertFalse(relay.isTunnelVerified());
                assertNotNull(relay.onOpenVpnStartupFailure());
                assertEquals(two, LocalTunnelEngine.resolveHostAddress(host, resolver));
            } finally {
                relay.stop();
            }
        } finally {
            LocalTunnelEngine.invalidateHostCache(host);
        }
    }

    @Test public void denialOrIncompleteResponseNeverHandsOffOrSendsNextRequest() {
        for (String response : List.of("301 Moved\r\nLocation: /", "401 Unauthorized", "403 Forbidden",
                "407 Proxy Authentication Required", "429 Too Many Requests", "502 Error",
                "200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked",
                "200 OK\r\nContent-Type: text/html\r\nContent-Length: 0",
                "101 Upgrade\r\nContent-Length: 5", "101 Upgrade\r\nConnection: close")) {
            writes.clear();
            assertThrows(IOException.class, () -> exchange(GET + "\r\n" + CLIENT,
                    "HTTP/1.1 " + response + "\r\n\r\n" + SWITCH + "\r\n"));
            assertEquals(List.of(GET + "\r\n"), writes);
        }
        assertThrows(IOException.class, () -> exchange(CLIENT, "HTTP/1.1 101 Upgrade\r\n"));
        assertThrows(IOException.class, () -> exchange(CLIENT, "HTTP/1.1 100 Continue\r\n\r\n".repeat(10)));
    }

    @Test public void connectAndServerAliasesDoNotChangeTheSavedTemplate() throws Exception {
        var vt = new VortexTunnelSettings();
        vt.usePayload = true;
        String template = "CONNECT [OpenVPN] [protocol]\\r\\nHost: [vpn_host]:[OpenVPN_port][crlf*2]";
        vt.customPayload = template;
        var relay = new LocalTunnelEngine(null, vt, "vpn.test", 1194, "openvpn", "", "/");
        String request = relay.formatPayload(template, "vpn.test", 1194, "", null);
        assertEquals("CONNECT vpn.test:1194 HTTP/1.1\r\nHost: vpn.test:1194\r\n\r\n", request);
        var result = exchange(request, "HTTP/1.1 200 Connection established\r\n\r\n");
        assertEquals(200, result.finalStatusCode);
        assertFalse(result.isWebSocketFramed);
        assertEquals(template, vt.customPayload);
        assertEquals(443, LocalTunnelEngine.parseRemoteProxy("https://proxy.test").port);
        assertEquals(80, LocalTunnelEngine.parseRemoteProxy("http://proxy.test").port);
    }
}
