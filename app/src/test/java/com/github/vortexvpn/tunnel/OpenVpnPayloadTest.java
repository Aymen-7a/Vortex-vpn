package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.SocketProtect;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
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
