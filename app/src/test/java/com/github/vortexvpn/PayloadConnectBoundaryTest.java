package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** The proxy must finish CONNECT without verifying, framing, or draining Xray's stream. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class PayloadConnectBoundaryTest {
    private static final String[] TRANSPORTS = {"ws", "httpupgrade", "xhttp"};
    private static final String ESTABLISHED = "HTTP/1.1 200 Connection Established\r\n\r\n";

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    private static VortexTunnelSettings fixture(String proxy) {
        VortexTunnelSettings settings = new VortexTunnelSettings();
        settings.usePayload = true;
        settings.proxyEnabled = true;
        settings.remoteProxy = proxy;
        settings.allowInsecure = false;
        settings.customPayload = "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]";
        return settings;
    }

    @Test
    public void connectConsumesOnlyProxyResponseAndKeepsNativeTransport() throws Exception {
        for (String transport : TRANSPORTS) {
            for (String security : new String[]{"none", "tls"}) {
                VortexTunnelSettings settings = fixture("127.0.0.1:8080");
                LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                        "vless", transport, security, settings);
                assertEquals(LocalTunnelEngine.PayloadFinalKind.HTTP_CONNECT, plan.payloadKind);
                assertFalse(plan.engineOwnsWebSocket || plan.engineOwnsHttpUpgrade || plan.engineOwnsTls);
                assertEquals(transport, plan.effectiveXrayNetwork);
                assertEquals(security, plan.effectiveXraySecurity);
                LocalTunnelEngine engine = new LocalTunnelEngine(null, settings, "127.0.0.1",
                        443, transport, "origin.test", "/inner");
                engine.setLayerPlan(plan);
                LocalTunnelEngine.FormattedPayloadResult request = engine.buildFormattedPayload(
                        settings.customPayload, "127.0.0.1", 443, "", null, plan.payloadKind);
                assertEquals(1, request.expectedResponses);
                String untouched = "tls".equals(security) ? "\026\003\003\000\001\002"
                        : "xhttp".equals(transport) ? "HTTP/1.1 200 OK\r\n\r\nDATA"
                        : "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nDATA";
                byte[] source = ascii("HTTP/1.1 103 Early Hints\r\n\r\n" + ESTABLISHED + untouched);
                try (PushbackInputStream in = new PushbackInputStream(new ByteArrayInputStream(source), 65536)) {
                    LocalTunnelEngine.HandshakeResult result = engine.consumeHttpHandshakeResponses(in, request, false);
                    assertEquals(200, result.finalStatusCode);
                    assertFalse(result.isWebSocketFramed);
                    assertFalse(engine.isTunnelVerified());
                    assertArrayEquals(ascii(untouched), in.readAllBytes());
                }
            }
        }
    }

    @Test
    public void connectRejectsWrongStatusWithoutFallingThroughToInnerLayer() throws Exception {
        for (String transport : TRANSPORTS) {
            VortexTunnelSettings settings = fixture("127.0.0.1:8080");
            LocalTunnelEngine engine = new LocalTunnelEngine(null, settings, "127.0.0.1",
                    443, transport, "origin.test", "/inner");
            LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                    "vless", transport, "none", settings);
            engine.setLayerPlan(plan);
            LocalTunnelEngine.FormattedPayloadResult request = engine.buildFormattedPayload(
                    settings.customPayload, "127.0.0.1", 443, "", null, plan.payloadKind);
            for (int status : new int[]{101, 302, 401, 403, 404, 407, 429, 500, 503}) {
                byte[] source = ascii("HTTP/1.1 " + status + " Rejected\r\n\r\n" + ESTABLISHED);
                try (PushbackInputStream in = new PushbackInputStream(new ByteArrayInputStream(source), 65536)) {
                    engine.consumeHttpHandshakeResponses(in, request, false);
                    fail(transport + " outer CONNECT accepted " + status);
                } catch (LocalTunnelEngine.TunnelException rejected) {
                    assertEquals(status, rejected.httpStatusCode);
                    if (status == 401 || status == 407) assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, rejected.errorCode);
                }
                assertFalse(engine.isTunnelVerified());
            }
        }
    }

    private static void handleProxy(ServerSocket listener, boolean refuse) throws IOException {
        try (Socket conn = listener.accept()) {
            conn.setSoTimeout(5000);
            InputStream in = conn.getInputStream();
            StringBuilder header = new StringBuilder();
            while (header.length() < 4096) {
                int b = in.read();
                if (b < 0) fail("truncated proxy request");
                header.append((char) b);
                if (b == '\n' && header.toString().endsWith("\r\n\r\n")) break;
            }
            assertTrue(header.toString().startsWith("CONNECT 127.0.0.1:443 HTTP/1.1\r\n"));
            assertTrue(header.toString().endsWith("\r\n\r\n"));
            if (refuse) {
                conn.getOutputStream().write(ascii("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"));
                assertEquals("client data forwarded before proxy approval", -1, in.read());
            } else {
                conn.getOutputStream().write(ascii(ESTABLISHED));
                byte[] bytes = new byte[4];
                new DataInputStream(in).readFully(bytes);
                assertArrayEquals(ascii("PING"), bytes);
                conn.getOutputStream().write(ascii("PONG"));
            }
        }
    }

    private static void exerciseAddresses(String transport, boolean refuse) throws Exception {
        InetAddress healthy = InetAddress.getByName("127.0.0.1");
        InetAddress unavailable = InetAddress.getByName("127.0.0.2");
        String hostname = "fixture-" + UUID.randomUUID() + ".test";
        AtomicInteger sockets = new AtomicInteger();
        SocketProtect network = new SocketProtect() {
            @Override public void protectFd(int fd) {}
            @Override public void protectSocket(Socket socket) { sockets.incrementAndGet(); }
            @Override public InetAddress[] resolveOnUnderlyingNetwork(String host) {
                assertEquals(hostname, host);
                return refuse ? new InetAddress[]{healthy, unavailable} : new InetAddress[]{unavailable, healthy};
            }
        };
        try (ServerSocket listener = new ServerSocket(0, 4, healthy); Socket notListening = new Socket()) {
            listener.setSoTimeout(5000);
            // Reserve the first loopback address without accepting any connection.
            notListening.bind(new InetSocketAddress(unavailable, listener.getLocalPort()));
            VortexTunnelSettings settings = fixture(hostname + ":" + listener.getLocalPort());
            LocalTunnelEngine engine = new LocalTunnelEngine(network, settings, "127.0.0.1",
                    443, transport, "origin.test", "/inner");
            engine.setLayerPlan(LocalTunnelEngine.buildLayerPlan("vless", transport, "none", settings));
            ExecutorService pool = Executors.newSingleThreadExecutor();
            Future<Void> server = pool.submit(() -> { handleProxy(listener, refuse); return null; });
            try (Socket client = new Socket(healthy, engine.start())) {
                client.setSoTimeout(6000);
                client.getOutputStream().write(ascii("PING"));
                DataInputStream in = new DataInputStream(client.getInputStream());
                if (refuse) {
                    try {
                        assertEquals(-1, in.read());
                    } catch (java.net.SocketException closed) {
                        // Closing the rejected connection with unread client data can reset the socket.
                    }
                    assertEquals(ErrorCode.PROXY_AUTH_REQUIRED, engine.getStartupFailure());
                    assertEquals("no retry after proxy authentication failure", 1, sockets.get());
                } else {
                    byte[] bytes = new byte[4];
                    in.readFully(bytes);
                    assertArrayEquals(ascii("PONG"), bytes);
                    assertEquals("try both addresses exactly once", 2, sockets.get());
                }
                server.get(6, TimeUnit.SECONDS);
                assertFalse(engine.isTunnelVerified());
            } finally {
                engine.stop();
                listener.close();
                pool.shutdownNow();
                LocalTunnelEngine.invalidateHostCache(hostname);
            }
        }
    }

    @Test
    public void connectRetriesOnlyAfterSocketFailure() throws Exception {
        for (String transport : TRANSPORTS) exerciseAddresses(transport, false);
    }

    @Test
    public void neverReplayAfter407() throws Exception {
        for (String transport : TRANSPORTS) exerciseAddresses(transport, true);
    }
}
