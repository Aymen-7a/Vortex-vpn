package com.github.vortexvpn.tunnel;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.Assert.*;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.DataInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;
import javax.net.ssl.SSLSocket;

/** Exercise request ordering and the first native packet through Android's socket providers. */
@RunWith(AndroidJUnit4.class)
public class PayloadSequenceDeviceTest {
    private enum Reply { CHUNKED, FIXED, FIRST, DIRECT }
    private static final String INITIAL = "GET / HTTP/1.1\r\nHost: inner.test\r\n\r\n";
    private static final String UPGRADE = "X-TEST / HTTP/1.1\r\nHost: inner.test\r\n"
            + "Upgrade: websocket\r\nConnection: Keep-Alive\r\nUpgrade: websocket\r\n\r\n";
    private static final String DIRECT = "GET   wss://inner.test HTTP/1.1\r\nHost: inner.test\r\n"
            + "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    private static final String SWITCH = "HTTP/1.1 101 Switching Protocols\r\n"
            + "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

    @Test public void openVpnChunkedResourceAndSamePathUpgrade() throws Exception {
        exchange(true, false, Reply.CHUNKED);
        exchange(true, true, Reply.CHUNKED);
    }

    @Test public void xrayChunkedResourceAndSamePathUpgrade() throws Exception {
        exchange(false, false, Reply.CHUNKED);
        exchange(false, true, Reply.CHUNKED);
    }

    @Test public void middleUpgradeLeavesUnusedRequestsUnsent() throws Exception {
        exchange(true, true, Reply.FIXED);
        exchange(false, true, Reply.FIXED);
    }

    @Test public void firstMultiPortReplyPreservesCoalescedNativeData() throws Exception {
        exchange(true, false, Reply.FIRST);
        exchange(false, true, Reply.FIRST);
    }

    @Test public void directUpgradeDoesNotConsumeTheNativeResponse() throws Exception {
        exchange(true, false, Reply.DIRECT);
        exchange(false, true, Reply.DIRECT);
    }

    private static void exchange(boolean openVpn, boolean tls, Reply reply) throws Exception {
        var host = InetAddress.getByName("127.0.0.1");
        var context = tls ? PayloadListenerTest.loopbackContext() : null;
        try (var listener = tls ? context.getServerSocketFactory().createServerSocket(0, 1, host)
                : new ServerSocket(0, 1, host)) {
            listener.setSoTimeout(10000);
            var settings = new VortexTunnelSettings();
            settings.usePayload = settings.useProxy = true;
            settings.remoteProxy = "127.0.0.1:" + listener.getLocalPort();
            settings.useTls = tls;
            settings.sni = "outer.test";
            settings.allowInsecure = false;
            String template = reply == Reply.DIRECT ? DIRECT : INITIAL + UPGRADE;
            if (reply == Reply.FIXED) template += "GET /unused HTTP/1.1\r\nHost: inner.test\r\n\r\n";
            settings.customPayload = template.replace("\r\n", "[crlf]");
            var relay = openVpn
                    ? new LocalTunnelEngine(null, settings, "inner.test", 8443, "openvpn", "", "/")
                    : new LocalTunnelEngine(null, settings, "inner.test", 8443, "grpc", "inner.test", "/",
                            V2RayPayload.create("inner.test", 8443, settings, settings.sni, false, 0, null));
            if (tls) relay.setCustomSslSocketFactory(context.getSocketFactory(), false);
            try (var client = new Socket(host, relay.start()); var peer = listener.accept()) {
                client.setSoTimeout(10000);
                peer.setSoTimeout(10000);
                if (peer instanceof SSLSocket secured) {
                    var parameters = secured.getSSLParameters();
                    parameters.setApplicationProtocols(new String[]{"h2", "http/1.1"});
                    secured.setSSLParameters(parameters);
                    secured.startHandshake();
                    assertEquals("http/1.1", secured.getApplicationProtocol());
                }
                byte[] up = openVpn ? new byte[]{0, 3, 56, 1, 2} : new byte[]{22, 3, 3, 0, 1, 1};
                client.getOutputStream().write(up);
                var input = peer.getInputStream();
                var out = peer.getOutputStream();
                assertEquals(reply == Reply.DIRECT ? DIRECT : INITIAL, LocalTunnelEngine.readSingleHttpHeader(input));
                if (reply == Reply.CHUNKED || reply == Reply.FIXED) {
                    if (reply == Reply.CHUNKED) {
                        send(out, "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\n"
                                + "Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n9");
                        send(out, "2\r\n<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
                                + "<center><h1>404 Not Found</h1></center>\r\n<hr><center>local</center>\r\n"
                                + "</body>\r\n</html>\r\n\r\n0\r");
                        send(out, "\n\r\n");
                    } else {
                        send(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
                    }
                    assertEquals(UPGRADE, LocalTunnelEngine.readSingleHttpHeader(input));
                }
                String handoff = SWITCH;
                if (reply == Reply.FIRST) {
                    send(out, "HTTP/1.1 101 Multi Port Proxy\r\nContent-Length: 0\r\n\r\nHT");
                    handoff = "TP/1.1 200 Connection Established\r\n\r\n";
                }
                byte[] down = openVpn ? new byte[]{0, 3, 64, 3, 4} : new byte[]{22, 3, 3, 0, 1, 2};
                byte[] header = handoff.getBytes(US_ASCII);
                byte[] burst = Arrays.copyOf(header, header.length + down.length);
                System.arraycopy(down, 0, burst, header.length, down.length);
                out.write(burst);
                out.flush();
                assertBytes(peer, up);
                assertBytes(client, down);
                assertFalse(relay.isTunnelVerified());
                assertFalse(relay.isKeyExchangeVerified());
            } finally {
                relay.stop();
            }
        }
    }

    private static void send(OutputStream out, String text) throws Exception {
        out.write(text.getBytes(US_ASCII));
        out.flush();
    }

    private static void assertBytes(Socket socket, byte[] expected) throws Exception {
        byte[] received = new byte[expected.length];
        new DataInputStream(socket.getInputStream()).readFully(received);
        assertArrayEquals(expected, received);
    }
}
