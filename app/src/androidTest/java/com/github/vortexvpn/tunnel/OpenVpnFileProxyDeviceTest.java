package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import android.os.Build;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.DataInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;

/** Verify the Android TLS provider and byte handoff independently of the native OpenVPN tests. */
@RunWith(AndroidJUnit4.class)
public class OpenVpnFileProxyDeviceTest {
    private enum Reply { SINGLE, COALESCED, AFTER_RESET, REFUSED }

    @Test public void openVpnFileProxyTlsUpgradePreservesFirstPacket() throws Exception {
        verifyHandoff(true, Reply.SINGLE);
    }

    @Test public void openVpnFileProxyPlainUpgradePreservesFirstPacket() throws Exception {
        verifyHandoff(false, Reply.SINGLE);
    }

    @Test public void openVpnCoalescedUpgradesPreserveFirstPacket() throws Exception {
        verifyHandoff(false, Reply.COALESCED);
    }

    @Test public void openVpnDelayedReplyInsideTlsPreservesFirstPacket() throws Exception {
        verifyHandoff(true, Reply.AFTER_RESET);
    }

    @Test public void openVpnForbiddenAfterUpgradeStopsBeforeBody() throws Exception {
        verifyHandoff(true, Reply.REFUSED);
    }

    private static void verifyHandoff(boolean encrypted, Reply reply) throws Exception {
        assertEquals(35, Build.VERSION.SDK_INT);
        var local = InetAddress.getByName("127.0.0.1");
        var tls = encrypted ? PayloadListenerTest.loopbackContext() : null;
        try (var listener = encrypted ? tls.getServerSocketFactory().createServerSocket(0, 1, local)
                : new ServerSocket(0, 1, local)) {
            listener.setSoTimeout(10000);
            String endpoint = "127.0.0.1 " + listener.getLocalPort();
            var parsed = OvpnParser.parse("client\ndev tun\nproto tcp\nremote " + endpoint
                    + "\nhttp-proxy " + endpoint + "\n<ca>fixture</ca>\n<cert>fixture</cert>\n<key>fixture</key>\n");
            var outbound = new Outbound<OpenVpnSettings>();
            outbound.protocol = "openvpn";
            outbound.settings = new OpenVpnSettings();
            OvpnParser.applyToSettings(parsed, outbound.settings);
            var profile = OpenVpnProfile.prepare(outbound.settings);
            var options = parsed.importedTunnel();
            assertTrue(options.isProxyActive());
            assertFalse(options.allowInsecure);
            options.useTls = encrypted;
            options.usePayload = true;
            if (encrypted) options.sni = "outer.test";
            String path = encrypted || reply != Reply.SINGLE ? "/tunnel" : "/openvpn-test-stream";
            options.customPayload = "GET " + path + " HTTP/1.1[crlf]Host: outer.test[crlf]"
                    + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
            outbound.vortexTunnel = profile.resolveTunnel(options);
            var plan = LocalTunnelEngine.buildLayerPlan("openvpn", "openvpn", "none", outbound.vortexTunnel);
            var relay = new LocalTunnelEngine(null, VortexVpnService.prepareEffectiveTunnelSettings(outbound, plan),
                    profile.host, profile.port, "openvpn", "", "/");
            var failures = new ArrayBlockingQueue<ErrorCode>(1);
            relay.setEventListener(new LocalTunnelEngine.TunnelEventListener() {
                @Override public void onHandshakeFailure(ErrorCode reason, String message) {
                    failures.offer(reason);
                }
            });
            if (encrypted) relay.setCustomSslSocketFactory(tls.getSocketFactory(), false);
            try (var client = new Socket(local, relay.start()); var peer = listener.accept()) {
                client.setSoTimeout(10000);
                peer.setSoTimeout(10000);
                byte[] up = {0, 3, 56, 1, 2};
                byte[] down = {0, 3, 64, 3, 4};
                client.getOutputStream().write(up);
                if (encrypted) {
                    var secured = (SSLSocket) peer;
                    var parameters = secured.getSSLParameters();
                    parameters.setApplicationProtocols(new String[]{"h2", "http/1.1"});
                    secured.setSSLParameters(parameters);
                    secured.startHandshake();
                    assertEquals("http/1.1", secured.getApplicationProtocol());
                }
                String header = LocalTunnelEngine.readSingleHttpHeader(peer.getInputStream());
                assertEquals("GET " + path + " HTTP/1.1\r\nHost: outer.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        header);
                assertEquals(encrypted || reply != Reply.SINGLE ? 83 : 96, header.length());
                String response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                var out = peer.getOutputStream();
                if (reply == Reply.AFTER_RESET || reply == Reply.REFUSED) {
                    out.write(response.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } else {
                    writeWithPacket(peer, reply == Reply.COALESCED ? response + response : response, down);
                }
                byte[] received = new byte[up.length];
                new DataInputStream(peer.getInputStream()).readFully(received);
                assertArrayEquals(up, received);
                if (reply == Reply.REFUSED) {
                    out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nDenied".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    assertEquals(ErrorCode.PAYLOAD_HTTP_FORBIDDEN, failures.poll(4, TimeUnit.SECONDS));
                    assertTrue(relay.onOpenVpnStartupFailure().contains("HTTP 403"));
                    assertEquals(0, relay.getTotalBytesDownlink());
                    assertFalse(relay.isTunnelVerified());
                    try {
                        assertEquals(-1, client.getInputStream().read());
                    } catch (SocketException reset) {
                        // Android may reset the closed local socket instead of reporting EOF.
                    }
                    return;
                }
                if (reply == Reply.AFTER_RESET) {
                    out.write(new byte[]{'H', 'T'});
                    out.flush();
                    writeWithPacket(peer, "TP/1.1 200 Connection established\r\n\r\n", down);
                }
                new DataInputStream(client.getInputStream()).readFully(received);
                assertArrayEquals(down, received);
                assertEquals(down.length, relay.getTotalBytesDownlink());
                assertTrue(failures.isEmpty());
                assertFalse(relay.isTunnelVerified());
                assertFalse(relay.isKeyExchangeVerified());
            } finally {
                relay.stop();
            }
        }
    }

    private static void writeWithPacket(Socket peer, String header, byte[] packet) throws Exception {
        var bytes = new java.io.ByteArrayOutputStream();
        bytes.write(header.getBytes(StandardCharsets.US_ASCII));
        bytes.write(packet);
        peer.getOutputStream().write(bytes.toByteArray());
        peer.getOutputStream().flush();
    }
}
