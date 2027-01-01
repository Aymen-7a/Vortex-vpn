package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import android.os.Build;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.DataInputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLSocket;

/** Verify the Android TLS provider and byte handoff independently of the native OpenVPN tests. */
@RunWith(AndroidJUnit4.class)
public class OpenVpnFileProxyDeviceTest {
    @Test public void openVpnFileProxyTlsUpgradePreservesFirstPacket() throws Exception {
        verifyHandoff(true);
    }

    @Test public void openVpnFileProxyPlainUpgradePreservesFirstPacket() throws Exception {
        verifyHandoff(false);
    }

    private static void verifyHandoff(boolean encrypted) throws Exception {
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
            String path = encrypted ? "/tunnel" : "/openvpn-test-stream";
            options.customPayload = "GET " + path + " HTTP/1.1[crlf]Host: outer.test[crlf]"
                    + "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
            outbound.vortexTunnel = profile.resolveTunnel(options);
            var plan = LocalTunnelEngine.buildLayerPlan("openvpn", "openvpn", "none", outbound.vortexTunnel);
            var relay = new LocalTunnelEngine(null, VortexVpnService.prepareEffectiveTunnelSettings(outbound, plan),
                    profile.host, profile.port, "openvpn", "", "/");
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
                assertEquals(encrypted ? 83 : 96, header.length());
                String response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                var bytes = new java.io.ByteArrayOutputStream();
                bytes.write(response.getBytes(StandardCharsets.US_ASCII));
                bytes.write(down);
                peer.getOutputStream().write(bytes.toByteArray());
                byte[] received = new byte[up.length];
                new DataInputStream(peer.getInputStream()).readFully(received);
                assertArrayEquals(up, received);
                new DataInputStream(client.getInputStream()).readFully(received);
                assertArrayEquals(down, received);
                assertFalse(relay.isTunnelVerified());
                assertFalse(relay.isKeyExchangeVerified());
            } finally {
                relay.stop();
            }
        }
    }
}
