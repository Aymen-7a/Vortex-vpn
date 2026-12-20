package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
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
import java.nio.charset.StandardCharsets;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelVerificationTest {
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
