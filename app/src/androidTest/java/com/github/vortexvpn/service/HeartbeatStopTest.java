package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import android.app.Service;
import android.content.Intent;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.github.vortexvpn.tunnel.HeartbeatChecks;
import com.github.vortexvpn.tunnel.PayloadListenerTest;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;

@RunWith(AndroidJUnit4.class)
public class HeartbeatStopTest {
    private static Field field(String name) throws Exception {
        Field f = VortexVpnService.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    @Test public void destroyDoesNotWaitForStalledWorker() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch interrupted = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread blocked = new Thread(() -> {
            started.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException stopped) {
                interrupted.countDown();
                try {
                    // Simulate native cleanup consuming the interrupt.
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {}
            }
        }, "VPN-TestStalledWorker");
        blocked.setDaemon(true);
        blocked.start();
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS));
            FutureTask<Void> destroy = new FutureTask<>(() -> {
                VortexVpnService service = new VortexVpnService();
                field("stateThread").set(service, blocked);
                long before = android.os.SystemClock.elapsedRealtime();
                service.onDestroy();
                assertTrue("onDestroy waited for the worker",
                        android.os.SystemClock.elapsedRealtime() - before < 1_000);
                assertTrue(field("destroyed").getBoolean(service));
                assertFalse(service.hasPendingReconnectAttempt());
                return null;
            });
            InstrumentationRegistry.getInstrumentation().runOnMainSync(destroy);
            destroy.get(5, TimeUnit.SECONDS);
            assertTrue(interrupted.await(2, TimeUnit.SECONDS));
            assertTrue(blocked.isAlive());
        } finally {
            release.countDown();
            blocked.join(2_000);
        }
        assertFalse(blocked.isAlive());
    }

    /** Exercise Android's real Conscrypt shutdown with the normal main-thread policy. */
    @Test public void stopOnMainRetiresReusableTlsHeartbeat() throws Exception {
        var ctx = PayloadListenerTest.loopbackContext();
        InetAddress local = InetAddress.getByName("127.0.0.1");
        try (var listener = ctx.getServerSocketFactory().createServerSocket(0, 1, local);
             var wire = new Socket(local, listener.getLocalPort());
             var tls = (SSLSocket) ctx.getSocketFactory().createSocket(wire, "outer.test", 443, true)) {
            var server = new FutureTask<Void>(() -> {
                try (var client = listener.accept()) {
                    client.setSoTimeout(8_000);
                    var reader = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII));
                    assertEquals("GET /generate_204 HTTP/1.1", reader.readLine());
                    String line;
                    do {
                        line = reader.readLine();
                        assertNotNull("client closed before HTTP headers", line);
                    } while (!line.isEmpty());
                    client.getOutputStream().write(("HTTP/1.1 204 No Content\r\n"
                            + "Connection: keep-alive\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    client.getOutputStream().flush();
                    try {
                        assertEquals(-1, reader.read());
                    } catch (java.net.SocketTimeoutException timeout) {
                        throw timeout;
                    } catch (java.io.IOException reset) {
                        // Closing the underlying transport may reset the TLS reader.
                    }
                }
                return null;
            });
            var thread = new Thread(server, "Heartbeat-TestPeer");
            thread.setDaemon(true);
            thread.start();
            tls.setSoTimeout(8_000);
            var params = tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            tls.setSSLParameters(params);
            tls.startHandshake();
            var checks = new HeartbeatChecks(Runnable::run, ignored -> fail());
            var route = new HeartbeatChannel(wire, tls, "outer.test", checks, android.os.SystemClock.elapsedRealtime());
            assertEquals(HeartbeatChannel.Response.REUSE, route.exchange("/generate_204"));

            var stop = new FutureTask<Void>(() -> {
                VortexVpnService service = new VortexVpnService();
                field("heartbeatChecks").set(service, checks);
                field("heartbeatRoute").set(service, route);
                Intent intent = new Intent(VortexVpnService.ACTION_STOP);
                assertEquals(Service.START_NOT_STICKY, service.onStartCommand(intent, 0, 1));
                assertNull(field("heartbeatRoute").get(service));
                assertFalse(checks.current());
                assertEquals(Service.START_NOT_STICKY, service.onStartCommand(intent, 0, 2));
                return null;
            });
            InstrumentationRegistry.getInstrumentation().runOnMainSync(stop);
            stop.get(5, TimeUnit.SECONDS);
            server.get(10, TimeUnit.SECONDS);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (!tls.isClosed() && System.nanoTime() < deadline) Thread.sleep(10);
            assertTrue(wire.isClosed());
            assertTrue(tls.isClosed());
        }
    }
}
