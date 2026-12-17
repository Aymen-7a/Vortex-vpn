package com.github.vortexvpn;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import com.github.vortexvpn.service.ConnectionFailurePolicy;
import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.SshTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.SshSettings;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Optional cross-language checks. The host test executable never ships in the APK. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelInteropTest {
    private static class Peer implements AutoCloseable {
        private final Process process;
        private final BufferedReader input;
        final int port;
        final String key;

        Peer(String mode, String nonce) throws Exception {
            String executable = System.getenv("VORTEX_TEST_PEER");
            assumeTrue("Set VORTEX_TEST_PEER to a native/core host test binary", executable != null);
            ProcessBuilder builder = new ProcessBuilder(executable, "-test.timeout=60s",
                    mode.equals("ssh") ? "-test.run=^TestSSHPeer$" : "-test.run=^TestXrayTransportMatrix$");
            builder.environment().clear();
            builder.environment().put("VORTEX_TEST_MODE", mode);
            process = builder.redirectErrorStream(true).start();
            input = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII));
            if (nonce != null) send(nonce);
            String[] ready = until("READY ").split(" ");
            port = Integer.parseInt(ready[1]);
            key = ready.length > 2 ? ready[2] : "";
        }

        void send(String value) throws IOException {
            process.getOutputStream().write((value + "\n").getBytes(StandardCharsets.US_ASCII));
            process.getOutputStream().flush();
        }

        String until(String prefix) throws IOException {
            String line;
            while ((line = input.readLine()) != null) if (line.startsWith(prefix)) return line;
            throw new IOException("Local protocol peer exited without completing the exchange");
        }

        @Override public void close() {
            process.destroyForcibly();
            try { process.waitFor(3, TimeUnit.SECONDS); } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void sshEcho(SshTunnelEngine engine, int localPort) throws Exception {
        try (Socket client = new Socket("127.0.0.1", localPort)) {
            client.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();
            out.write(new byte[]{5, 1, 2});
            assertEquals(5, in.readUnsignedByte());
            assertEquals(2, in.readUnsignedByte());
            byte[] token = engine.getLocalToken().getBytes(StandardCharsets.US_ASCII);
            out.write(new byte[]{1, 1, 'v', (byte) token.length});
            out.write(token);
            assertEquals(1, in.readUnsignedByte());
            assertEquals(0, in.readUnsignedByte());
            out.write(new byte[]{5, 1, 0, 1, 127, 0, 0, 1, 4, 1});
            byte[] reply = new byte[10];
            in.readFully(reply);
            assertEquals(0, reply[1]);
            byte[] data = new byte[8192];
            new java.security.SecureRandom().nextBytes(data);
            out.write(data);
            client.shutdownOutput();
            byte[] echoed = new byte[data.length];
            in.readFully(echoed);
            assertArrayEquals(data, echoed);
        }
    }

    private static void verifySshAddressFailover(Peer peer, String nonce) throws Exception {
        for (int attempt = 0; attempt < 3; attempt++) {
            boolean offlineFirst = attempt == 0;
            String host = "ssh-failover-" + attempt + ".test";
            AtomicInteger sockets = new AtomicInteger();
            InetAddress healthy = InetAddress.getByName("127.0.0.1");
            InetAddress offline = InetAddress.getByName("127.0.0.2");
            SocketProtect network = new SocketProtect() {
                @Override public void protectFd(int fd) {}
                @Override public void protectSocket(Socket socket) { sockets.incrementAndGet(); }
                @Override public InetAddress[] resolveOnUnderlyingNetwork(String name) {
                    assertEquals(host, name);
                    return offlineFirst ? new InetAddress[]{offline, healthy} : new InetAddress[]{healthy, offline};
                }
            };
            SshSettings settings = new SshSettings();
            settings.hostPort = host + ":" + peer.port;
            settings.username = "fixture";
            settings.password = attempt == 1 ? nonce + "incorrect" : nonce;
            settings.hostKeySha256 = attempt == 2 ? "SHA256:" + "A".repeat(43) : peer.key;
            LocalTunnelEngine.invalidateHostCache(host);
            SshTunnelEngine engine = new SshTunnelEngine(network, settings, null, host, peer.port);
            try {
                int localPort = engine.start();
                assertEquals(offlineFirst, engine.waitForInitialHandshake(8000));
                if (offlineFirst) {
                    assertNull(engine.getStartupFailure());
                    assertEquals(2, sockets.get());
                    sshEcho(engine, localPort);
                    // The shared resolver's primary address must not be changed by SSH.
                    assertEquals(offline, LocalTunnelEngine.resolveHostAddress(host, network));
                } else {
                    assertEquals(attempt == 1 ? ErrorCode.PROTOCOL_AUTH_FAILED : ErrorCode.SSH_HOST_KEY_MISMATCH,
                            engine.getStartupFailure());
                    assertEquals("Do not replay after authentication or key failure", 1, sockets.get());
                }
            } finally {
                engine.stop();
                LocalTunnelEngine.invalidateHostCache(host);
            }
        }
    }

    @Test
    public void actualSshAuthenticationKeepAliveAndHalfClose() throws Exception {
        ErrorCode fallback = ErrorCode.TUNNEL_VERIFICATION_FAILED;
        assertEquals(fallback, ConnectionFailurePolicy.select(false, null, null, null, fallback));
        assertEquals(ErrorCode.CORE_START_FAILED, ConnectionFailurePolicy.select(
                false, null, null, null, ErrorCode.CORE_START_FAILED));
        assertEquals(ErrorCode.REMOTE_TIMEOUT, ConnectionFailurePolicy.select(
                false, null, ErrorCode.REMOTE_TIMEOUT, ErrorCode.SSH_HANDSHAKE_FAILED, fallback));
        assertEquals(ErrorCode.SSH_HOST_KEY_MISMATCH, ConnectionFailurePolicy.select(
                false, null, ErrorCode.REMOTE_TIMEOUT, ErrorCode.SSH_HOST_KEY_MISMATCH, fallback));
        assertEquals(ErrorCode.PROTOCOL_AUTH_FAILED, ConnectionFailurePolicy.select(
                false, ErrorCode.PROTOCOL_AUTH_FAILED, null, null, fallback));
        assertEquals(ErrorCode.PROTECTED_PROFILE_EXPIRED, ConnectionFailurePolicy.select(
                true, ErrorCode.PROTOCOL_AUTH_FAILED, null, null, fallback));
        String nonce = UUID.randomUUID().toString();
        try (Peer peer = new Peer("ssh", nonce)) {
            verifySshAddressFailover(peer, nonce);
            for (int pass = 0; pass < 3; pass++) {
                SshSettings settings = new SshSettings();
                settings.hostPort = "127.0.0.1:" + peer.port;
                settings.username = "fixture";
                settings.password = pass == 1 ? nonce + "incorrect" : nonce;
                settings.hostKeySha256 = pass == 2 ? "SHA256:" + "A".repeat(43) : peer.key;
                SshTunnelEngine engine = new SshTunnelEngine(null, settings, null, "127.0.0.1", peer.port);
                try {
                    int localPort = engine.start();
                    assertEquals(pass == 0, engine.waitForInitialHandshake(8000));
                    if (pass == 0) {
                        sshEcho(engine, localPort);
                        Thread.sleep(8500);
                        assertTrue(engine.sendAntiIdlePulse());
                        sshEcho(engine, localPort);
                        assertEquals(16384L, engine.getTotalBytesDownlink());
                    } else {
                        assertTrue(engine.isAuthenticationRejected());
                        assertEquals(pass == 1 ? ErrorCode.PROTOCOL_AUTH_FAILED : ErrorCode.SSH_HOST_KEY_MISMATCH,
                                engine.getStartupFailure());
                        assertFalse(engine.sendAntiIdlePulse());
                    }
                } finally {
                    engine.stop();
                }
            }
        }
    }

    static void copy(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(to.getOutputStream());
            to.shutdownOutput();
        } catch (Exception ignored) {
        }
    }

    private static void relay(Socket socket, int serverPort, AtomicInteger completed, ExecutorService pool) {
        try (Socket outer = socket; Socket inner = new Socket("127.0.0.1", serverPort)) {
            outer.setSoTimeout(12000);
            InputStream in = outer.getInputStream();
            if (!TunnelStabilityTest.header(in).startsWith("POST /outer ")) return;
            if (!TunnelStabilityTest.header(in).startsWith("GET / ")) return;
            byte[] reply = "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nerr".getBytes(StandardCharsets.US_ASCII);
            outer.getOutputStream().write(reply);
            outer.getOutputStream().write(reply);
            completed.incrementAndGet();
            pool.submit(() -> copy(outer, inner));
            copy(inner, outer);
        } catch (Exception ignored) {
        }
    }

    @Test
    public void realXrayProtocolsBehindTwoOuter404Responses() throws Exception {
        for (String protocol : new String[]{"vmess", "vless", "trojan"}) {
            for (String transport : new String[]{"ws", "httpupgrade", "xhttp"}) {
                String mode = "xray:" + protocol + ":" + transport + ":packet-up";
                try (Peer peer = new Peer(mode, null);
                     ServerSocket proxy = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))) {
                    ExecutorService pool = Executors.newCachedThreadPool();
                    AtomicInteger delivered = new AtomicInteger();
                    pool.submit(() -> {
                        try {
                            while (!proxy.isClosed()) {
                                Socket accepted = proxy.accept();
                                pool.submit(() -> relay(accepted, peer.port, delivered, pool));
                            }
                        } catch (IOException ignored) {
                        }
                    });
                    VortexTunnelSettings vt = TunnelStabilityTest.settings(proxy.getLocalPort());
                    vt.customPayload = "POST /outer HTTP/1.1[crlf]Host: proxy.example[crlf][crlf]" + vt.customPayload;
                    LocalTunnelEngine engine = new LocalTunnelEngine(null, vt, "origin.example", 443,
                            transport, "virtual.example", "/inner");
                    try {
                        peer.send(Integer.toString(engine.start()));
                        assertEquals(mode, "CHECKED", peer.until("CHECKED"));
                        assertTrue(mode, delivered.get() >= 1);
                        assertFalse("The outer proxy cannot authenticate the protocol", engine.isTunnelVerified());
                    } catch (IOException e) {
                        throw new AssertionError(mode, e);
                    } finally {
                        engine.stop();
                        proxy.close();
                        pool.shutdownNow();
                    }
                }
            }
        }
    }
}
