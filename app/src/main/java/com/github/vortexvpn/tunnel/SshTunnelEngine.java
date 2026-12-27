package com.github.vortexvpn.tunnel;

import android.util.Log;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SocketFactory;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.xrayconfig.SshSettings;

public class SshTunnelEngine {

    private static final String TAG = "SshTunnelEngine";

    /**
     * V8 Multi-Cylinder SSH Session Pool size:
     * OpenSSH servers enforce `MaxSessions 10` per TCP connection by default.
     * By multiplexing across up to 4 parallel SSH sessions ("cylinders") with least-loaded
     * channel dispatch, Vortex VPN supports up to 40 concurrent direct-tcpip channels without
     * channel starvation or head-of-line window stalls.
     */
    public static final int MAX_SSH_CYLINDERS = 4;
    public static final int CHANNELS_PER_CYLINDER_THRESHOLD = 6;
    public static final int SSH_SEND_BUFFER_BYTES = 262_144;
    public static final int SSH_RECV_BUFFER_BYTES = 524_288;
    private static final long RECONNECT_COOLDOWN_MS = 300L;

    private final SocketProtect socketProtect;
    private final SshSettings sshSettings;
    private final VortexTunnelSettings tunnelSettings;
    private final String connectHost;
    private final int connectPort;

    private ServerSocket socksServerSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    private volatile ExecutorService maintenanceWorker;
    private volatile HeartbeatChecks maintenance;
    private volatile boolean isRunning = false;

    private final Session[] sessionCylinders = new Session[MAX_SSH_CYLINDERS];
    private final AtomicInteger[] cylinderActiveChannels = new AtomicInteger[MAX_SSH_CYLINDERS];
    private final AtomicBoolean standbyScaleInFlight = new AtomicBoolean(false);
    private final java.util.concurrent.CountDownLatch initialHandshakeLatch = new java.util.concurrent.CountDownLatch(1);
    private final AtomicLong totalBytesUplink = new AtomicLong(0L);
    private final AtomicLong totalBytesDownlink = new AtomicLong(0L);
    private final AtomicLong lastDownlinkActivityTimeMs = new AtomicLong(0L);
    private final AtomicInteger activeRelayStreams = new AtomicInteger(0);
    private volatile Session sshSession;
    private volatile Session connectingSession;
    private long lastFailureTimeMs = 0L;
    private volatile ErrorCode failure;
    private final Object sessionLock = new Object();
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());

    public SshTunnelEngine(
            SocketProtect socketProtect,
            SshSettings sshSettings,
            VortexTunnelSettings tunnelSettings,
            String connectHost,
            int connectPort
    ) {
        this.socketProtect = socketProtect;
        this.sshSettings = sshSettings;
        this.tunnelSettings = tunnelSettings;
        this.connectHost = connectHost;
        this.connectPort = connectPort;
        for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
            cylinderActiveChannels[i] = new AtomicInteger(0);
        }
        JschConfigHelper.ensureInitialized();
    }

    /**
     * PushbackInputStream subclass that returns unread pushed-back bytes immediately from its internal
     * buffer without blocking on an additional underlying stream read when {@code len > pushedBackAvail}.
     */
    private static final class NonBlockingPushbackInputStream extends java.io.PushbackInputStream {
        NonBlockingPushbackInputStream(InputStream in, int size) {
            super(in, size);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len <= 0) {
                return 0;
            }
            int pushedBackAvail = this.buf.length - this.pos;
            if (pushedBackAvail > 0) {
                int toCopy = Math.min(len, pushedBackAvail);
                System.arraycopy(this.buf, this.pos, b, off, toCopy);
                this.pos += toCopy;
                return toCopy;
            }
            return super.read(b, off, len);
        }
    }

    /**
     * Wraps {@code rawIn} in a lazy pre-flight stream that defers {@link #verifyAndAlignSshBannerStream(InputStream)}
     * until JSch's first actual {@code read()} call.
     *
     * CRITICAL: JSch's {@code Session.connect()} calls {@code SocketFactory.getInputStream(socket)} BEFORE
     * calling {@code SocketFactory.getOutputStream(socket)} and BEFORE sending the client identification
     * string ({@code "SSH-2.0-JSCH_...\r\n"}). On port-443 TLS multiplexers ({@code sslh}, HAProxy, {@code SSH-2.0-Go}),
     * the server waits for the client to send {@code "SSH-2.0-..."} first and closes the connection after 2-5s if
     * the client blocks in {@code getInputStream()} without speaking first.
     */
    public static InputStream createLazySshBannerStream(InputStream rawIn) {
        return new InputStream() {
            private java.io.PushbackInputStream alignedIn = null;

            private java.io.PushbackInputStream ensureAligned() throws IOException {
                if (alignedIn == null) {
                    alignedIn = verifyAndAlignSshBannerStream(rawIn);
                }
                return alignedIn;
            }

            @Override
            public int read() throws IOException {
                return ensureAligned().read();
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                return ensureAligned().read(b, off, len);
            }

            @Override
            public int available() throws IOException {
                return alignedIn != null ? alignedIn.available() : rawIn.available();
            }

            @Override
            public void close() throws IOException {
                if (alignedIn != null) {
                    alignedIn.close();
                } else {
                    rawIn.close();
                }
            }
        };
    }

    /**
     * RFC 4253 §4.2 Pre-Flight SSH Banner Gate:
     * Inspects the incoming stream before JSch reads the server identification string ("SSH-2.0-...").
     * - Strips any leading HTTP 101/200 proxy preamble lines so JSch receives "SSH-2.0-..." at byte 0.
     * - Immediately rejects contaminated Cloudflare JSD / HTML challenge bodies
     *   (e.g. "window.__CF$cv$params", "/cdn-cgi/challenge-platform/", "(function(){function c(){")
     *   so JSch NEVER crashes with "The server sent a too long line".
     */
    public static java.io.PushbackInputStream verifyAndAlignSshBannerStream(InputStream rawIn) throws IOException {
        java.io.PushbackInputStream pIn = (rawIn instanceof NonBlockingPushbackInputStream)
                ? (java.io.PushbackInputStream) rawIn
                : new NonBlockingPushbackInputStream(rawIn, 16384);
        java.io.ByteArrayOutputStream inspected = new java.io.ByteArrayOutputStream(512);
        byte[] buf = new byte[1024];
        while (inspected.size() < 8192) {
            int avail = 0;
            try {
                avail = pIn.available();
            } catch (IOException ignored) {
            }
            int r;
            if (avail > 0) {
                r = pIn.read(buf, 0, Math.min(buf.length, avail));
            } else {
                int first = pIn.read();
                if (first == -1) {
                    break;
                }
                buf[0] = (byte) first;
                int more = 0;
                try {
                    more = pIn.available();
                } catch (IOException ignored) {
                }
                int extra = (more > 0) ? pIn.read(buf, 1, Math.min(buf.length - 1, more)) : 0;
                r = 1 + Math.max(0, extra);
            }
            if (r <= 0) {
                break;
            }
            inspected.write(buf, 0, r);
            byte[] acc = inspected.toByteArray();
            String str = new String(acc, StandardCharsets.ISO_8859_1);
            int sshIdx = str.indexOf("SSH-2.0-");
            if (sshIdx < 0) {
                sshIdx = str.indexOf("SSH-1.99-");
            }
            if (sshIdx >= 0) {
                pIn.unread(acc, sshIdx, acc.length - sshIdx);
                return pIn;
            }
            if (LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(acc, 0, acc.length)) {
                throw new IOException("SSH Pre-Flight Gate: rejected contaminated proxy HTML/Cloudflare challenge before JSch");
            }
        }
        byte[] remaining = inspected.toByteArray();
        if (remaining.length > 0) {
            if (LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(remaining, 0, remaining.length)) {
                throw new IOException("SSH Pre-Flight Gate: rejected contaminated proxy HTML/Cloudflare challenge before JSch");
            }
            pIn.unread(remaining, 0, remaining.length);
        }
        return pIn;
    }

    public boolean isAnySessionConnected() {
        synchronized (sessionLock) {
            for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                Session s = sessionCylinders[i];
                if (s != null && s.isConnected()) {
                    return true;
                }
            }
            return sshSession != null && sshSession.isConnected();
        }
    }

    public ErrorCode failure() { return failure; }

    // sshSession is assigned only after JSch has completed authentication.
    public String getServerNotice() {
        return isRunning ? JschConfigHelper.authenticatedNotice(sshSession) : "";
    }

    public boolean waitForInitialHandshake(long maxWaitMs) {
        try {
            if (!initialHandshakeLatch.await(Math.max(0L, maxWaitMs), java.util.concurrent.TimeUnit.MILLISECONDS)) {
                return false;
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        }
        Session primary = sshSession;
        return isRunning && primary != null && primary.isConnected();
    }

    public long getTotalBytesUplink() {
        return totalBytesUplink.get();
    }

    public long getTotalBytesDownlink() {
        return totalBytesDownlink.get();
    }

    public long getLastDownlinkActivityTimeMs() {
        return lastDownlinkActivityTimeMs.get();
    }

    public int getActiveRelayStreams() {
        return Math.max(0, activeRelayStreams.get());
    }

    public synchronized int start() throws IOException {
        socksServerSocket = new ServerSocket();
        socksServerSocket.setReuseAddress(true);
        socksServerSocket.bind(new InetSocketAddress("127.0.0.1", 0), 256);
        int localPort = socksServerSocket.getLocalPort();

        threadPool = LocalTunnelEngine.createBoundedTunnelExecutor(
                "SSH-Worker",
                LocalTunnelEngine.computeDynamicCoreThreads(),
                LocalTunnelEngine.computeDynamicMaxThreads(),
                256,
                null
        );
        maintenanceWorker = java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "SSH-Heartbeat");
            thread.setDaemon(true);
            return thread;
        });
        maintenance = new HeartbeatChecks(maintenanceWorker);
        isRunning = true;

        VortexLogManager.log("SSH", "Starting V8 SSH SOCKS5 bridge on 127.0.0.1:" + localPort);

        // Initiate background SSH handshake immediately so user sees real-time progress in Logs
        threadPool.execute(() -> {
            try {
                ensureSshSession();
            } catch (Exception e) {
                // Already logged inside ensureSshSession
            } finally {
                initialHandshakeLatch.countDown();
            }
        });

        acceptThread = new Thread(this::acceptLoop, "SshTunnelEngine-Accept");
        acceptThread.start();

        return localPort;
    }

    /**
     * Immediately aborts any in-flight SSH socket connection or handshake without blocking on sessionLock.
     * Ensures pressing Stop during an incomplete Direct SSH connection returns in < 50ms.
     */
    public void abortInFlightHandshake() {
        isRunning = false;
        HeartbeatChecks checks = maintenance;
        maintenance = null;
        if (checks != null) checks.invalidate();
        ExecutorService worker = maintenanceWorker;
        maintenanceWorker = null;
        if (worker != null) worker.shutdownNow();
        initialHandshakeLatch.countDown();
        synchronized (activeSockets) {
            for (Socket s : activeSockets) {
                closeQuietly(s);
            }
            activeSockets.clear();
        }
        final Session pending = connectingSession;
        connectingSession = null;
        if (pending != null) {
            Thread disconnector = new Thread(() -> {
                try {
                    pending.disconnect();
                } catch (Exception ignored) {
                }
            }, "SSH-AsyncAbort");
            disconnector.setDaemon(true);
            disconnector.start();
        }
    }

    public void stop() {
        abortInFlightHandshake();
        ServerSocket srv = socksServerSocket;
        socksServerSocket = null;
        if (srv != null) {
            try {
                srv.close();
            } catch (IOException ignored) {
            }
        }

        Thread accept = acceptThread;
        acceptThread = null;
        if (accept != null) {
            accept.interrupt();
        }

        final List<Session> sessionsToClose = new ArrayList<>(MAX_SSH_CYLINDERS + 1);
        for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
            Session s = sessionCylinders[i];
            sessionCylinders[i] = null;
            cylinderActiveChannels[i].set(0);
            if (s != null) {
                sessionsToClose.add(s);
            }
        }
        Session primary = sshSession;
        sshSession = null;
        if (primary != null && !sessionsToClose.contains(primary)) {
            sessionsToClose.add(primary);
        }
        lastFailureTimeMs = 0L;
        failure = null;

        ExecutorService pool = threadPool;
        threadPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        if (!sessionsToClose.isEmpty()) {
            Thread disconnector = new Thread(() -> {
                for (Session s : sessionsToClose) {
                    try {
                        s.disconnect();
                    } catch (Exception ignored) {
                    }
                }
            }, "SSH-AsyncStop");
            disconnector.setDaemon(true);
            disconnector.start();
        }

        VortexLogManager.log("SSH", "SSH tunnel stopped");
    }

    private Session createConnectedSshSession(boolean logPrimaryBanner) throws Exception {
        if (!isRunning) {
            throw new IOException("SSH engine stopped");
        }
        String user = (sshSettings.username != null && !sshSettings.username.trim().isEmpty())
                ? sshSettings.username.trim() : "root";
        String pass = sshSettings.password != null ? sshSettings.password : "";

        if (logPrimaryBanner) {
            VortexLogManager.log("SSH", "Connecting to SSH server");
        }

        JSch jsch = new JSch();
        Session session = jsch.getSession(user, connectHost, connectPort);
        JschConfigHelper.configureSession(session, pass);

        session.setSocketFactory(new SocketFactory() {
            @Override
            public Socket createSocket(String host, int port) throws IOException {
                if (!isRunning) {
                    throw new IOException("SSH engine stopped");
                }
                Socket socket = new Socket();
                // Register in activeSockets BEFORE DNS & connect() so abortInFlightHandshake()/stop()
                // can close the socket mid-SYN immediately if the user cancels an incomplete connection.
                activeSockets.add(socket);
                try {
                    InetAddress addr = ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host))
                            ? InetAddress.getByName("127.0.0.1")
                            : LocalTunnelEngine.resolveHostAddress(host, socketProtect);
                    if (!isRunning) {
                        throw new IOException("SSH engine stopped");
                    }
                    if (addr instanceof java.net.Inet4Address) {
                        socket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
                    } else {
                        socket.bind(new InetSocketAddress(0));
                    }
                    if (!"127.0.0.1".equals(host) && !"localhost".equalsIgnoreCase(host) && socketProtect != null) {
                        socketProtect.protectSocket(socket);
                    }
                    socket.connect(new InetSocketAddress(addr, port), 10000);
                    LocalTunnelEngine.configureHighSpeedSocket(socket);
                    try {
                        socket.setSendBufferSize(SSH_SEND_BUFFER_BYTES);
                        socket.setReceiveBufferSize(SSH_RECV_BUFFER_BYTES);
                    } catch (Exception ignored) {
                    }
                    return socket;
                } catch (IOException e) {
                    activeSockets.remove(socket);
                    closeQuietly(socket);
                    throw e;
                }
            }

            @Override
            public InputStream getInputStream(Socket socket) throws IOException {
                return createLazySshBannerStream(socket.getInputStream());
            }

            @Override
            public OutputStream getOutputStream(Socket socket) throws IOException {
                return socket.getOutputStream();
            }
        });

        // The service sends an SSH global request every 10 seconds. Use
        // JSch's read timeout as a fallback only if those replies stop.
        session.setServerAliveInterval(20000);
        session.setServerAliveCountMax(3);
        connectingSession = session;
        try {
            session.connect(15000);
        } finally {
            if (connectingSession == session) {
                connectingSession = null;
            }
        }
        if (!"127.0.0.1".equals(connectHost) && !"localhost".equalsIgnoreCase(connectHost)) {
            LocalTunnelEngine.pinVerifiedHostAddress(connectHost);
        }

        if (logPrimaryBanner) {
            VortexLogManager.log("SSH", "SSH authentication succeeded");
        }
        return session;
    }

    private Session ensureSshSession() throws Exception {
        return acquireLeastLoadedCylinder(null);
    }

    private Session acquireLeastLoadedCylinder(int outSlotIndex[]) throws Exception {
        synchronized (sessionLock) {
            int bestIndex = -1;
            int lowestChannels = Integer.MAX_VALUE;
            int connectedCount = 0;

            for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                Session s = sessionCylinders[i];
                if (s != null) {
                    if (s.isConnected()) {
                        connectedCount++;
                        int active = Math.max(0, cylinderActiveChannels[i].get());
                        if (active < lowestChannels) {
                            lowestChannels = active;
                            bestIndex = i;
                        }
                    } else {
                        try {
                            s.disconnect();
                        } catch (Exception ignored) {
                        }
                        sessionCylinders[i] = null;
                        cylinderActiveChannels[i].set(0);
                    }
                }
            }

            if (bestIndex >= 0) {
                sshSession = sessionCylinders[bestIndex];
                if (outSlotIndex != null && outSlotIndex.length > 0) {
                    outSlotIndex[0] = bestIndex;
                }
                // Scale out an extra SSH cylinder in background only when active channel load crosses threshold
                // so single-user SSH accounts (MaxLogins 1) are never kicked by an eager second login.
                if (lowestChannels >= CHANNELS_PER_CYLINDER_THRESHOLD && connectedCount < MAX_SSH_CYLINDERS) {
                    scheduleCylinderScaleOutAsync();
                }
                return sshSession;
            }

            long now = System.currentTimeMillis();
            if (failure == ErrorCode.SSH_AUTH_REJECTED) {
                throw new IOException("SSH authentication rejected");
            }
            if (lastFailureTimeMs > 0 && (now - lastFailureTimeMs) < RECONNECT_COOLDOWN_MS) {
                throw new IOException("SSH reconnect cooldown active");
            }

            Exception lastErr = null;
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    Session primary = createConnectedSshSession(attempt == 0);
                    sessionCylinders[0] = primary;
                    cylinderActiveChannels[0].set(0);
                    sshSession = primary;
                    lastFailureTimeMs = 0L;
                    failure = null;
                    if (outSlotIndex != null && outSlotIndex.length > 0) {
                        outSlotIndex[0] = 0;
                    }
                    return primary;
                } catch (Exception e) {
                    lastErr = e;
                    // Only the local JSch authentication result is meaningful here.
                    // A proxy error, timeout or missing banner says nothing about credentials.
                    if (e instanceof JSchException && e.getMessage() != null
                            && ("Auth fail".equals(e.getMessage()) || e.getMessage().startsWith("Auth fail for methods '"))) {
                        failure = ErrorCode.SSH_AUTH_REJECTED;
                        break;
                    }
                    if (!isRunning) break;
                    if (attempt == 0) {
                        try {
                            Thread.sleep(40L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }
            }
            lastFailureTimeMs = System.currentTimeMillis();
            if (isRunning) {
                if (failure == null) failure = ErrorCode.SSH_TRANSPORT_FAILED;
                VortexLogManager.logError("SSH", failure, "SSH connection failed");
            }
            throw lastErr != null ? lastErr : new IOException("SSH connection failed");
        }
    }

    private void scheduleCylinderScaleOutAsync() {
        ExecutorService exec = this.threadPool;
        if (!isRunning || exec == null || exec.isShutdown()) {
            return;
        }
        if (!standbyScaleInFlight.compareAndSet(false, true)) {
            return;
        }
        try {
            exec.execute(() -> {
                try {
                    if (!isRunning) return;
                    int targetSlot = -1;
                    synchronized (sessionLock) {
                        for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                            if (sessionCylinders[i] == null || !sessionCylinders[i].isConnected()) {
                                targetSlot = i;
                                break;
                            }
                        }
                    }
                    if (targetSlot < 0) return;
                    Session extra = createConnectedSshSession(false);
                    synchronized (sessionLock) {
                        if (!isRunning) {
                            extra.disconnect();
                            return;
                        }
                        if (sessionCylinders[targetSlot] == null || !sessionCylinders[targetSlot].isConnected()) {
                            sessionCylinders[targetSlot] = extra;
                            cylinderActiveChannels[targetSlot].set(0);
                        } else {
                            extra.disconnect();
                        }
                    }
                } catch (Exception ignored) {
                } finally {
                    standbyScaleInFlight.set(false);
                }
            });
        } catch (Exception e) {
            standbyScaleInFlight.set(false);
        }
    }

    // Never block the VPN scheduler behind a slow SSH handshake or socket write.
    public void requestMaintenance(boolean heal) {
        HeartbeatChecks checks = maintenance;
        if (!isRunning || checks == null) return;
        checks.request(heal, ticket -> {
            if (!isRunning || maintenance != checks || !checks.current(ticket)) return;
            if (heal) softHealSessionPool();
            else sendAntiIdlePulse();
        });
    }

    /**
     * Zero-downtime soft-heal of the SSH session pool:
     * Evicts any disconnected sessions, resets the failure cooldown, and ensures at least one
     * live SSH session cylinder is ready without closing the local SOCKS5 ServerSocket.
     */
    public boolean softHealSessionPool() {
        if (!isRunning) {
            return false;
        }
        synchronized (sessionLock) {
            lastFailureTimeMs = 0L;
            for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                Session s = sessionCylinders[i];
                if (s != null && !s.isConnected()) {
                    try {
                        s.disconnect();
                    } catch (Exception ignored) {
                    }
                    sessionCylinders[i] = null;
                    cylinderActiveChannels[i].set(0);
                }
            }
        }
        return sendAntiIdlePulse();
    }

    /**
     * Sends an SSH-level keep-alive packet (SSH_MSG_GLOBAL_REQUEST "keepalive@jcraft.com")
     * across all active SSH cylinders or transparently reconnects if dropped while idle/screen-off.
     */
    public boolean sendAntiIdlePulse() {
        if (!isRunning) {
            return false;
        }
        try {
            synchronized (activeSockets) {
                activeSockets.removeIf(s -> s == null || s.isClosed());
            }
            boolean anyAlive = false;
            synchronized (sessionLock) {
                for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                    Session s = sessionCylinders[i];
                    if (s != null && s.isConnected()) {
                        try {
                            s.sendKeepAliveMsg();
                            anyAlive = true;
                        } catch (Exception dead) {
                            try {
                                s.disconnect();
                            } catch (Exception ignored) {
                            }
                            sessionCylinders[i] = null;
                            cylinderActiveChannels[i].set(0);
                        }
                    }
                }
            }
            if (anyAlive) {
                return true;
            }
            synchronized (sessionLock) {
                lastFailureTimeMs = 0L;
            }
            Session reconnected = ensureSshSession();
            return reconnected != null && reconnected.isConnected();
        } catch (Exception e) {
            Log.d(TAG, "SSH keep-alive reconnecting");
            return false;
        }
    }

    private void acceptLoop() {
        while (isRunning && socksServerSocket != null && !socksServerSocket.isClosed()) {
            try {
                Socket client = socksServerSocket.accept();
                LocalTunnelEngine.configureHighSpeedSocket(client);
                activeSockets.add(client);
                if (threadPool != null && !threadPool.isShutdown()) {
                    threadPool.submit(() -> {
                        try {
                            handleSocks5Client(client);
                        } finally {
                            closeQuietly(client);
                            activeSockets.remove(client);
                        }
                    });
                }
            } catch (IOException e) {
                if (!isRunning) break;
                Log.e(TAG, "Accept error");
            }
        }
    }

    private void handleSocks5Client(Socket client) {
        ChannelDirectTCPIP channel = null;
        int[] slotHolder = new int[]{-1};
        try {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            // 1. SOCKS5 Greeting
            int ver = in.read();
            if (ver != 0x05) {
                return;
            }
            int nMethods = in.read();
            if (nMethods < 0) return;
            byte[] methods = new byte[nMethods];
            readFully(in, methods, nMethods);

            // Reply: SOCKS5 No Auth (0x05, 0x00)
            out.write(new byte[]{0x05, 0x00});
            out.flush();

            // 2. SOCKS5 Request
            byte[] reqHeader = new byte[4];
            readFully(in, reqHeader, 4);
            int cmd = reqHeader[1] & 0xFF;
            int atyp = reqHeader[3] & 0xFF;

            String destHost;
            if (atyp == 0x01) { // IPv4
                byte[] ip4 = new byte[4];
                readFully(in, ip4, 4);
                destHost = InetAddress.getByAddress(ip4).getHostAddress();
            } else if (atyp == 0x03) { // Domain name
                int domainLen = in.read();
                if (domainLen < 0) throw new EOFException();
                byte[] domainBytes = new byte[domainLen];
                readFully(in, domainBytes, domainLen);
                destHost = new String(domainBytes, StandardCharsets.US_ASCII);
            } else if (atyp == 0x04) { // IPv6
                byte[] ip6 = new byte[16];
                readFully(in, ip6, 16);
                destHost = InetAddress.getByAddress(ip6).getHostAddress();
            } else {
                out.write(new byte[]{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

            byte[] portBytes = new byte[2];
            readFully(in, portBytes, 2);
            int destPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);

            // Support RFC 1928 SOCKS5 UDP ASSOCIATE (0x03) via HevSocks5Pipeline
            if (cmd == HevSocks5Pipeline.SOCKS5_CMD_UDP_ASSOCIATE) {
                HevSocks5Pipeline.handleSocks5UdpAssociate(client, out, in, (udpHost, udpPort, payload, timeoutMs) ->
                        forwardUdpDatagramViaSshOrProtectedSocket(udpHost, udpPort, payload, timeoutMs));
                return;
            }

            if (cmd != HevSocks5Pipeline.SOCKS5_CMD_CONNECT) {
                out.write(new byte[]{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

            // Open SSH direct-tcpip channel with automatic failover across cylinders if a session just went stale
            InputStream chanIn = null;
            OutputStream chanOut = null;
            Exception lastOpenEx = null;
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    Session session = acquireLeastLoadedCylinder(slotHolder);
                    if (slotHolder[0] >= 0) {
                        cylinderActiveChannels[slotHolder[0]].incrementAndGet();
                    }
                    channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
                    channel.setHost(destHost);
                    channel.setPort(destPort);
                    channel.setOrgIPAddress("127.0.0.1");
                    channel.setOrgPort(client.getPort());

                    chanIn = channel.getInputStream();
                    chanOut = channel.getOutputStream();
                    channel.connect(15000);
                    lastOpenEx = null;
                    break;
                } catch (Exception openEx) {
                    lastOpenEx = openEx;
                    if (channel != null) {
                        try {
                            channel.disconnect();
                        } catch (Exception ignored) {
                        }
                        channel = null;
                    }
                    if (slotHolder[0] >= 0) {
                        cylinderActiveChannels[slotHolder[0]].decrementAndGet();
                        synchronized (sessionLock) {
                            Session failedSess = sessionCylinders[slotHolder[0]];
                            if (failedSess != null && !failedSess.isConnected()) {
                                sessionCylinders[slotHolder[0]] = null;
                                cylinderActiveChannels[slotHolder[0]].set(0);
                            }
                            lastFailureTimeMs = 0L;
                        }
                        slotHolder[0] = -1;
                    }
                }
            }
            if (lastOpenEx != null || channel == null || chanIn == null || chanOut == null) {
                throw lastOpenEx != null ? lastOpenEx : new IOException("Failed to open SSH direct-tcpip channel");
            }

            // Send SOCKS5 Success Reply
            out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();

            activeRelayStreams.incrementAndGet();
            lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
            final ChannelDirectTCPIP finalChannel = channel;
            final InputStream finalIn = in;
            final OutputStream finalChanOut = chanOut;
            Thread t1 = new Thread(() -> {
                try {
                    HevSocks5Pipeline.pumpAdaptiveCoalesced(finalIn, finalChanOut, totalBytesUplink);
                } catch (IOException ignored) {
                } finally {
                    try {
                        finalChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                    closeQuietly(client);
                }
            }, "SSH-ClientToRemote");
            t1.setDaemon(true);
            t1.start();

            // Run SSH-RemoteToClient directly on the current worker thread with HevSocks5Pipeline adaptive coalescing
            try {
                OutputStream trackedOut = new OutputStream() {
                    @Override
                    public void write(int b) throws IOException {
                        out.write(b);
                        lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                    }

                    @Override
                    public void write(byte[] b, int off, int len) throws IOException {
                        out.write(b, off, len);
                        if (len > 0) {
                            lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                        }
                    }

                    @Override
                    public void flush() throws IOException {
                        out.flush();
                    }
                };
                HevSocks5Pipeline.pumpAdaptiveCoalesced(chanIn, trackedOut, totalBytesDownlink);
            } catch (IOException ignored) {
            } finally {
                activeRelayStreams.updateAndGet(v -> Math.max(0, v - 1));
                try {
                    finalChannel.disconnect();
                } catch (Exception ignored) {
                }
                closeQuietly(client);
            }

            t1.join(2500);

        } catch (Exception e) {
            Log.e(TAG, "SSH SOCKS5 forward error");
        } finally {
            if (slotHolder[0] >= 0) {
                cylinderActiveChannels[slotHolder[0]].updateAndGet(v -> Math.max(0, v - 1));
            }
            if (channel != null) {
                try {
                    channel.disconnect();
                } catch (Exception ignored) {
                }
            }
            closeQuietly(client);
        }
    }

    private byte[] forwardUdpDatagramViaSshOrProtectedSocket(
            String destHost,
            int destPort,
            byte[] payload,
            int timeoutMs
    ) throws IOException {
        // For DNS (port 53) or length-prefixed UDP-over-TCP over SSH channel, tunnel inside direct-tcpip first
        ChannelDirectTCPIP udpChannel = null;
        int[] slot = new int[]{-1};
        try {
            Session session = acquireLeastLoadedCylinder(slot);
            if (slot[0] >= 0) {
                cylinderActiveChannels[slot[0]].incrementAndGet();
            }
            udpChannel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
            udpChannel.setHost(destHost);
            udpChannel.setPort(destPort);
            udpChannel.setOrgIPAddress("127.0.0.1");
            udpChannel.setOrgPort(0);
            InputStream cIn = udpChannel.getInputStream();
            OutputStream cOut = udpChannel.getOutputStream();
            udpChannel.connect(Math.min(5000, timeoutMs));
            byte[] resp = HevSocks5Pipeline.forwardUdpPayloadOverTcpStream(cOut, cIn, payload);
            if (resp != null && resp.length > 0) {
                return resp;
            }
        } catch (Exception ignored) {
        } finally {
            if (slot[0] >= 0) {
                cylinderActiveChannels[slot[0]].updateAndGet(v -> Math.max(0, v - 1));
            }
            if (udpChannel != null) {
                try {
                    udpChannel.disconnect();
                } catch (Exception ignored) {
                }
            }
        }

        // Protected UDP datagram fallback
        try (DatagramSocket dg = new DatagramSocket()) {
            if (socketProtect != null) {
                socketProtect.protectDatagramSocket(dg);
            }
            dg.setSoTimeout(Math.max(1000, timeoutMs));
            InetAddress targetAddr = LocalTunnelEngine.resolveHostAddress(destHost, socketProtect);
            DatagramPacket req = new DatagramPacket(payload, payload.length, targetAddr, destPort);
            dg.send(req);
            byte[] recv = new byte[4096];
            DatagramPacket resp = new DatagramPacket(recv, recv.length);
            dg.receive(resp);
            byte[] out = new byte[resp.getLength()];
            System.arraycopy(resp.getData(), resp.getOffset(), out, 0, resp.getLength());
            return out;
        }
    }

    private void readFully(InputStream in, byte[] buf, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int r = in.read(buf, off, len - off);
            if (r == -1) {
                throw new EOFException("Unexpected EOF");
            }
            off += r;
        }
    }

    private void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }
}
