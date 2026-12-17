package com.github.vortexvpn.tunnel;

import android.util.Log;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SocketFactory;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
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
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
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
    private FutureTask<Session> pendingDial;
    private final AtomicBoolean recoveryScheduled = new AtomicBoolean();
    private final SshHostKeys hostKeys;
    private volatile ErrorCode primaryFailure;
    private volatile InetAddress verifiedPeer;
    private final String localToken = java.util.UUID.randomUUID().toString();
    private final java.util.concurrent.ScheduledExecutorService dnsTimeouts =
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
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
        this.hostKeys = new SshHostKeys(sshSettings.hostKeySha256);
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

    public String getLocalToken() { return localToken; }

    /** Historical stop/retry predicate. The specific public diagnostic is getStartupFailure(). */
    public boolean isAuthenticationRejected() {
        ErrorCode code = getStartupFailure();
        return code != null && !code.isRetryable();
    }

    public ErrorCode getStartupFailure() {
        return hostKeys.mismatch() ? ErrorCode.SSH_HOST_KEY_MISMATCH : primaryFailure;
    }

    private static ErrorCode primaryFailureCode(Exception failure) {
        // JSch 0.2.21 exposes only the final method outcome in this exception.
        // Never forward its text or infer a credential failure from a socket error.
        String reason = failure.getMessage();
        if (failure instanceof com.jcraft.jsch.JSchException && reason != null) {
            if ("Auth cancel".equals(reason) || reason.startsWith("Auth cancel for methods '")) {
                return ErrorCode.SSH_AUTH_CANCELLED;
            }
            if ("Auth fail".equals(reason) || reason.startsWith("Auth fail for methods '")) {
                return ErrorCode.PROTOCOL_AUTH_FAILED;
            }
        }
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < 8; depth++, cause = cause.getCause()) {
            if (cause instanceof java.net.UnknownHostException) return ErrorCode.DNS_RESOLUTION_FAILED;
            if (cause instanceof java.net.SocketTimeoutException) return ErrorCode.REMOTE_TIMEOUT;
            if (cause instanceof java.net.ConnectException || cause instanceof java.net.NoRouteToHostException) {
                return ErrorCode.TCP_CONNECT_FAILED;
            }
        }
        return ErrorCode.SSH_HANDSHAKE_FAILED;
    }

    public boolean isAnySessionConnected() {
        if (!isRunning) return false;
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

    public boolean waitForInitialHandshake(long maxWaitMs) {
        try {
            initialHandshakeLatch.await(Math.max(0L, maxWaitMs), java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
        return isAnySessionConnected();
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
        isRunning = true;

        VortexLogManager.log("SSH", "Starting local SSH bridge");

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
        initialHandshakeLatch.countDown();
        synchronized (sessionLock) {
            if (pendingDial != null) pendingDial.cancel(true);
        }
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
        synchronized (sessionLock) {
            for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
                Session s = sessionCylinders[i];
                sessionCylinders[i] = null;
                cylinderActiveChannels[i].set(0);
                if (s != null) sessionsToClose.add(s);
            }
            sshSession = null;
            lastFailureTimeMs = 0L;
        }
        dnsTimeouts.shutdownNow();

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
        String user = sshSettings.username != null ? sshSettings.username.trim() : "";
        if (user.isEmpty()) primaryFailure = ErrorCode.PROFILE_INVALID;
        if (isAuthenticationRejected()) throw new IOException("SSH profile unavailable");
        String pass = sshSettings.password != null ? sshSettings.password : "";

        if (logPrimaryBanner) {
            VortexLogManager.log("SSH", "Connecting to SSH server");
        }

        JSch jsch = new JSch();
        jsch.setHostKeyRepository(hostKeys);
        Session session = jsch.getSession(user, connectHost, connectPort);
        JschConfigHelper.configureSession(session, pass);

        java.util.concurrent.atomic.AtomicReference<InetAddress> peerAddress =
                new java.util.concurrent.atomic.AtomicReference<>();
        session.setSocketFactory(new SocketFactory() {
            @Override
            public Socket createSocket(String host, int port) throws IOException {
                if (!isRunning) throw new IOException("SSH engine stopped");
                boolean local = "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host);
                InetAddress[] candidates = local ? new InetAddress[]{InetAddress.getByName("127.0.0.1")}
                        : LocalTunnelEngine.sshCandidates(host,
                                LocalTunnelEngine.resolveHostAddress(host, socketProtect), verifiedPeer);
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                for (int i = 0; i < candidates.length; i++) {
                    if (!isRunning) throw new IOException("SSH engine stopped");
                    InetAddress addr = candidates[i];
                    Socket socket = new Socket();
                    activeSockets.add(socket);
                    boolean retained = false;
                    try {
                        if (!isRunning) throw new IOException("SSH engine stopped");
                        if (addr instanceof java.net.Inet4Address) {
                            socket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
                        } else {
                            socket.bind(new InetSocketAddress(0));
                        }
                        if (!local && socketProtect != null) socketProtect.protectSocket(socket);
                        long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                        if (remainingMs <= 0) throw new java.net.SocketTimeoutException("SSH connect timeout");
                        int budget = (int) Math.max(1L, remainingMs / (candidates.length - i));
                        try {
                            socket.connect(new InetSocketAddress(addr, port), budget);
                        } catch (java.net.SocketException | java.net.SocketTimeoutException unavailable) {
                            if (!isRunning || i + 1 == candidates.length) throw unavailable;
                            continue;
                        }
                        if (!isRunning) throw new IOException("SSH engine stopped");
                        LocalTunnelEngine.configureHighSpeedSocket(socket);
                        try {
                            socket.setSendBufferSize(SSH_SEND_BUFFER_BYTES);
                            socket.setReceiveBufferSize(SSH_RECV_BUFFER_BYTES);
                        } catch (Exception ignored) {
                        }
                        peerAddress.set(addr);
                        retained = true;
                        return socket;
                    } finally {
                        if (!retained) {
                            activeSockets.remove(socket);
                            closeQuietly(socket);
                        }
                    }
                }
                throw new IOException("No SSH endpoint");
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

        session.setServerAliveInterval(8000);
        session.setServerAliveCountMax(4);
        connectingSession = session;
        try {
            session.connect(15000);
            if (!isRunning || !session.isConnected()) throw new IOException("SSH connection cancelled");
        } catch (Exception failure) {
            session.disconnect();
            if (logPrimaryBanner && isRunning) primaryFailure = primaryFailureCode(failure);
            throw new IOException("SSH authentication or connection failed");
        } finally {
            if (connectingSession == session) {
                connectingSession = null;
            }
        }
        if (!"127.0.0.1".equals(connectHost) && !"localhost".equalsIgnoreCase(connectHost)) {
            verifiedPeer = peerAddress.get();
        }

        if (logPrimaryBanner) {
            primaryFailure = null;
            VortexLogManager.log("SSH", "SSH authentication succeeded");
        }
        return session;
    }

    private Session ensureSshSession() throws Exception {
        return acquireLeastLoadedCylinder(null);
    }

    private Session acquireLeastLoadedCylinder(int[] outSlotIndex) throws Exception {
        FutureTask<Session> dial;
        boolean owner = false;
        synchronized (sessionLock) {
            if (!isRunning || isAuthenticationRejected()) throw new IOException("SSH session unavailable");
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
                if (tunnelSettings != null && tunnelSettings.mux && lowestChannels >= CHANNELS_PER_CYLINDER_THRESHOLD
                        && connectedCount < MAX_SSH_CYLINDERS) {
                    scheduleCylinderScaleOutAsync();
                }
                return sshSession;
            }

            long now = android.os.SystemClock.elapsedRealtime();
            if (lastFailureTimeMs > 0 && now - lastFailureTimeMs < RECONNECT_COOLDOWN_MS) {
                throw new IOException("SSH reconnect cooldown");
            }
            if (pendingDial == null) {
                pendingDial = new FutureTask<>(this::dialPrimary);
                owner = true;
            }
            dial = pendingDial;
        }
        // DNS, the SSH handshake and authentication never hold sessionLock.
        // Concurrent channels share the outcome, including a rejected login.
        if (owner) dial.run();
        try {
            Session connected = dial.get(20, TimeUnit.SECONDS);
            if (!isRunning || !connected.isConnected()) throw new IOException("SSH session unavailable");
            if (outSlotIndex != null && outSlotIndex.length > 0) outSlotIndex[0] = 0;
            return connected;
        } finally {
            synchronized (sessionLock) {
                if (pendingDial == dial && dial.isDone()) pendingDial = null;
            }
        }
    }

    private Session dialPrimary() throws Exception {
        try {
            Session primary = createConnectedSshSession(true);
            synchronized (sessionLock) {
                if (isRunning && primary.isConnected()) {
                    sessionCylinders[0] = primary;
                    cylinderActiveChannels[0].set(0);
                    sshSession = primary;
                    lastFailureTimeMs = 0L;
                    return primary;
                }
            }
            primary.disconnect();
            throw new IOException("SSH stopped");
        } catch (Exception e) {
            synchronized (sessionLock) { lastFailureTimeMs = android.os.SystemClock.elapsedRealtime(); }
            if (isRunning) {
                ErrorCode reason = getStartupFailure();
                VortexLogManager.logError("SSH", reason != null ? reason : ErrorCode.SSH_HANDSHAKE_FAILED, "");
            }
            throw e;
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

    public boolean softHealSessionPool() {
        if (!isRunning || isAuthenticationRejected()) return false;
        if (isAnySessionConnected()) return true;
        LocalTunnelEngine.invalidateHostCache(connectHost);
        return sendAntiIdlePulse();
    }

    /** JSch sends encrypted keepalives after a read-idle interval on each
     * session. Never send a second timer's probes or block the VPN scheduler. */
    public boolean sendAntiIdlePulse() {
        if (!isRunning || isAuthenticationRejected()) return false;
        synchronized (activeSockets) { activeSockets.removeIf(Socket::isClosed); }
        if (isAnySessionConnected()) return true;
        ExecutorService pool = threadPool;
        if (pool == null || pool.isShutdown() || !recoveryScheduled.compareAndSet(false, true)) return false;
        try {
            pool.execute(() -> {
                try { ensureSshSession(); } catch (Exception ignored) {
                } finally { recoveryScheduled.set(false); }
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) {
            recoveryScheduled.set(false);
        }
        return false;
    }

    private void acceptLoop() {
        ServerSocket listener = socksServerSocket;
        if (listener == null) return;
        while (isRunning && !listener.isClosed()) {
            Socket client = null;
            boolean handedOff = false;
            try {
                client = listener.accept();
                Socket accepted = client;
                synchronized (activeSockets) {
                    if (!isRunning) continue;
                    activeSockets.add(accepted);
                }
                LocalTunnelEngine.configureHighSpeedSocket(accepted);
                ExecutorService pool = threadPool;
                if (pool == null || pool.isShutdown()) continue;
                pool.execute(() -> {
                    try {
                        if (isRunning) handleSocks5Client(accepted);
                    } finally {
                        closeQuietly(accepted);
                        activeSockets.remove(accepted);
                    }
                });
                handedOff = true;
            } catch (RejectedExecutionException rejected) {
                if (!isRunning) break;
            } catch (IOException e) {
                if (!isRunning) break;
                Log.e(TAG, "Accept error");
            } finally {
                // The worker is responsible for closing sockets only after it accepts the task.
                if (client != null && !handedOff) {
                    closeQuietly(client);
                    activeSockets.remove(client);
                }
            }
        }
    }

    private void handleSocks5Client(Socket client) {
        ChannelDirectTCPIP channel = null;
        int[] slotHolder = new int[]{-1};
        try {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            client.setSoTimeout(10_000);
            // 1. SOCKS5 Greeting
            int ver = in.read();
            if (ver != 0x05) {
                return;
            }
            int nMethods = in.read();
            if (nMethods < 0) return;
            byte[] methods = new byte[nMethods];
            readFully(in, methods, nMethods);

            boolean passwordOffered = false;
            for (byte method : methods) if (method == 2) passwordOffered = true;
            out.write(new byte[]{5, (byte) (passwordOffered ? 2 : 255)});
            out.flush();
            if (!passwordOffered || in.read() != 1) return;
            int userLength = in.read();
            if (userLength != 1 || in.read() != 'v') return;
            int passwordLength = in.read();
            if (passwordLength < 1) return;
            byte[] localPassword = new byte[passwordLength];
            readFully(in, localPassword, passwordLength);
            boolean valid = java.security.MessageDigest.isEqual(localPassword, localToken.getBytes(StandardCharsets.US_ASCII));
            out.write(new byte[]{1, (byte) (valid ? 0 : 1)});
            out.flush();
            if (!valid) return;

            // 2. SOCKS5 Request
            byte[] reqHeader = new byte[4];
            readFully(in, reqHeader, 4);
            if (reqHeader[0] != 5 || reqHeader[2] != 0) return;
            client.setSoTimeout(0);
            int cmd = reqHeader[1] & 0xFF;
            int atyp = reqHeader[3] & 0xFF;

            String destHost;
            if (atyp == 0x01) { // IPv4
                byte[] ip4 = new byte[4];
                readFully(in, ip4, 4);
                destHost = InetAddress.getByAddress(ip4).getHostAddress();
            } else if (atyp == 0x03) { // Domain name
                int domainLen = in.read();
                if (domainLen < 1) throw new EOFException();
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
                        forwardDnsViaSsh(udpHost, udpPort, payload, timeoutMs));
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
            final ChannelDirectTCPIP finalChannel = channel;
            final InputStream finalIn = in;
            final OutputStream finalChanOut = chanOut;
            Thread t1 = new Thread(() -> {
                try {
                    HevSocks5Pipeline.pumpAdaptiveCoalesced(finalIn, finalChanOut, totalBytesUplink);
                    // Send channel EOF while leaving the response direction open.
                    finalChanOut.close();
                } catch (IOException ignored) {
                    finalChannel.disconnect();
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

    private byte[] forwardDnsViaSsh(
            String destHost,
            int destPort,
            byte[] payload,
            int timeoutMs
    ) throws IOException {
        // SSH direct-tcpip supports DNS over TCP. Without a UDP gateway,
        // unrelated datagrams must not leave the VPN on a local socket.
        if (destPort != 53) return null;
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
            final ChannelDirectTCPIP dns = udpChannel;
            java.util.concurrent.ScheduledFuture<?> deadline =
                    dnsTimeouts.schedule(dns::disconnect, timeoutMs, TimeUnit.MILLISECONDS);
            try {
                return HevSocks5Pipeline.forwardUdpPayloadOverTcpStream(cOut, cIn, payload);
            } finally {
                deadline.cancel(false);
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

        return null;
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
