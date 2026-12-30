package com.github.vortexvpn.tunnel;

import android.util.Log;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.jcraft.jsch.VortexForwarding;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SocketFactory;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.BufferedInputStream;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.RejectedExecutionException;

import com.github.vortexvpn.xrayconfig.Socks5Settings;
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
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.xrayconfig.SshSettings;

public class SshTunnelEngine {

    private static final String TAG = "SshTunnelEngine";

    // Spread direct-tcpip channels across a bounded pool only under load.
    // OpenSSH MaxSessions refers to shell/subsystem sessions, not forwarding.
    public static final int MAX_SSH_CYLINDERS = 4;
    public static final int CHANNELS_PER_CYLINDER_THRESHOLD = 6;
    static final int MAX_CHANNEL_INPUT_BYTES = 512 * 1024;
    private static final int LOCAL_GREETING_TIMEOUT_MS = 8_000;
    private static final int REPLY_GRACE_SECONDS = 120;
    private static final long RECONNECT_COOLDOWN_MS = 300L;

    private final SocketProtect socketProtect;
    private final SshSettings sshSettings;
    private final SshHostKeys hostKeys;
    private final VortexTunnelSettings tunnelSettings;
    private final String connectHost;
    private final int connectPort;

    private ServerSocket socksServerSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    // A blocked channel write or a new SSH handshake must not delay the
    // service timer or depend on free slots in the relay executor.
    private final ExecutorService maintenanceWorker = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "SSH-Keepalive");
        thread.setDaemon(true);
        return thread;
    });
    private final HeartbeatChecks maintenance = new HeartbeatChecks(maintenanceWorker, refresh -> {
        if (refresh) softHealSessionPool();
        else sendAntiIdlePulse();
    });
    private volatile boolean isRunning = false;

    public void requestMaintenance(boolean refresh) {
        if (isRunning) {
            maintenance.request(refresh);
            udpGateway.pulse();
        }
    }

    private final Session[] sessionCylinders = new Session[MAX_SSH_CYLINDERS];
    private final AtomicInteger[] cylinderActiveChannels = new AtomicInteger[MAX_SSH_CYLINDERS];
    private final AtomicBoolean standbyScaleInFlight = new AtomicBoolean(false);
    private volatile long nextScaleAttempt;
    private volatile boolean singleSessionOnly;
    private final java.util.concurrent.CountDownLatch initialHandshakeLatch = new java.util.concurrent.CountDownLatch(1);
    private final AtomicLong totalBytesUplink = new AtomicLong(0L);
    private final AtomicLong totalBytesDownlink = new AtomicLong(0L);
    private final AtomicLong lastDownlinkActivityTimeMs = new AtomicLong(0L);
    private final AtomicInteger activeRelayStreams = new AtomicInteger(0);
    private volatile Session sshSession;
    // Load balancing rotates sshSession. Retain the first authenticated greeting for this pool.
    private volatile CharSequence primaryNotice = "";
    private final SshUdpGateway udpGateway = new SshUdpGateway(() -> isRunning ? sshSession : null);
    private volatile Session connectingSession;
    private long lastFailureTimeMs = 0L;
    private volatile ErrorCode failure;
    private final ScheduledThreadPoolExecutor deadlines = new ScheduledThreadPoolExecutor(1, r -> {
        Thread thread = new Thread(r, "SSH-Deadlines");
        thread.setDaemon(true);
        return thread;
    });
    private String localToken;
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
        this.hostKeys = new SshHostKeys(sshSettings == null ? null : sshSettings.hostKeySha256);
        this.tunnelSettings = tunnelSettings;
        this.connectHost = connectHost;
        this.connectPort = connectPort;
        for (int i = 0; i < MAX_SSH_CYLINDERS; i++) {
            cylinderActiveChannels[i] = new AtomicInteger(0);
        }
        deadlines.setRemoveOnCancelPolicy(true);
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
        if (!isRunning) return false;
        Session primary = sshSession;
        if (isRunning && primary != null && primary.isConnected()) return true;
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
    public String checkedHostKey() { return hostKeys.checkedKey(); }

    // sshSession is assigned only after JSch has completed authentication.
    public String getServerNotice() {
        return getDisplayNotice().toString();
    }

    public CharSequence getDisplayNotice() {
        Session current = sshSession;
        if (!isRunning || current == null || !current.isConnected()) return "";
        CharSequence primary = primaryNotice;
        return filterNotice(primary.length() == 0 ? JschConfigHelper.authenticatedNotice(current) : primary);
    }

    /** Apply the selected profile's actual credentials to both SSH and relay messages. */
    CharSequence filterNotice(CharSequence notice) {
        Session current = sshSession;
        if (!isRunning || current == null || !current.isConnected() || notice == null || notice.length() == 0) return "";
        try {
            LocalTunnelEngine.RemoteProxyInfo proxy = tunnelSettings == null || !tunnelSettings.useProxy
                    ? null : LocalTunnelEngine.parseRemoteProxy(tunnelSettings.remoteProxy);
            String host = OvpnParser.splitHostPort(sshSettings.hostPort, 22).host;
            return TunnelNotice.bounded(TunnelNotice.safeLines(notice, current.getUserName(), sshSettings.password,
                    host, connectHost, tunnelSettings == null ? null : tunnelSettings.sni,
                    proxy == null ? null : proxy.host, proxy == null ? null : proxy.username,
                    proxy == null ? null : proxy.password, proxy == null ? null : TunnelNotice.basicToken(proxy.authHeader)));
        } catch (RuntimeException invalidNotice) {
            return "";
        }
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

    // The production relay and the native SOCKS outbound share a short-lived
    // loopback credential. Never reuse the server's credentials here.
    public synchronized int start(Socks5Settings outbound) throws IOException {
        if (outbound == null || isRunning) throw new IOException("Invalid SSH relay start");
        localToken = java.util.UUID.randomUUID().toString();
        outbound.user = "vortex";
        outbound.pass = localToken;
        return start();
    }

    public synchronized int start() throws IOException {
        if (isRunning || deadlines.isShutdown() || (socketProtect != null && localToken == null)) {
            throw new IOException("SSH relay not ready for a new session");
        }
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
        udpGateway.close();
        maintenance.close();
        maintenanceWorker.shutdownNow();
        deadlines.shutdownNow();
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
        primaryNotice = "";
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
        if (hostKeys.mismatch()) throw new IOException("SSH server identity rejected");
        String user = (sshSettings.username != null && !sshSettings.username.trim().isEmpty())
                ? sshSettings.username.trim() : "root";
        String pass = sshSettings.password != null ? sshSettings.password : "";

        if (logPrimaryBanner) {
            VortexLogManager.log("SSH", "Connecting to SSH server");
        }

        JSch jsch = new JSch();
        jsch.setHostKeyRepository(hostKeys);
        Session session = jsch.getSession(user, connectHost, connectPort);
        JschConfigHelper.configureSession(session, pass);
        // JSch starts at 32 KiB. Allow a busy channel to grow on demand so
        // one delayed socket writer need not block the common SSH reader.
        session.setConfig("max_input_buffer_size", Integer.toString(MAX_CHANNEL_INPUT_BYTES));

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
                    return socket;
                } catch (IOException e) {
                    activeSockets.remove(socket);
                    closeQuietly(socket);
                    throw e;
                }
            }

            @Override
            public InputStream getInputStream(Socket socket) throws IOException {
                return createLazySshBannerStream(new BufferedInputStream(socket.getInputStream(), 32 * 1024));
            }

            @Override
            public OutputStream getOutputStream(Socket socket) throws IOException {
                return socket.getOutputStream();
            }
        });

        // The service sends an SSH global request every five seconds. Reserve
        // JSch's read-timeout probe for a lost reply or a delayed timer tick.
        session.setServerAliveInterval(20_000);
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

    private static final class Reservation {
        int index = -1;
        Session owner;
    }

    private void reserve(Reservation reservation, int index) {
        if (reservation == null) return;
        reservation.index = index;
        reservation.owner = sessionCylinders[index];
        cylinderActiveChannels[index].incrementAndGet();
    }

    private void release(Reservation reservation) {
        synchronized (sessionLock) {
            int index = reservation.index;
            if (index >= 0 && sessionCylinders[index] == reservation.owner) {
                cylinderActiveChannels[index].updateAndGet(n -> Math.max(0, n - 1));
            }
            reservation.index = -1;
            reservation.owner = null;
        }
    }

    private Session acquireLeastLoadedCylinder(Reservation reservation) throws Exception {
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
                reserve(reservation, bestIndex);
                // Scale out an extra SSH cylinder in background only when active channel load crosses threshold
                // so single-user SSH accounts (MaxLogins 1) are never kicked by an eager second login.
                if (lowestChannels >= CHANNELS_PER_CYLINDER_THRESHOLD && connectedCount < MAX_SSH_CYLINDERS) {
                    scheduleCylinderScaleOutAsync();
                }
                return sshSession;
            }

            long now = TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
            if (failure != null && !failure.isRetryable()) {
                throw new IOException("SSH session rejected");
            }
            if (lastFailureTimeMs > 0 && (now - lastFailureTimeMs) < RECONNECT_COOLDOWN_MS) {
                throw new IOException("SSH reconnect cooldown active");
            }

            // The service owns startup retries. Do not start a second SSH
            // handshake on the same failed route just before it is torn down.
            try {
                Session primary = createConnectedSshSession(true);
                if (!isRunning) {
                    primary.disconnect();
                    throw new IOException("SSH engine stopped");
                }
                sessionCylinders[0] = primary;
                cylinderActiveChannels[0].set(0);
                primaryNotice = JschConfigHelper.authenticatedNotice(primary);
                sshSession = primary;
                lastFailureTimeMs = 0L;
                failure = null;
                reserve(reservation, 0);
                return primary;
            } catch (Exception e) {
                lastFailureTimeMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
                if (isRunning) {
                    failure = hostKeys.mismatch() ? ErrorCode.SSH_HOST_KEY_MISMATCH
                            : authenticationRejected(e) ? ErrorCode.SSH_AUTH_REJECTED
                            : ErrorCode.SSH_TRANSPORT_FAILED;
                    VortexLogManager.logError("SSH", failure, "SSH connection failed");
                }
                throw e;
            }
        }
    }

    private static boolean authenticationRejected(Exception e) {
        // Only a local JSch result, never HTTP, a timeout or a missing banner.
        String message = e.getMessage();
        return e instanceof JSchException && message != null
                && ("Auth fail".equals(message) || message.startsWith("Auth fail for methods '"));
    }

    private void scheduleCylinderScaleOutAsync() {
        ExecutorService exec = this.threadPool;
        if (!isRunning || exec == null || exec.isShutdown()) {
            return;
        }
        if (singleSessionOnly || TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) < nextScaleAttempt
                || !standbyScaleInFlight.compareAndSet(false, true)) {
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
                } catch (Exception refused) {
                    // A server can allow the primary but deny additional logins.
                    // Keep the live session and avoid a login on every new flow.
                    if (authenticationRejected(refused) || hostKeys.mismatch()) singleSessionOnly = true;
                    nextScaleAttempt = TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) + 30_000L;
                } finally {
                    standbyScaleInFlight.set(false);
                }
            });
        } catch (Exception e) {
            standbyScaleInFlight.set(false);
        }
    }

    /**
     * Zero-downtime soft-heal of the SSH session pool:
     * Evicts any disconnected sessions and ensures at least one
     * live SSH session cylinder is ready without closing the local SOCKS5 ServerSocket.
     */
    public boolean softHealSessionPool() {
        if (!isRunning) {
            return false;
        }
        synchronized (sessionLock) {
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
            // A blocked SSH write must never hold the lock needed by all
            // channel opens. Do not clear a newer session after a stale error.
            boolean anyAlive = false;
            Session[] live;
            synchronized (sessionLock) {
                live = sessionCylinders.clone();
            }
            for (int i = 0; i < live.length; i++) {
                Session s = live[i];
                if (s == null || !s.isConnected()) continue;
                try {
                    s.sendKeepAliveMsg();
                    anyAlive = true;
                } catch (Exception dead) {
                    synchronized (sessionLock) {
                        if (sessionCylinders[i] == s) {
                            sessionCylinders[i] = null;
                            cylinderActiveChannels[i].set(0);
                        }
                    }
                    s.disconnect();
                }
            }
            if (anyAlive) {
                return true;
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
                ExecutorService pool = threadPool;
                try {
                    if (pool != null && !pool.isShutdown()) {
                        pool.execute(() -> {
                            try {
                                handleSocks5Client(client);
                            } finally {
                                closeQuietly(client);
                                activeSockets.remove(client);
                            }
                        });
                        continue;
                    }
                } catch (RejectedExecutionException full) {
                    // Close this request, keep accepting after saturation.
                }
                activeSockets.remove(client);
                closeQuietly(client);
            } catch (IOException e) {
                if (!isRunning) break;
                Log.e(TAG, "Accept error");
            }
        }
    }

    private void handleSocks5Client(Socket client) {
        ChannelDirectTCPIP channel = null;
        Reservation lease = new Reservation();
        try {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            client.setSoTimeout(LOCAL_GREETING_TIMEOUT_MS);
            // 1. SOCKS5 Greeting
            int ver = in.read();
            if (ver != 0x05) {
                return;
            }
            int nMethods = in.read();
            if (nMethods < 0) return;
            byte[] methods = new byte[nMethods];
            readFully(in, methods, nMethods);

            int method = localToken == null ? 0 : 2;
            boolean offered = false;
            for (byte m : methods) if (m == method) offered = true;
            out.write(new byte[]{5, (byte) (offered ? method : 255)});
            out.flush();
            if (!offered || (method == 2 && !authenticateLocal(in, out))) return;

            // 2. SOCKS5 Request
            byte[] reqHeader = new byte[4];
            readFully(in, reqHeader, 4);
            if (reqHeader[0] != 5 || reqHeader[2] != 0) return;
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

            client.setSoTimeout(0);
            // Both UDPGW and DNS stay inside the authenticated SSH session.
            if (cmd == HevSocks5Pipeline.SOCKS5_CMD_UDP_ASSOCIATE) {
                try (UdpRelay relay = new UdpRelay()) {
                    HevSocks5Pipeline.handleSocks5UdpAssociate(client, out, in, relay);
                }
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
                    Session session = acquireLeastLoadedCylinder(lease);
                    channel = VortexForwarding.open(session);
                    channel.setHost(destHost);
                    channel.setPort(destPort);
                    channel.setOrgIPAddress("127.0.0.1");
                    channel.setOrgPort(client.getPort());

                    SshChannelInput incoming = new SshChannelInput(MAX_CHANNEL_INPUT_BYTES);
                    channel.setOutputStream(incoming.receiver);
                    chanIn = incoming;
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
                    release(lease);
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
            java.util.concurrent.atomic.AtomicReference<ScheduledFuture<?>> pendingClose =
                    new java.util.concurrent.atomic.AtomicReference<>();
            Thread t1 = new Thread(() -> {
                try {
                    HevSocks5Pipeline.pumpAdaptiveCoalesced(finalIn, finalChanOut, totalBytesUplink);
                    // A client FIN is a half-close. Send SSH EOF and allow the
                    // remote peer to finish its reply before disconnecting.
                    finalChanOut.close();
                    if (finalChannel.isConnected() && !client.isClosed()) {
                        pendingClose.set(deadlines.schedule(finalChannel::disconnect,
                                REPLY_GRACE_SECONDS, TimeUnit.SECONDS));
                        if (client.isClosed()) pendingClose.get().cancel(false);
                    }
                } catch (IOException | RejectedExecutionException failed) {
                    closeQuietly(client);
                    finalChannel.disconnect();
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

            ScheduledFuture<?> timer = pendingClose.get();
            if (timer != null) timer.cancel(false);
            t1.join(2500);

        } catch (Exception e) {
            Log.e(TAG, "SSH SOCKS5 forward error");
        } finally {
            release(lease);
            if (channel != null) {
                try {
                    channel.disconnect();
                } catch (Exception ignored) {
                }
            }
            closeQuietly(client);
        }
    }

    private boolean authenticateLocal(InputStream in, OutputStream out) throws IOException {
        if (in.read() != 1) return false;
        int n = in.read();
        if (n <= 0) return false;
        byte[] name = new byte[n];
        readFully(in, name, n);
        n = in.read();
        if (n <= 0) return false;
        byte[] pass = new byte[n];
        readFully(in, pass, n);
        boolean valid = "vortex".equals(new String(name, StandardCharsets.US_ASCII))
                && java.security.MessageDigest.isEqual(localToken.getBytes(StandardCharsets.US_ASCII), pass);
        out.write(new byte[]{1, (byte) (valid ? 0 : 1)});
        out.flush();
        return valid;
    }

    // UDPGW is optional on the SSH server. Do not mix its packet framing
    // with DNS or retry a failed request outside the configured SSH route.
    // Reuse a DNS-over-TCP channel only within one authenticated association
    // and only for the same resolver. Never mix replies from unrelated apps.
    private final class UdpRelay implements HevSocks5Pipeline.UdpDatagramForwarder, AutoCloseable {
        private final SshUdpGateway.Association association = udpGateway.new Association();
        private final Reservation lease = new Reservation();
        private ChannelDirectTCPIP channel;
        private InputStream input;
        private OutputStream output;
        private String resolver;
        private boolean closed;

        @Override public void accept(HevSocks5Pipeline.Socks5UdpPacket packet,
                                     HevSocks5Pipeline.UdpReply reply) throws Exception {
            if (packet.port == 53) {
                HevSocks5Pipeline.UdpDatagramForwarder.super.accept(packet, reply);
            } else if (localToken != null && isRunning) {
                association.send(packet, reply);
            }
        }

        @Override public synchronized byte[] forwardDatagram(String host, int port, byte[] payload, int timeoutMs) {
            if (closed || port != 53 || payload.length < 12 || !isRunning || (payload[2] & 0x80) != 0) return null;
            // A resolver can close an otherwise healthy SSH channel between
            // queries. Only an ordinary read-only DNS query may be retried.
            boolean reuse = channel != null && host.equals(resolver)
                    && channel.isConnected() && !channel.isEOF();
            if (!reuse) reset();
            long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            int attempts = reuse && (payload[2] & 0x78) == 0 ? 2 : 1;
            for (int i = 0; i < attempts && isRunning; i++) {
                ScheduledFuture<?> timer = null;
                boolean keep = false;
                try {
                    if (channel == null) {
                        Session session = acquireLeastLoadedCylinder(lease);
                        channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
                        resolver = host;
                        channel.setHost(host);
                        channel.setPort(53);
                        channel.setOrgIPAddress("127.0.0.1");
                        channel.setOrgPort(0);
                        input = channel.getInputStream();
                        output = channel.getOutputStream();
                    }
                    int left = (int) TimeUnit.NANOSECONDS.toMillis(until - System.nanoTime());
                    if (left <= 0) return null;
                    timer = deadlines.schedule(channel::disconnect, left, TimeUnit.MILLISECONDS);
                    if (!reuse || i > 0) channel.connect(left);
                    byte[] answer = HevSocks5Pipeline.forwardUdpPayloadOverTcpStream(output, input, payload);
                    if (answer != null) {
                        if (answer.length < 12 || payload[0] != answer[0] || payload[1] != answer[1]
                                || (answer[2] & 0x80) == 0) return null;
                        keep = timer.cancel(false) && isRunning && channel.isConnected() && !channel.isEOF();
                        return answer;
                    }
                } catch (Exception failed) {
                    if (closed || !isRunning) return null;
                } finally {
                    if (timer != null) timer.cancel(false);
                    if (!keep) reset();
                }
            }
            return null;
        }

        private void reset() {
            if (channel == null && lease.index < 0) return;
            if (channel != null) channel.disconnect();
            channel = null;
            input = null;
            output = null;
            resolver = null;
            release(lease);
        }

        @Override public synchronized void close() {
            closed = true;
            association.close();
            reset();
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
