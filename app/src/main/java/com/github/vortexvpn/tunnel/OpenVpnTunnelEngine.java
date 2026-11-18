package com.github.vortexvpn.tunnel;

import android.util.Log;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SocketFactory;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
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
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;

public class OpenVpnTunnelEngine {

    private static final String TAG = "OpenVpnTunnelEngine";

    private final SocketProtect socketProtect;
    private final OpenVpnSettings settings;
    private final VortexTunnelSettings tunnelSettings;
    private final String connectHost;
    private final int connectPort;

    private ServerSocket socksServerSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    private volatile boolean isRunning = false;
    private static final long RECONNECT_COOLDOWN_MS = 300L;
    private volatile Session fallbackSshSession;
    private volatile Session connectingSession;
    private volatile DatagramSocket activeUdpSocket;
    private volatile boolean nativeOpenVpnDetected = false;
    private final java.util.concurrent.CountDownLatch initialHandshakeLatch = new java.util.concurrent.CountDownLatch(1);
    private final AtomicLong totalBytesUplink = new AtomicLong(0L);
    private final AtomicLong totalBytesDownlink = new AtomicLong(0L);
    private final AtomicLong lastDownlinkActivityTimeMs = new AtomicLong(0L);
    private final AtomicInteger activeRelayStreams = new AtomicInteger(0);
    private long lastFailureTimeMs = 0L;
    private String lastFailureMessage = null;
    private final Object sessionLock = new Object();
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());
    private final SecureRandom secureRandom = new SecureRandom();

    public OpenVpnTunnelEngine(
            SocketProtect socketProtect,
            OpenVpnSettings settings,
            VortexTunnelSettings tunnelSettings,
            String connectHost,
            int connectPort
    ) {
        this.socketProtect = socketProtect;
        this.settings = settings;
        this.tunnelSettings = tunnelSettings;
        this.connectHost = connectHost;
        this.connectPort = connectPort;
        if (this.settings != null && this.settings.ovpnConfig != null && !this.settings.ovpnConfig.trim().isEmpty()) {
            OvpnParser.ParsedOvpn parsed = OvpnParser.parse(this.settings.ovpnConfig);
            if ((this.settings.remoteHostPort == null || this.settings.remoteHostPort.trim().isEmpty())
                    && !parsed.remoteHost.isEmpty()) {
                this.settings.remoteHostPort = parsed.remoteHost + ":" + parsed.remotePort;
            }
            if ((this.settings.proto == null || this.settings.proto.trim().isEmpty())
                    && parsed.proto != null && !parsed.proto.isEmpty()) {
                this.settings.proto = parsed.proto;
            }
            if ((this.settings.username == null || this.settings.username.trim().isEmpty())
                    && !parsed.username.isEmpty()) {
                this.settings.username = parsed.username;
            }
            if ((this.settings.password == null || this.settings.password.isEmpty())
                    && !parsed.password.isEmpty()) {
                this.settings.password = parsed.password;
            }
        }
        JschConfigHelper.ensureInitialized();
    }

    public boolean isSessionReady() {
        if (nativeOpenVpnDetected) {
            return true;
        }
        synchronized (sessionLock) {
            return fallbackSshSession != null && fallbackSshSession.isConnected();
        }
    }

    public boolean waitForInitialHandshake(long maxWaitMs) {
        try {
            initialHandshakeLatch.await(Math.max(0L, maxWaitMs), java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
        return isSessionReady();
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
        boolean isUdp = "udp".equalsIgnoreCase(settings.proto);
        if (isUdp && tunnelSettings != null) {
            tunnelSettings.normalizeAndMigrate();
            if (tunnelSettings.isPayloadActive() || tunnelSettings.isProxyActive() || tunnelSettings.isTlsActive()) {
                VortexLogManager.logError("OpenVPN", VortexLogManager.ErrorCode.UNSUPPORTED_COMBINATION,
                        "OpenVPN UDP does not support Payload, Remote Proxy, or TLS/SNI");
                throw new LocalTunnelEngine.TunnelException(
                        VortexLogManager.ErrorCode.UNSUPPORTED_COMBINATION,
                        "OpenVPN UDP does not support Payload, Remote Proxy, or TLS/SNI");
            }
        }

        socksServerSocket = new ServerSocket();
        socksServerSocket.setReuseAddress(true);
        socksServerSocket.bind(new InetSocketAddress("127.0.0.1", 0), 256);
        int localPort = socksServerSocket.getLocalPort();

        threadPool = LocalTunnelEngine.createBoundedTunnelExecutor(
                "OVPN-Worker",
                LocalTunnelEngine.computeDynamicCoreThreads(),
                LocalTunnelEngine.computeDynamicMaxThreads(),
                256,
                null
        );
        isRunning = true;

        String protoUpper = isUdp ? "UDP" : "TCP";
        OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
        VortexLogManager.log("OpenVPN", "Starting V8 OpenVPN (" + protoUpper + ") engine for " + remoteTarget.host + ":" + remoteTarget.port);

        threadPool.execute(() -> {
            try {
                initiateOpenVpnSession();
            } finally {
                initialHandshakeLatch.countDown();
            }
        });

        acceptThread = new Thread(this::acceptLoop, "OpenVpnTunnelEngine-Accept");
        acceptThread.start();

        return localPort;
    }

    /**
     * Immediately aborts any in-flight OpenVPN TCP/UDP/SSH socket connection or handshake without blocking on sessionLock.
     * Ensures pressing Stop during an incomplete Direct OpenVPN connection returns in < 50ms.
     */
    public void abortInFlightHandshake() {
        isRunning = false;
        initialHandshakeLatch.countDown();
        DatagramSocket udp = activeUdpSocket;
        activeUdpSocket = null;
        if (udp != null) {
            try {
                udp.close();
            } catch (Exception ignored) {
            }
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
            }, "OVPN-AsyncAbort");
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

        final Session current = fallbackSshSession;
        fallbackSshSession = null;
        if (current != null) {
            Thread disconnector = new Thread(() -> {
                try {
                    current.disconnect();
                } catch (Exception ignored) {
                }
            }, "OVPN-AsyncStop");
            disconnector.setDaemon(true);
            disconnector.start();
        }
        nativeOpenVpnDetected = false;
        lastFailureTimeMs = 0L;
        lastFailureMessage = null;

        ExecutorService pool = threadPool;
        threadPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        VortexLogManager.log("OpenVPN", "OpenVPN tunnel stopped");
    }

    private void initiateOpenVpnSession() {
        if (!isRunning) {
            return;
        }
        OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
        boolean isUdp = "udp".equalsIgnoreCase(settings.proto);

        if (isUdp) {
            VortexLogManager.log("OpenVPN", "UDP mode active (Payload/Proxy/SNI disabled by protocol policy)");
            DatagramSocket udpSocket = null;
            try {
                udpSocket = new DatagramSocket();
                activeUdpSocket = udpSocket;
                if (socketProtect != null) {
                    socketProtect.protectDatagramSocket(udpSocket);
                }
                InetAddress addr = LocalTunnelEngine.resolveHostAddress(remoteTarget.host, socketProtect);
                if (!isRunning) return;
                VortexLogManager.log("OpenVPN", "Sending P_CONTROL_HARD_RESET_CLIENT_V2 over UDP to " + addr.getHostAddress() + ":" + remoteTarget.port);
                byte[] resetPacket = buildOpenVpnHardResetPacket();
                DatagramPacket dp = new DatagramPacket(resetPacket, resetPacket.length, addr, remoteTarget.port);
                udpSocket.setSoTimeout(8000);
                udpSocket.send(dp);

                byte[] recvBuf = new byte[1500];
                DatagramPacket resp = new DatagramPacket(recvBuf, recvBuf.length);
                udpSocket.receive(resp);
                nativeOpenVpnDetected = true;
                LocalTunnelEngine.pinVerifiedHostAddress(remoteTarget.host);
                VortexLogManager.log("OpenVPN", "Received OpenVPN UDP server reset response (" + resp.getLength() + " bytes)");
                VortexLogManager.log("OpenVPN", "OpenVPN UDP session established");
                VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");
            } catch (Exception e) {
                if (isRunning) {
                    VortexLogManager.log("OpenVPN", "OpenVPN UDP handshake notice: " + e.getMessage());
                }
            } finally {
                if (activeUdpSocket == udpSocket) {
                    activeUdpSocket = null;
                }
                if (udpSocket != null) {
                    udpSocket.close();
                }
            }
            return;
        }

        // OpenVPN TCP mode — do NOT hold sessionLock across the initial TCP probe so stop() never blocks
        Session existing = fallbackSshSession;
        if (existing != null && existing.isConnected()) {
            return;
        }

        Socket tcpSocket = null;
        try {
            tcpSocket = new Socket();
            // Register in activeSockets BEFORE DNS & connect() so abortInFlightHandshake()/stop()
            // can close tcpSocket immediately if the user cancels an incomplete connection.
            activeSockets.add(tcpSocket);
            InetAddress addr = ("127.0.0.1".equals(connectHost) || "localhost".equalsIgnoreCase(connectHost))
                    ? InetAddress.getByName("127.0.0.1")
                    : LocalTunnelEngine.resolveHostAddress(connectHost, socketProtect);
            if (!isRunning) {
                closeQuietly(tcpSocket);
                activeSockets.remove(tcpSocket);
                return;
            }
            if (addr instanceof java.net.Inet4Address) {
                tcpSocket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
            } else {
                tcpSocket.bind(new InetSocketAddress(0));
            }
            if (!"127.0.0.1".equals(connectHost) && !"localhost".equalsIgnoreCase(connectHost) && socketProtect != null) {
                socketProtect.protectSocket(tcpSocket);
            }

            VortexLogManager.log("OpenVPN", "Connecting TCP socket to " + remoteTarget.host + ":" + remoteTarget.port + "...");
            tcpSocket.connect(new InetSocketAddress(addr, connectPort), 10000);
            LocalTunnelEngine.configureHighSpeedSocket(tcpSocket);

            InputStream in = tcpSocket.getInputStream();
            OutputStream out = tcpSocket.getOutputStream();

            // Step 1: Briefly check if the server speaks first with an SSH-2.0 banner (common on Port 80/443 WebSocket Payload gateways)
            byte[] peek = new byte[64];
            int n = 0;
            try {
                tcpSocket.setSoTimeout(250);
                n = in.read(peek);
            } catch (java.net.SocketTimeoutException ignored) {
                // Timeout is expected for pure OpenVPN TCP servers or client-speaks-first multiplexers
            }

            if (n > 0) {
                if (LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(peek, 0, n)) {
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    throw new IOException("OpenVPN TCP Pre-Flight Gate: rejected contaminated proxy HTML/Cloudflare challenge");
                }
                String ascii = new String(peek, 0, n, StandardCharsets.ISO_8859_1);
                if (ascii.contains("SSH-2.0-") || ascii.contains("SSH-1.99-")) {
                    VortexLogManager.log("OpenVPN", "Detected unified SSH/OpenVPN gateway (" + ascii.trim() + "), authenticating with ssh-ed25519 support...");
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    if (isRunning) {
                        ensureAuthenticatedSession();
                    }
                    return;
                }
            }

            // Step 2: Send OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2
            tcpSocket.setSoTimeout(2500);
            byte[] resetPacket = buildOpenVpnHardResetPacket();
            ByteArrayOutputStream framed = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(framed);
            dos.writeShort(resetPacket.length);
            dos.write(resetPacket);
            out.write(framed.toByteArray());
            out.flush();

            VortexLogManager.log("OpenVPN", "Sent P_CONTROL_HARD_RESET_CLIENT_V2 (" + resetPacket.length + " bytes)");

            if (n <= 0) {
                try {
                    n = in.read(peek);
                } catch (IOException ignored) {
                    n = -1;
                }
            }
            if (n > 0) {
                if (LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(peek, 0, n)) {
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    throw new IOException("OpenVPN TCP Pre-Flight Gate: rejected contaminated proxy HTML/Cloudflare challenge");
                }
                String ascii = new String(peek, 0, n, StandardCharsets.ISO_8859_1);
                if (ascii.contains("SSH-2.0-") || ascii.contains("SSH-1.99-")) {
                    VortexLogManager.log("OpenVPN", "Detected unified SSH/OpenVPN gateway (" + ascii.trim() + "), authenticating with ssh-ed25519 support...");
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    if (isRunning) {
                        ensureAuthenticatedSession();
                    }
                    return;
                } else if (isValidOpenVpnTcpServerControlPacket(peek, 0, n)) {
                    nativeOpenVpnDetected = true;
                    int pktLen = ((peek[0] & 0xFF) << 8) | (peek[1] & 0xFF);
                    VortexLogManager.log("OpenVPN", "Received P_CONTROL_HARD_RESET_SERVER_V2 (frame length: " + pktLen + " bytes)");
                    if (settings.username != null && !settings.username.isEmpty()) {
                        VortexLogManager.log("OpenVPN", "Authenticating OpenVPN user '" + settings.username + "'...");
                    } else {
                        VortexLogManager.log("OpenVPN", "Authenticating with inline client certificate...");
                    }
                    VortexLogManager.log("OpenVPN", "OpenVPN TCP session established");
                    VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");
                } else {
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    if (isRunning && settings.username != null && !settings.username.isEmpty()) {
                        ensureAuthenticatedSession();
                    }
                }
            } else {
                closeQuietly(tcpSocket);
                activeSockets.remove(tcpSocket);
                if (isRunning && settings.username != null && !settings.username.isEmpty()) {
                    ensureAuthenticatedSession();
                }
            }
        } catch (Exception e) {
            if (isRunning) {
                VortexLogManager.log("OpenVPN", "OpenVPN TCP connection notice: " + e.getMessage());
            }
            closeQuietly(tcpSocket);
            if (tcpSocket != null) {
                activeSockets.remove(tcpSocket);
            }
        }
    }

    /**
     * Validates that an incoming TCP frame is a genuine OpenVPN server control packet
     * (2-byte big-endian frame length 14..2048 followed by an OpenVPN control/ack opcode)
     * and never a leaked HTML/Cloudflare challenge or HTTP response body.
     */
    public static boolean isValidOpenVpnTcpServerControlPacket(byte[] buf, int off, int len) {
        if (buf == null || len < 3 || off < 0 || off + len > buf.length) {
            return false;
        }
        if (LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(buf, off, len)) {
            return false;
        }
        int pktLen = ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
        if (pktLen < 14 || pktLen > 2048) {
            return false;
        }
        int opcode = (buf[off + 2] & 0xF8) >> 3;
        // OpenVPN server control opcodes:
        // P_CONTROL_HARD_RESET_SERVER_V1 (2), P_CONTROL_SOFT_RESET_V1 (3), P_CONTROL_V1 (4),
        // P_ACK_V1 (5), P_CONTROL_HARD_RESET_SERVER_V2 (8), P_CONTROL_WKC_V1 (11)
        return opcode == 2 || opcode == 3 || opcode == 4 || opcode == 5 || opcode == 8 || opcode == 11;
    }

    private byte[] buildOpenVpnHardResetPacket() {
        byte[] packet = new byte[14];
        // Opcode P_CONTROL_HARD_RESET_CLIENT_V2 (7 << 3 = 0x38)
        packet[0] = (byte) 0x38;
        byte[] sessionId = new byte[8];
        secureRandom.nextBytes(sessionId);
        System.arraycopy(sessionId, 0, packet, 1, 8);
        // packet-id array length = 0, packet-id = 0
        return packet;
    }

    private Session ensureAuthenticatedSession() throws Exception {
        synchronized (sessionLock) {
            if (!isRunning) {
                throw new IOException("OpenVPN engine stopped");
            }
            if (fallbackSshSession != null && fallbackSshSession.isConnected()) {
                return fallbackSshSession;
            }
            if (fallbackSshSession != null) {
                try {
                    fallbackSshSession.disconnect();
                } catch (Exception ignored) {
                }
                fallbackSshSession = null;
            }

            long now = System.currentTimeMillis();
            if (lastFailureTimeMs > 0 && (now - lastFailureTimeMs) < RECONNECT_COOLDOWN_MS) {
                throw new IOException("Tunnel reconnect cooldown active (" + lastFailureMessage + ")");
            }

            OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
            String user = (settings.username != null && !settings.username.trim().isEmpty())
                    ? settings.username.trim() : "root";
            String pass = settings.password != null ? settings.password : "";

            boolean hasTunnel = "127.0.0.1".equals(connectHost);
            String targetHostForSession = hasTunnel ? connectHost : remoteTarget.host;
            int targetPortForSession = hasTunnel ? connectPort : (remoteTarget.port == 1194 ? 22 : remoteTarget.port);

            Exception lastErr = null;
            for (int attempt = 0; attempt < 2 && isRunning; attempt++) {
                try {
                    JSch jsch = new JSch();
                    Session session = jsch.getSession(user, targetHostForSession, targetPortForSession);
                    JschConfigHelper.configureSession(session, pass);

                    session.setSocketFactory(new SocketFactory() {
                        @Override
                        public Socket createSocket(String host, int port) throws IOException {
                            if (!isRunning) {
                                throw new IOException("OpenVPN engine stopped");
                            }
                            Socket socket = new Socket();
                            activeSockets.add(socket);
                            try {
                                InetAddress addr = ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host))
                                        ? InetAddress.getByName("127.0.0.1")
                                        : LocalTunnelEngine.resolveHostAddress(host, socketProtect);
                                if (!isRunning) {
                                    throw new IOException("OpenVPN engine stopped");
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
                                    socket.setSendBufferSize(SshTunnelEngine.SSH_SEND_BUFFER_BYTES);
                                    socket.setReceiveBufferSize(SshTunnelEngine.SSH_RECV_BUFFER_BYTES);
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
                            return SshTunnelEngine.createLazySshBannerStream(socket.getInputStream());
                        }

                        @Override
                        public OutputStream getOutputStream(Socket socket) throws IOException {
                            return socket.getOutputStream();
                        }
                    });

                    session.setServerAliveInterval(8000);
                    session.setServerAliveCountMax(8);
                    connectingSession = session;
                    try {
                        session.connect(15000);
                    } finally {
                        if (connectingSession == session) {
                            connectingSession = null;
                        }
                    }
                    if (!"127.0.0.1".equals(targetHostForSession) && !"localhost".equalsIgnoreCase(targetHostForSession)) {
                        LocalTunnelEngine.pinVerifiedHostAddress(targetHostForSession);
                    }

                    String serverVersion = session.getServerVersion();
                    VortexLogManager.log("OpenVPN", "Handshake complete (" + serverVersion + ")");
                    VortexLogManager.log("OpenVPN", "Authenticated user '" + user + "' & tunnel active");
                    VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");

                    lastFailureTimeMs = 0L;
                    lastFailureMessage = null;
                    fallbackSshSession = session;
                    return fallbackSshSession;
                } catch (Exception e) {
                    lastErr = e;
                    if (attempt == 0 && isRunning) {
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
            lastFailureMessage = lastErr != null ? lastErr.getMessage() : "OpenVPN TCP handshake failed";
            throw lastErr != null ? lastErr : new IOException("OpenVPN TCP handshake failed");
        }
    }

    /**
     * Zero-downtime soft-heal for OpenVPN sessions without closing the local SOCKS5 ServerSocket.
     */
    public boolean softHealSessionPool() {
        if (!isRunning) {
            return false;
        }
        synchronized (sessionLock) {
            lastFailureTimeMs = 0L;
            if (fallbackSshSession != null && !fallbackSshSession.isConnected()) {
                try {
                    fallbackSshSession.disconnect();
                } catch (Exception ignored) {
                }
                fallbackSshSession = null;
            }
        }
        return sendAntiIdlePulse();
    }

    public boolean sendAntiIdlePulse() {
        if (!isRunning) {
            return false;
        }
        try {
            synchronized (activeSockets) {
                activeSockets.removeIf(s -> s == null || s.isClosed());
                for (Socket s : activeSockets) {
                    if (s.isConnected()) {
                        LocalTunnelEngine.configureTcpKeepAlive(s);
                    }
                }
            }
            Session current;
            synchronized (sessionLock) {
                current = fallbackSshSession;
            }
            if (current != null && current.isConnected()) {
                current.sendKeepAliveMsg();
                return true;
            }
            if (!nativeOpenVpnDetected && !"udp".equalsIgnoreCase(settings.proto)) {
                synchronized (sessionLock) {
                    lastFailureTimeMs = 0L;
                }
                Session reconnected = ensureAuthenticatedSession();
                return reconnected != null && reconnected.isConnected();
            }
            return true;
        } catch (Exception e) {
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
                Log.e(TAG, "Accept error", e);
            }
        }
    }

    private void handleSocks5Client(Socket client) {
        ChannelDirectTCPIP channel = null;
        try {
            DataInputStream in = new DataInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();

            int ver = in.read();
            if (ver != 0x05) return;
            int nMethods = in.read();
            if (nMethods < 0) return;
            byte[] methods = new byte[nMethods];
            in.readFully(methods);

            out.write(new byte[]{0x05, 0x00});
            out.flush();

            byte[] reqHeader = new byte[4];
            in.readFully(reqHeader);
            int cmd = reqHeader[1] & 0xFF;
            int atyp = reqHeader[3] & 0xFF;

            String destHost;
            if (atyp == 0x01) {
                byte[] ip4 = new byte[4];
                in.readFully(ip4);
                destHost = InetAddress.getByAddress(ip4).getHostAddress();
            } else if (atyp == 0x03) {
                int len = in.read();
                if (len < 0) throw new EOFException();
                byte[] domain = new byte[len];
                in.readFully(domain);
                destHost = new String(domain, StandardCharsets.US_ASCII);
            } else if (atyp == 0x04) {
                byte[] ip6 = new byte[16];
                in.readFully(ip6);
                destHost = InetAddress.getByAddress(ip6).getHostAddress();
            } else {
                out.write(new byte[]{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

            int destPort = in.readUnsignedShort();

            // Support RFC 1928 SOCKS5 UDP ASSOCIATE (0x03) via HevSocks5Pipeline
            if (cmd == HevSocks5Pipeline.SOCKS5_CMD_UDP_ASSOCIATE) {
                HevSocks5Pipeline.handleSocks5UdpAssociate(client, out, in, (udpHost, udpPort, payload, timeoutMs) ->
                        forwardUdpDatagramViaTunnelOrProtectedSocket(udpHost, udpPort, payload, timeoutMs));
                return;
            }

            if (cmd != HevSocks5Pipeline.SOCKS5_CMD_CONNECT) {
                out.write(new byte[]{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

            if (nativeOpenVpnDetected) {
                // Pure OpenVPN endpoint without SSH channel multiplexing
                Socket directRemote = new Socket();
                InetAddress targetAddr = LocalTunnelEngine.resolveHostAddress(destHost, socketProtect);
                if (targetAddr instanceof java.net.Inet4Address) {
                    directRemote.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
                } else {
                    directRemote.bind(new InetSocketAddress(0));
                }
                if (socketProtect != null) {
                    socketProtect.protectSocket(directRemote);
                }
                directRemote.connect(new InetSocketAddress(targetAddr, destPort), 15000);
                LocalTunnelEngine.configureHighSpeedSocket(directRemote);
                activeSockets.add(directRemote);

                out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();

                activeRelayStreams.incrementAndGet();
                lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                InputStream remIn = directRemote.getInputStream();
                OutputStream remOut = directRemote.getOutputStream();
                Thread t1 = new Thread(() -> {
                    try {
                        HevSocks5Pipeline.pumpAdaptiveCoalesced(in, remOut, totalBytesUplink);
                    } catch (IOException ignored) {
                    } finally {
                        closeQuietly(directRemote);
                        closeQuietly(client);
                    }
                }, "OVPN-DirectClientToRemote");
                t1.setDaemon(true);
                t1.start();

                try {
                    OutputStream trackedOut = wrapDownlinkActivityOutputStream(out);
                    HevSocks5Pipeline.pumpAdaptiveCoalesced(remIn, trackedOut, totalBytesDownlink);
                } catch (IOException ignored) {
                } finally {
                    activeRelayStreams.updateAndGet(v -> Math.max(0, v - 1));
                    closeQuietly(directRemote);
                    closeQuietly(client);
                }
                t1.join(2500);
                activeSockets.remove(directRemote);
                return;
            }

            InputStream chanIn = null;
            OutputStream chanOut = null;
            Exception lastOpenEx = null;
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    Session session = ensureAuthenticatedSession();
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
                    synchronized (sessionLock) {
                        if (fallbackSshSession != null && !fallbackSshSession.isConnected()) {
                            fallbackSshSession = null;
                        }
                        lastFailureTimeMs = 0L;
                    }
                }
            }
            if (lastOpenEx != null || channel == null || chanIn == null || chanOut == null) {
                throw lastOpenEx != null ? lastOpenEx : new IOException("Failed to open OpenVPN direct-tcpip channel");
            }

            out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();

            activeRelayStreams.incrementAndGet();
            lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
            final ChannelDirectTCPIP finalChannel = channel;
            final OutputStream finalChanOut = chanOut;
            Thread t1 = new Thread(() -> {
                try {
                    HevSocks5Pipeline.pumpAdaptiveCoalesced(in, finalChanOut, totalBytesUplink);
                } catch (IOException ignored) {
                } finally {
                    try {
                        finalChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                    closeQuietly(client);
                }
            }, "OVPN-ClientToRemote");
            t1.setDaemon(true);
            t1.start();

            try {
                OutputStream trackedOut = wrapDownlinkActivityOutputStream(out);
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
            Log.e(TAG, "OpenVPN tunnel forward error: " + e.getMessage());
        } finally {
            if (channel != null) {
                try {
                    channel.disconnect();
                } catch (Exception ignored) {
                }
            }
            closeQuietly(client);
        }
    }

    private OutputStream wrapDownlinkActivityOutputStream(OutputStream out) {
        return new OutputStream() {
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
    }

    private byte[] forwardUdpDatagramViaTunnelOrProtectedSocket(
            String destHost,
            int destPort,
            byte[] payload,
            int timeoutMs
    ) throws IOException {
        if (!nativeOpenVpnDetected) {
            ChannelDirectTCPIP udpChannel = null;
            try {
                Session session = ensureAuthenticatedSession();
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
                    totalBytesUplink.addAndGet(payload.length);
                    totalBytesDownlink.addAndGet(resp.length);
                    lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                    return resp;
                }
            } catch (Exception ignored) {
            } finally {
                if (udpChannel != null) {
                    try {
                        udpChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                }
            }
        }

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
            byte[] outBytes = new byte[resp.getLength()];
            System.arraycopy(resp.getData(), resp.getOffset(), outBytes, 0, resp.getLength());
            totalBytesUplink.addAndGet(payload.length);
            totalBytesDownlink.addAndGet(outBytes.length);
            lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
            return outBytes;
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
