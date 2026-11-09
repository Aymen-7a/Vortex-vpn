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
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.xrayconfig.SshSettings;

public class SshTunnelEngine {

    private static final String TAG = "SshTunnelEngine";

    private final SocketProtect socketProtect;
    private final SshSettings sshSettings;
    private final VortexTunnelSettings tunnelSettings;
    private final String connectHost;
    private final int connectPort;

    private ServerSocket socksServerSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    private volatile boolean isRunning = false;
    private static final long RECONNECT_COOLDOWN_MS = 4000L;
    private Session sshSession;
    private long lastFailureTimeMs = 0L;
    private String lastFailureMessage = null;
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
        JschConfigHelper.ensureInitialized();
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

        VortexLogManager.log("SSH", "Starting SSH SOCKS5 bridge on 127.0.0.1:" + localPort);

        // Initiate background SSH handshake immediately so user sees real-time progress in Logs
        threadPool.execute(() -> {
            try {
                ensureSshSession();
            } catch (Exception e) {
                // Already logged inside ensureSshSession
            }
        });

        acceptThread = new Thread(this::acceptLoop, "SshTunnelEngine-Accept");
        acceptThread.start();

        return localPort;
    }

    public synchronized void stop() {
        isRunning = false;
        if (socksServerSocket != null) {
            try {
                socksServerSocket.close();
            } catch (IOException ignored) {
            }
            socksServerSocket = null;
        }

        if (acceptThread != null) {
            acceptThread.interrupt();
            acceptThread = null;
        }

        synchronized (activeSockets) {
            for (Socket s : activeSockets) {
                try {
                    s.close();
                } catch (IOException ignored) {
                }
            }
            activeSockets.clear();
        }

        synchronized (sessionLock) {
            if (sshSession != null) {
                try {
                    sshSession.disconnect();
                } catch (Exception ignored) {
                }
                sshSession = null;
            }
            lastFailureTimeMs = 0L;
            lastFailureMessage = null;
        }

        if (threadPool != null) {
            threadPool.shutdownNow();
            threadPool = null;
        }

        VortexLogManager.log("SSH", "SSH tunnel stopped");
    }

    private Session ensureSshSession() throws Exception {
        synchronized (sessionLock) {
            if (sshSession != null && sshSession.isConnected()) {
                return sshSession;
            }
            if (sshSession != null) {
                try {
                    sshSession.disconnect();
                } catch (Exception ignored) {
                }
                sshSession = null;
            }

            long now = System.currentTimeMillis();
            if (lastFailureTimeMs > 0 && (now - lastFailureTimeMs) < RECONNECT_COOLDOWN_MS) {
                throw new IOException("SSH reconnect cooldown active (" + lastFailureMessage + ")");
            }

            OvpnParser.PairHostPort target = OvpnParser.splitHostPort(sshSettings.hostPort, 22);
            String displayTarget = target.host + ":" + target.port;
            String user = (sshSettings.username != null && !sshSettings.username.trim().isEmpty())
                    ? sshSettings.username.trim() : "root";
            String pass = sshSettings.password != null ? sshSettings.password : "";

            VortexLogManager.log("SSH", "Connecting to SSH server " + displayTarget + " as user '" + user + "'...");

            try {
                JSch jsch = new JSch();
                Session session = jsch.getSession(user, connectHost, connectPort);
                JschConfigHelper.configureSession(session, pass);

                session.setSocketFactory(new SocketFactory() {
                    @Override
                    public Socket createSocket(String host, int port) throws IOException {
                        Socket socket = new Socket();
                        InetAddress addr = ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host))
                                ? InetAddress.getByName("127.0.0.1")
                                : LocalTunnelEngine.resolveHostAddress(host, socketProtect);
                        if (addr instanceof java.net.Inet4Address) {
                            socket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
                        } else {
                            socket.bind(new InetSocketAddress(0));
                        }
                        if (!"127.0.0.1".equals(host) && !"localhost".equalsIgnoreCase(host) && socketProtect != null) {
                            socketProtect.protectSocket(socket);
                        }
                        socket.connect(new InetSocketAddress(addr, port), 15000);
                        LocalTunnelEngine.configureHighSpeedSocket(socket);
                        activeSockets.add(socket);
                        return socket;
                    }

                    @Override
                    public InputStream getInputStream(Socket socket) throws IOException {
                        return socket.getInputStream();
                    }

                    @Override
                    public OutputStream getOutputStream(Socket socket) throws IOException {
                        return socket.getOutputStream();
                    }
                });

                session.setServerAliveInterval(8000);
                session.setServerAliveCountMax(8);
                session.connect(20000);
                if (!"127.0.0.1".equals(connectHost) && !"localhost".equalsIgnoreCase(connectHost)) {
                    LocalTunnelEngine.pinVerifiedHostAddress(connectHost);
                }

                String serverVersion = session.getServerVersion();
                VortexLogManager.log("SSH", "Handshake complete (" + serverVersion + ")");
                VortexLogManager.log("SSH", "Authenticated successfully as '" + user + "'. SSH tunnel established.");
                VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");

                lastFailureTimeMs = 0L;
                lastFailureMessage = null;
                sshSession = session;
                return sshSession;
            } catch (Exception e) {
                lastFailureTimeMs = System.currentTimeMillis();
                lastFailureMessage = e.getMessage();
                VortexLogManager.log("SSH", "SSH connection failed: " + e.getMessage());
                throw e;
            }
        }
    }

    /**
     * Sends an SSH-level keep-alive packet (SSH_MSG_GLOBAL_REQUEST "keepalive@jcraft.com")
     * or transparently reconnects the SSH session if it dropped while idle/screen-off.
     */
    public boolean sendAntiIdlePulse() {
        if (!isRunning) {
            return false;
        }
        try {
            Session current;
            synchronized (sessionLock) {
                current = sshSession;
            }
            if (current != null && current.isConnected()) {
                current.sendKeepAliveMsg();
                return true;
            }
            Session reconnected = ensureSshSession();
            return reconnected != null && reconnected.isConnected();
        } catch (Exception e) {
            Log.d(TAG, "SSH anti-idle pulse reconnecting: " + e.getMessage());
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

            if (cmd != 0x01) { // Only CONNECT (0x01) supported
                out.write(new byte[]{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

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

            Session session = ensureSshSession();
            channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
            channel.setHost(destHost);
            channel.setPort(destPort);
            channel.setOrgIPAddress("127.0.0.1");
            channel.setOrgPort(client.getPort());

            InputStream chanIn = channel.getInputStream();
            OutputStream chanOut = channel.getOutputStream();
            channel.connect(15000);

            // Send SOCKS5 Success Reply
            out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();

            final ChannelDirectTCPIP finalChannel = channel;
            Thread t1 = new Thread(() -> {
                byte[] buf = LocalTunnelEngine.acquireRelayBuffer();
                try {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        chanOut.write(buf, 0, n);
                        chanOut.flush();
                    }
                } catch (IOException ignored) {
                } finally {
                    LocalTunnelEngine.releaseRelayBuffer(buf);
                    try {
                        finalChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                    closeQuietly(client);
                }
            }, "SSH-ClientToRemote");
            t1.setDaemon(true);
            t1.start();

            // Run SSH-RemoteToClient directly on the current worker thread to halve thread creation
            byte[] buf = LocalTunnelEngine.acquireRelayBuffer();
            try {
                int n;
                while ((n = chanIn.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    out.flush();
                }
            } catch (IOException ignored) {
            } finally {
                LocalTunnelEngine.releaseRelayBuffer(buf);
                try {
                    finalChannel.disconnect();
                } catch (Exception ignored) {
                }
                closeQuietly(client);
            }

            t1.join(2500);

        } catch (Exception e) {
            Log.e(TAG, "SSH SOCKS5 forward error: " + e.getMessage());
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
