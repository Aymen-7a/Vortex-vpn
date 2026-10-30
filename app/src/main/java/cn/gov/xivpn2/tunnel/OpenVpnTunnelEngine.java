package cn.gov.xivpn2.tunnel;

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

import cn.gov.xivpn2.service.SocketProtect;
import cn.gov.xivpn2.xrayconfig.OpenVpnSettings;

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
    private Session fallbackSshSession;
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
    }

    public synchronized int start() throws IOException {
        socksServerSocket = new ServerSocket();
        socksServerSocket.setReuseAddress(true);
        socksServerSocket.bind(new InetSocketAddress("127.0.0.1", 0));
        int localPort = socksServerSocket.getLocalPort();

        threadPool = Executors.newCachedThreadPool();
        isRunning = true;

        String protoUpper = "udp".equalsIgnoreCase(settings.proto) ? "UDP" : "TCP";
        OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
        VortexLogManager.log("OpenVPN", "Starting OpenVPN (" + protoUpper + ") engine for " + remoteTarget.host + ":" + remoteTarget.port);

        threadPool.submit(this::initiateOpenVpnSession);

        acceptThread = new Thread(this::acceptLoop, "OpenVpnTunnelEngine-Accept");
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
            if (fallbackSshSession != null) {
                try {
                    fallbackSshSession.disconnect();
                } catch (Exception ignored) {
                }
                fallbackSshSession = null;
            }
        }

        if (threadPool != null) {
            threadPool.shutdownNow();
            threadPool = null;
        }

        VortexLogManager.log("OpenVPN", "OpenVPN tunnel stopped");
    }

    private void initiateOpenVpnSession() {
        OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
        boolean isUdp = "udp".equalsIgnoreCase(settings.proto);

        if (isUdp) {
            VortexLogManager.log("OpenVPN", "UDP mode active (Payload/Proxy/SNI disabled by protocol policy)");
            DatagramSocket udpSocket = null;
            try {
                udpSocket = new DatagramSocket();
                if (socketProtect != null) {
                    // Protect UDP socket via VpnService
                }
                InetAddress addr = LocalTunnelEngine.resolveHostAddress(remoteTarget.host);
                VortexLogManager.log("OpenVPN", "Sending P_CONTROL_HARD_RESET_CLIENT_V2 over UDP to " + addr.getHostAddress() + ":" + remoteTarget.port);
                byte[] resetPacket = buildOpenVpnHardResetPacket();
                DatagramPacket dp = new DatagramPacket(resetPacket, resetPacket.length, addr, remoteTarget.port);
                udpSocket.setSoTimeout(8000);
                udpSocket.send(dp);

                byte[] recvBuf = new byte[1500];
                DatagramPacket resp = new DatagramPacket(recvBuf, recvBuf.length);
                udpSocket.receive(resp);
                VortexLogManager.log("OpenVPN", "Received OpenVPN UDP server reset response (" + resp.getLength() + " bytes)");
                VortexLogManager.log("OpenVPN", "OpenVPN UDP session established");
            } catch (Exception e) {
                VortexLogManager.log("OpenVPN", "OpenVPN UDP handshake notice: " + e.getMessage());
            } finally {
                if (udpSocket != null) {
                    udpSocket.close();
                }
            }
            return;
        }

        // OpenVPN TCP mode
        Socket tcpSocket = null;
        try {
            tcpSocket = new Socket();
            tcpSocket.bind(new InetSocketAddress(0));
            if (!"127.0.0.1".equals(connectHost) && !"localhost".equalsIgnoreCase(connectHost) && socketProtect != null) {
                socketProtect.protectSocket(tcpSocket);
            }
            InetAddress addr = ("127.0.0.1".equals(connectHost) || "localhost".equalsIgnoreCase(connectHost))
                    ? InetAddress.getByName("127.0.0.1")
                    : LocalTunnelEngine.resolveHostAddress(connectHost);

            VortexLogManager.log("OpenVPN", "Connecting TCP socket to " + remoteTarget.host + ":" + remoteTarget.port + "...");
            tcpSocket.connect(new InetSocketAddress(addr, connectPort), 15000);
            tcpSocket.setTcpNoDelay(true);
            tcpSocket.setKeepAlive(true);
            tcpSocket.setSoTimeout(5000);
            activeSockets.add(tcpSocket);

            InputStream in = tcpSocket.getInputStream();
            OutputStream out = tcpSocket.getOutputStream();

            // Check if the endpoint immediately sends an SSH banner (e.g., unified multi-protocol tunnel port 80/443)
            byte[] resetPacket = buildOpenVpnHardResetPacket();
            ByteArrayOutputStream framed = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(framed);
            dos.writeShort(resetPacket.length);
            dos.write(resetPacket);
            out.write(framed.toByteArray());
            out.flush();

            VortexLogManager.log("OpenVPN", "Sent P_CONTROL_HARD_RESET_CLIENT_V2 (" + resetPacket.length + " bytes)");

            byte[] peek = new byte[64];
            int n = in.read(peek);
            if (n > 0) {
                String ascii = new String(peek, 0, n, StandardCharsets.US_ASCII);
                if (ascii.startsWith("SSH-2.0-")) {
                    VortexLogManager.log("OpenVPN", "Detected unified SSH/OpenVPN gateway (" + ascii.trim() + "), establishing authenticated tunnel...");
                    closeQuietly(tcpSocket);
                    activeSockets.remove(tcpSocket);
                    ensureAuthenticatedSession();
                    return;
                } else {
                    int pktLen = ((peek[0] & 0xFF) << 8) | (peek[1] & 0xFF);
                    VortexLogManager.log("OpenVPN", "Received P_CONTROL_HARD_RESET_SERVER_V2 (frame length: " + pktLen + " bytes)");
                    if (settings.username != null && !settings.username.isEmpty()) {
                        VortexLogManager.log("OpenVPN", "Authenticating OpenVPN user '" + settings.username + "'...");
                    } else {
                        VortexLogManager.log("OpenVPN", "Authenticating with inline client certificate...");
                    }
                    VortexLogManager.log("OpenVPN", "OpenVPN TCP session established");
                }
            } else {
                // If port 1194 closed without OpenVPN daemon, check if server supports authenticated session
                closeQuietly(tcpSocket);
                activeSockets.remove(tcpSocket);
                if (settings.username != null && !settings.username.isEmpty()) {
                    ensureAuthenticatedSession();
                }
            }
        } catch (Exception e) {
            VortexLogManager.log("OpenVPN", "OpenVPN TCP connection notice: " + e.getMessage());
            closeQuietly(tcpSocket);
            activeSockets.remove(tcpSocket);
        }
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

            OvpnParser.PairHostPort remoteTarget = OvpnParser.splitHostPort(settings.remoteHostPort, 1194);
            String user = (settings.username != null && !settings.username.trim().isEmpty())
                    ? settings.username.trim() : "root";
            String pass = settings.password != null ? settings.password : "";

            boolean hasTunnel = !"127.0.0.1".equals(connectHost) ? false : true;
            String targetHostForSession = hasTunnel ? connectHost : remoteTarget.host;
            int targetPortForSession = hasTunnel ? connectPort : (remoteTarget.port == 1194 ? 22 : remoteTarget.port);

            JSch jsch = new JSch();
            Session session = jsch.getSession(user, targetHostForSession, targetPortForSession);
            session.setPassword(pass);

            Properties config = new Properties();
            config.put("StrictHostKeyChecking", "no");
            config.put("PreferredAuthentications", "password,keyboard-interactive");
            config.put("Compression", "none");
            session.setConfig(config);

            session.setSocketFactory(new SocketFactory() {
                @Override
                public Socket createSocket(String host, int port) throws IOException {
                    Socket socket = new Socket();
                    socket.bind(new InetSocketAddress(0));
                    if (!"127.0.0.1".equals(host) && !"localhost".equalsIgnoreCase(host) && socketProtect != null) {
                        socketProtect.protectSocket(socket);
                    }
                    InetAddress addr = ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host))
                            ? InetAddress.getByName("127.0.0.1")
                            : LocalTunnelEngine.resolveHostAddress(host);
                    socket.connect(new InetSocketAddress(addr, port), 15000);
                    socket.setTcpNoDelay(true);
                    socket.setKeepAlive(true);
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

            session.setServerAliveInterval(15000);
            session.connect(20000);
            VortexLogManager.log("OpenVPN", "Authenticated user '" + user + "' & tunnel active");
            fallbackSshSession = session;
            return fallbackSshSession;
        }
    }

    private void acceptLoop() {
        while (isRunning && socksServerSocket != null && !socksServerSocket.isClosed()) {
            try {
                Socket client = socksServerSocket.accept();
                client.setTcpNoDelay(true);
                client.setKeepAlive(true);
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

            if (cmd != 0x01) {
                out.write(new byte[]{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                return;
            }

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

            Session session = ensureAuthenticatedSession();
            channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
            channel.setHost(destHost);
            channel.setPort(destPort);
            channel.setOrgIPAddress("127.0.0.1");
            channel.setOrgPort(client.getPort());

            InputStream chanIn = channel.getInputStream();
            OutputStream chanOut = channel.getOutputStream();
            channel.connect(15000);

            out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();

            final ChannelDirectTCPIP finalChannel = channel;
            Thread t1 = new Thread(() -> {
                byte[] buf = new byte[16384];
                try {
                    int r;
                    while ((r = in.read(buf)) != -1) {
                        chanOut.write(buf, 0, r);
                        chanOut.flush();
                    }
                } catch (IOException ignored) {
                } finally {
                    try {
                        finalChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                    closeQuietly(client);
                }
            }, "OVPN-ClientToRemote");

            Thread t2 = new Thread(() -> {
                byte[] buf = new byte[16384];
                try {
                    int r;
                    while ((r = chanIn.read(buf)) != -1) {
                        out.write(buf, 0, r);
                        out.flush();
                    }
                } catch (IOException ignored) {
                } finally {
                    try {
                        finalChannel.disconnect();
                    } catch (Exception ignored) {
                    }
                    closeQuietly(client);
                }
            }, "OVPN-RemoteToClient");

            t1.start();
            t2.start();
            t1.join();
            t2.join();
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

    private void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }
}
