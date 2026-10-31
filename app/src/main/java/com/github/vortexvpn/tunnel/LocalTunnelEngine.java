package com.github.vortexvpn.tunnel;

import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

import com.github.vortexvpn.Utils;
import com.github.vortexvpn.service.SocketProtect;

public class LocalTunnelEngine {

    private static final String TAG = "LocalTunnelEngine";
    private static final String DEFAULT_USER_AGENT = "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
    private static final long DNS_CACHE_TTL_MS = 60_000L;
    private static final long ERROR_LOG_COOLDOWN_MS = 3_000L;

    private static class CachedDnsEntry {
        final InetAddress address;
        final long timestamp;

        CachedDnsEntry(InetAddress address, long timestamp) {
            this.address = address;
            this.timestamp = timestamp;
        }
    }

    private static final ConcurrentHashMap<String, CachedDnsEntry> dnsCache = new ConcurrentHashMap<>();

    private final SocketProtect socketProtect;
    private final VortexTunnelSettings settings;
    private final String serverHost;
    private final int serverPort;
    private final String transportNetwork;
    private final String wsHost;
    private final String wsPath;

    private ServerSocket serverSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    private volatile boolean isRunning = false;
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());
    private final SecureRandom secureRandom = new SecureRandom();
    private final Semaphore handshakeSemaphore = new Semaphore(6);
    private final AtomicBoolean firstHandshakeCompleted = new AtomicBoolean(false);
    private final AtomicBoolean firstConnectLogged = new AtomicBoolean(false);
    private final AtomicLong lastErrorLogTime = new AtomicLong(0L);

    private static class RemoteProxyInfo {
        String host;
        int port;
        String authHeader;
    }

    private static class HandshakeResult {
        final boolean isWebSocketFramed;

        HandshakeResult(boolean isWebSocketFramed) {
            this.isWebSocketFramed = isWebSocketFramed;
        }
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort) {
        this(socketProtect, settings, serverHost, serverPort, "tcp", "", "/");
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort, String transportNetwork, String wsHost, String wsPath) {
        this.socketProtect = socketProtect;
        this.settings = settings;
        this.serverHost = serverHost;
        this.serverPort = serverPort;
        this.transportNetwork = transportNetwork != null ? transportNetwork : "tcp";
        this.wsHost = wsHost != null ? wsHost : "";
        if (wsPath == null || wsPath.trim().isEmpty()) {
            this.wsPath = "/";
        } else {
            String trimmed = wsPath.trim();
            this.wsPath = trimmed.startsWith("/") ? trimmed : ("/" + trimmed);
        }
    }

    public synchronized int start() throws IOException {
        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new InetSocketAddress("127.0.0.1", 0));
        int localPort = serverSocket.getLocalPort();

        threadPool = Executors.newCachedThreadPool();
        isRunning = true;
        firstHandshakeCompleted.set(false);
        firstConnectLogged.set(false);

        acceptThread = new Thread(this::acceptLoop, "LocalTunnelEngine-Accept");
        acceptThread.start();

        Log.i(TAG, "Started LocalTunnelEngine on 127.0.0.1:" + localPort + " for " + serverHost + ":" + serverPort);
        VortexLogManager.log("Tunnel", "Engine listening on 127.0.0.1:" + localPort + " -> target " + serverHost + ":" + serverPort);
        return localPort;
    }

    public synchronized void stop() {
        isRunning = false;
        if (serverSocket != null) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
            serverSocket = null;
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

        if (threadPool != null) {
            threadPool.shutdownNow();
            threadPool = null;
        }

        Log.i(TAG, "Stopped LocalTunnelEngine");
    }

    private void acceptLoop() {
        while (isRunning && serverSocket != null && !serverSocket.isClosed()) {
            try {
                Socket clientSocket = serverSocket.accept();
                clientSocket.setTcpNoDelay(true);
                clientSocket.setKeepAlive(true);
                activeSockets.add(clientSocket);
                if (threadPool != null && !threadPool.isShutdown()) {
                    threadPool.submit(() -> {
                        try {
                            handleClient(clientSocket);
                        } finally {
                            closeQuietly(clientSocket);
                            activeSockets.remove(clientSocket);
                        }
                    });
                }
            } catch (IOException e) {
                if (!isRunning) {
                    break;
                }
                Log.e(TAG, "Error accepting client connection", e);
            }
        }
    }

    private void handleClient(Socket clientSocket) {
        Socket remoteSocket = null;
        boolean permitAcquired = false;
        try {
            handshakeSemaphore.acquire();
            permitAcquired = true;

            RemoteProxyInfo proxyInfo = parseRemoteProxy(settings.remoteProxy);
            boolean hasProxy = (proxyInfo != null && proxyInfo.host != null && !proxyInfo.host.isEmpty());

            String connectHost = hasProxy ? proxyInfo.host : serverHost;
            int connectPort = hasProxy ? proxyInfo.port : serverPort;

            boolean usePayload = settings.usePayload;
            boolean useTls = settings.useTls;
            boolean shouldLogVerbose = firstConnectLogged.compareAndSet(false, true) || !firstHandshakeCompleted.get();

            if (usePayload && !useTls) {
                // MODE A: Payload = ON, TLS = OFF
                if (shouldLogVerbose) {
                    VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort + (hasProxy ? " (Remote Proxy)" : " (Direct)"));
                }
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);

                String formattedPayload = formatPayload(settings.customPayload, serverHost, serverPort, settings.sni, proxyInfo != null ? proxyInfo.authHeader : null);
                if (shouldLogVerbose) {
                    VortexLogManager.log("Payload", "Injecting HTTP payload (" + formattedPayload.length() + " bytes)");
                }
                sendPayload(remoteSocket.getOutputStream(), formattedPayload);
                PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 8192);
                HandshakeResult hs = consumeHttpHandshakeResponses(remoteIn, remoteSocket, formattedPayload, shouldLogVerbose);
                firstHandshakeCompleted.set(true);

                handshakeSemaphore.release();
                permitAcquired = false;

                pipeTraffic(clientSocket, remoteSocket, remoteIn, hs.isWebSocketFramed);

            } else if (!usePayload && useTls) {
                // MODE B: Payload = OFF, TLS = ON
                if (shouldLogVerbose) {
                    VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort + (hasProxy ? " (Remote Proxy)" : " (Direct)"));
                }
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);

                if (hasProxy && proxyInfo.port != 443) {
                    String connectReq = "CONNECT " + serverHost + ":" + serverPort + " HTTP/1.1\r\nHost: " + serverHost + ":" + serverPort + "\r\n";
                    if (proxyInfo.authHeader != null) {
                        connectReq += "Proxy-Authorization: " + proxyInfo.authHeader + "\r\n";
                    }
                    connectReq += "\r\n";
                    remoteSocket.getOutputStream().write(connectReq.getBytes(StandardCharsets.US_ASCII));
                    remoteSocket.getOutputStream().flush();
                    PushbackInputStream proxyIn = new PushbackInputStream(remoteSocket.getInputStream(), 8192);
                    consumeHttpHandshakeResponses(proxyIn, remoteSocket, connectReq, shouldLogVerbose);
                }

                String sniHost = resolveEffectiveSni(settings.sni);
                SSLSocket sslSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                activeSockets.add(sslSocket);
                firstHandshakeCompleted.set(true);

                handshakeSemaphore.release();
                permitAcquired = false;

                PushbackInputStream sslIn = new PushbackInputStream(sslSocket.getInputStream(), 8192);
                pipeTraffic(clientSocket, sslSocket, sslIn, false);

            } else if (usePayload && useTls) {
                // MODE C: Payload = ON AND TLS = ON
                String rawPayload = settings.customPayload != null ? settings.customPayload : "";
                boolean isSubModeC2 = hasProxy && proxyInfo.port != 443 && (rawPayload.contains("[ssl_split]") || rawPayload.trim().toUpperCase(Locale.ROOT).startsWith("CONNECT"));

                if (isSubModeC2) {
                    if (shouldLogVerbose) {
                        VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort + " (Proxy -> TLS -> Payload)");
                    }
                    remoteSocket = connectRemoteSocket(connectHost, connectPort);
                    activeSockets.add(remoteSocket);

                    String stage1;
                    String stage2;
                    int splitIdx = rawPayload.indexOf("[ssl_split]");
                    if (splitIdx >= 0) {
                        stage1 = rawPayload.substring(0, splitIdx);
                        stage2 = rawPayload.substring(splitIdx + "[ssl_split]".length());
                    } else {
                        stage1 = "CONNECT " + serverHost + ":" + serverPort + " HTTP/1.1\r\nHost: " + serverHost + ":" + serverPort + "\r\n\r\n";
                        stage2 = rawPayload;
                    }

                    String formattedStage1 = formatPayload(stage1, serverHost, serverPort, settings.sni, proxyInfo.authHeader);
                    sendPayload(remoteSocket.getOutputStream(), formattedStage1);
                    PushbackInputStream stage1In = new PushbackInputStream(remoteSocket.getInputStream(), 8192);
                    consumeHttpHandshakeResponses(stage1In, remoteSocket, formattedStage1, shouldLogVerbose);

                    String sniHost = resolveEffectiveSni(settings.sni);
                    SSLSocket sslSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                    activeSockets.add(sslSocket);

                    String formattedStage2 = formatPayload(stage2, serverHost, serverPort, settings.sni, null);
                    if (shouldLogVerbose) {
                        VortexLogManager.log("Payload", "Injecting HTTP payload (" + formattedStage2.length() + " bytes)");
                    }
                    sendPayload(sslSocket.getOutputStream(), formattedStage2);
                    PushbackInputStream sslIn = new PushbackInputStream(sslSocket.getInputStream(), 8192);
                    HandshakeResult hs = consumeHttpHandshakeResponses(sslIn, sslSocket, formattedStage2, shouldLogVerbose);
                    firstHandshakeCompleted.set(true);

                    handshakeSemaphore.release();
                    permitAcquired = false;

                    pipeTraffic(clientSocket, sslSocket, sslIn, hs.isWebSocketFramed);

                } else {
                    // Sub-mode C1 with automatic fallback
                    boolean tlsHandshakeSucceeded = false;
                    SSLSocket sslSocket = null;

                    try {
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort + (hasProxy ? " (Remote Proxy)" : " (Direct)"));
                        }
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);

                        String sniHost = resolveEffectiveSni(settings.sni);
                        sslSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                        activeSockets.add(sslSocket);
                        tlsHandshakeSucceeded = true;
                    } catch (SSLException sslEx) {
                        if (hasProxy && proxyInfo.port != 443) {
                            Log.w(TAG, "Direct TLS to proxy failed, attempting plaintext upgrade fallback: " + sslEx.getMessage());
                            closeQuietly(remoteSocket);
                            activeSockets.remove(remoteSocket);
                            remoteSocket = null;
                        } else {
                            throw sslEx;
                        }
                    }

                    if (tlsHandshakeSucceeded && sslSocket != null) {
                        String formattedPayload = formatPayload(settings.customPayload, serverHost, serverPort, settings.sni, proxyInfo != null ? proxyInfo.authHeader : null);
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Payload", "Injecting HTTP payload (" + formattedPayload.length() + " bytes)");
                        }
                        sendPayload(sslSocket.getOutputStream(), formattedPayload);
                        PushbackInputStream sslIn = new PushbackInputStream(sslSocket.getInputStream(), 8192);
                        HandshakeResult hs = consumeHttpHandshakeResponses(sslIn, sslSocket, formattedPayload, shouldLogVerbose);
                        firstHandshakeCompleted.set(true);

                        handshakeSemaphore.release();
                        permitAcquired = false;

                        pipeTraffic(clientSocket, sslSocket, sslIn, hs.isWebSocketFramed);
                    } else {
                        // Fallback: Plaintext payload to proxy first, consume response, then wrap upgraded socket in SSL
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);

                        String formattedPayload = formatPayload(settings.customPayload, serverHost, serverPort, settings.sni, proxyInfo.authHeader);
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Payload", "Injecting HTTP payload (" + formattedPayload.length() + " bytes)");
                        }
                        sendPayload(remoteSocket.getOutputStream(), formattedPayload);
                        PushbackInputStream plainIn = new PushbackInputStream(remoteSocket.getInputStream(), 8192);
                        consumeHttpHandshakeResponses(plainIn, remoteSocket, formattedPayload, shouldLogVerbose);

                        String sniHost = resolveEffectiveSni(settings.sni);
                        SSLSocket upgradedSsl = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                        activeSockets.add(upgradedSsl);
                        firstHandshakeCompleted.set(true);

                        handshakeSemaphore.release();
                        permitAcquired = false;

                        PushbackInputStream sslIn = new PushbackInputStream(upgradedSsl.getInputStream(), 8192);
                        pipeTraffic(clientSocket, upgradedSsl, sslIn, false);
                    }
                }

            } else {
                // Neither chip active (e.g. Remote Proxy only):
                if (shouldLogVerbose) {
                    VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort + (hasProxy ? " (Remote Proxy)" : " (Direct)"));
                }
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);
                PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 8192);
                if (hasProxy) {
                    String connectReq = "CONNECT " + serverHost + ":" + serverPort + " HTTP/1.1\r\nHost: " + serverHost + ":" + serverPort + "\r\n";
                    if (proxyInfo.authHeader != null) {
                        connectReq += "Proxy-Authorization: " + proxyInfo.authHeader + "\r\n";
                    }
                    connectReq += "\r\n";
                    remoteSocket.getOutputStream().write(connectReq.getBytes(StandardCharsets.US_ASCII));
                    remoteSocket.getOutputStream().flush();
                    consumeHttpHandshakeResponses(remoteIn, remoteSocket, connectReq, shouldLogVerbose);
                }
                firstHandshakeCompleted.set(true);

                handshakeSemaphore.release();
                permitAcquired = false;

                pipeTraffic(clientSocket, remoteSocket, remoteIn, false);
            }

        } catch (Exception e) {
            Log.e(TAG, "Tunnel session failed: " + e.getMessage(), e);
            long now = System.currentTimeMillis();
            long prev = lastErrorLogTime.get();
            if (now - prev >= ERROR_LOG_COOLDOWN_MS && lastErrorLogTime.compareAndSet(prev, now)) {
                VortexLogManager.log("Tunnel", "Error: " + e.getMessage());
            }
        } finally {
            if (permitAcquired) {
                handshakeSemaphore.release();
            }
            closeQuietly(remoteSocket);
            activeSockets.remove(remoteSocket);
        }
    }

    private String resolveEffectiveSni(String configuredSni) {
        if (configuredSni != null && !configuredSni.trim().isEmpty()) {
            return configuredSni.trim();
        }
        if (wsHost != null && !wsHost.trim().isEmpty()) {
            return wsHost.trim();
        }
        return serverHost;
    }

    private Socket connectRemoteSocket(String host, int port) throws IOException {
        InetAddress targetAddress = resolveHostAddress(host);
        Socket socket = new Socket();
        // Bind before protectSocket so the native file descriptor is allocated in Android's SocketImpl
        socket.bind(new InetSocketAddress(0));
        if (socketProtect != null) {
            socketProtect.protectSocket(socket);
        }
        socket.connect(new InetSocketAddress(targetAddress, port), 15000);
        socket.setTcpNoDelay(true);
        socket.setKeepAlive(true);
        return socket;
    }

    public static InetAddress resolveHostAddress(String host) throws IOException {
        if (host == null || host.isEmpty()) {
            throw new IOException("Empty host");
        }
        long now = System.currentTimeMillis();
        CachedDnsEntry cached = dnsCache.get(host);
        if (cached != null && (now - cached.timestamp) < DNS_CACHE_TTL_MS) {
            return cached.address;
        }

        InetAddress[] addresses = InetAddress.getAllByName(host);
        InetAddress selected = addresses[0];
        for (InetAddress addr : addresses) {
            if (addr instanceof Inet4Address) {
                selected = addr;
                break;
            }
        }
        dnsCache.put(host, new CachedDnsEntry(selected, now));
        return selected;
    }

    private SSLSocket wrapInTls(Socket plainSocket, String host, int port, String sniHost, String tlsVersion, boolean allowInsecure, boolean shouldLogVerbose) throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLS");
        TrustManager[] trustManagers;
        if (allowInsecure) {
            trustManagers = Utils.trustAllCerts;
        } else {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            trustManagers = tmf.getTrustManagers();
        }
        sslContext.init(null, trustManagers, new SecureRandom());

        SSLSocketFactory factory = sslContext.getSocketFactory();
        SSLSocket sslSocket = (SSLSocket) factory.createSocket(plainSocket, host, port, true);

        if ("TLSv1.3".equalsIgnoreCase(tlsVersion)) {
            sslSocket.setEnabledProtocols(new String[]{"TLSv1.3"});
        } else if ("TLSv1.2".equalsIgnoreCase(tlsVersion)) {
            sslSocket.setEnabledProtocols(new String[]{"TLSv1.2"});
        } else {
            try {
                sslSocket.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            } catch (Exception ignored) {
                sslSocket.setEnabledProtocols(new String[]{"TLSv1.2"});
            }
        }

        SSLParameters sslParams = sslSocket.getSSLParameters();
        String effectiveSni = (sniHost != null && !sniHost.isEmpty()) ? sniHost : host;
        try {
            sslParams.setServerNames(Collections.singletonList(new SNIHostName(effectiveSni)));
        } catch (IllegalArgumentException ignored) {
            // effectiveSni might be an IP literal or contain underscores
        }
        sslSocket.setSSLParameters(sslParams);

        if (shouldLogVerbose) {
            VortexLogManager.log("TLS", "Starting TLS handshake (SNI: " + effectiveSni + ", Version: " + (tlsVersion != null ? tlsVersion : "Default") + ")");
        }
        sslSocket.startHandshake();
        if (shouldLogVerbose) {
            VortexLogManager.log("TLS", "TLS handshake succeeded (" + sslSocket.getSession().getProtocol() + " / " + sslSocket.getSession().getCipherSuite() + ")");
        }
        return sslSocket;
    }

    public String formatPayload(String rawPayload, String sHost, int sPort, String sniHost, String proxyAuthHeader) {
        String effectiveSni = resolveEffectiveSni(sniHost);
        String effectiveHost = (wsHost != null && !wsHost.trim().isEmpty()) ? wsHost.trim() : sHost;
        String effectivePath = (wsPath != null && !wsPath.trim().isEmpty()) ? wsPath.trim() : "/";
        if (!effectivePath.startsWith("/")) {
            effectivePath = "/" + effectivePath;
        }

        if (rawPayload == null || rawPayload.trim().isEmpty()) {
            rawPayload = "GET " + effectivePath + " HTTP/1.1\r\n"
                    + "Host: " + effectiveHost + "\r\n"
                    + "Upgrade: websocket\r\n"
                    + "Connection: Upgrade\r\n"
                    + "User-Agent: [ua]\r\n\r\n";
        }

        String p = rawPayload;

        p = replaceIgnoreCase(p, "[host_port]", sHost + ":" + sPort);
        p = replaceIgnoreCase(p, "[server_host]", sHost);
        p = replaceIgnoreCase(p, "[host]", effectiveHost);
        p = replaceIgnoreCase(p, "[port]", String.valueOf(sPort));
        p = replaceIgnoreCase(p, "[sni]", effectiveSni);
        p = replaceIgnoreCase(p, "[ws_host]", effectiveHost);
        p = replaceIgnoreCase(p, "[ws_path]", effectivePath);
        p = replaceIgnoreCase(p, "[path]", effectivePath);
        p = replaceIgnoreCase(p, "[protocol]", "HTTP/1.1");
        p = replaceIgnoreCase(p, "[ua]", DEFAULT_USER_AGENT);
        p = replaceIgnoreCase(p, "[user-agent]", DEFAULT_USER_AGENT);
        p = replaceIgnoreCase(p, "[crlf]", "\r\n");
        p = replaceIgnoreCase(p, "[lf]", "\n");
        p = replaceIgnoreCase(p, "[cr]", "\r");

        // Normalize any bare LF or CR into standard HTTP CRLF
        p = p.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n");

        if (proxyAuthHeader != null && !proxyAuthHeader.isEmpty()) {
            if (!p.toLowerCase(Locale.ROOT).contains("proxy-authorization")) {
                int firstCrlf = p.indexOf("\r\n");
                if (firstCrlf >= 0) {
                    p = p.substring(0, firstCrlf + 2) + "Proxy-Authorization: " + proxyAuthHeader + "\r\n" + p.substring(firstCrlf + 2);
                } else {
                    p += "\r\nProxy-Authorization: " + proxyAuthHeader;
                }
            }
        }

        // Strip trailing CRLFs and trailing split tags at the very end of the payload so headers are never appended after a trailing [split]
        Pattern trailingSplitOrCrlf = Pattern.compile("(?i)(\\r\\n|\\[split\\]|\\[delay_split\\]|\\[instant_split\\]|\\s)+$");
        p = trailingSplitOrCrlf.matcher(p).replaceFirst("");

        // Normalize [crlf][split][crlf]GET -> [crlf][crlf][split]GET so multi-request blocks are cleanly separated by \r\n\r\n
        p = Pattern.compile("(?i)\\r\\n(\\[(?:split|delay_split|instant_split)\\])\\r\\n(?=[A-Z-]+\\s+)")
                .matcher(p)
                .replaceAll("\r\n\r\n$1");

        // Locate the start of the final HTTP request block
        int lastDoubleCrlf = p.lastIndexOf("\r\n\r\n");
        String prefix = (lastDoubleCrlf >= 0) ? p.substring(0, lastDoubleCrlf + 4) : "";
        String finalBlock = (lastDoubleCrlf >= 0) ? p.substring(lastDoubleCrlf + 4) : p;

        // If the outbound has a non-root WebSocket path (e.g. /44504/ntls) and the final request line targets "/", upgrade "/" to effectivePath
        if (!"/".equals(effectivePath) && !finalBlock.contains(effectivePath)) {
            Pattern rootReqLine = Pattern.compile("(?m)^((?:\\s*\\[[a-zA-Z_]+\\]\\s*)*)([A-Z-]+)\\s+/\\s+(HTTP/1\\.[01])");
            Matcher m = rootReqLine.matcher(finalBlock);
            int lastStart = -1;
            int lastEnd = -1;
            String lastReplacement = null;
            while (m.find()) {
                lastStart = m.start();
                lastEnd = m.end();
                String splitTag = m.group(1) != null ? m.group(1) : "";
                lastReplacement = splitTag + m.group(2) + " " + effectivePath + " " + m.group(3);
            }
            if (lastStart >= 0 && lastReplacement != null) {
                finalBlock = finalBlock.substring(0, lastStart) + lastReplacement + finalBlock.substring(lastEnd);
            }
        }

        // If the final request block is a WebSocket Upgrade, ensure RFC 6455 handshake headers are present
        String finalBlockLower = finalBlock.toLowerCase(Locale.ROOT);
        if (finalBlockLower.contains("upgrade: websocket") || "ws".equalsIgnoreCase(transportNetwork) || "httpupgrade".equalsIgnoreCase(transportNetwork)) {
            if (!finalBlockLower.contains("upgrade:")) {
                finalBlock += "\r\nUpgrade: websocket";
            }
            if (!finalBlockLower.contains("connection:")) {
                finalBlock += "\r\nConnection: Upgrade";
            }
            if (!finalBlockLower.contains("sec-websocket-key:")) {
                byte[] wsKeyBytes = new byte[16];
                secureRandom.nextBytes(wsKeyBytes);
                String wsKey = Base64.encodeToString(wsKeyBytes, Base64.NO_WRAP);
                finalBlock += "\r\nSec-WebSocket-Key: " + wsKey;
            }
            if (!finalBlockLower.contains("sec-websocket-version:")) {
                finalBlock += "\r\nSec-WebSocket-Version: 13";
            }
        }

        p = prefix + finalBlock + "\r\n\r\n";
        return p;
    }

    private void sendPayload(OutputStream out, String payload) throws IOException, InterruptedException {
        Pattern splitPattern = Pattern.compile("(?i)(\\[split\\]|\\[delay_split\\]|\\[instant_split\\])");
        Matcher matcher = splitPattern.matcher(payload);

        int lastIndex = 0;
        while (matcher.find()) {
            String segment = payload.substring(lastIndex, matcher.start());
            String delimiter = matcher.group(1);
            lastIndex = matcher.end();

            if (!segment.isEmpty()) {
                writeSegment(out, segment);
            }

            if ("[instant_split]".equalsIgnoreCase(delimiter)) {
                out.flush();
            } else {
                out.flush();
                Thread.sleep(150);
            }
        }

        if (lastIndex < payload.length()) {
            writeSegment(out, payload.substring(lastIndex));
        }
        out.flush();
    }

    private void writeSegment(OutputStream out, String segment) throws IOException, InterruptedException {
        byte[] data = segment.getBytes(StandardCharsets.UTF_8);
        if (settings.fragmentEnabled && settings.payloadFragmentation) {
            sendFragmented(out, data);
        } else {
            out.write(data);
            out.flush();
        }
    }

    private void sendFragmented(OutputStream out, byte[] data) throws IOException, InterruptedException {
        int offset = 0;
        Random rnd = new Random();
        int minLen = parseRangeMin(settings.fragmentLength, 100);
        int maxLen = parseRangeMax(settings.fragmentLength, 200);
        int minInterval = parseRangeMin(settings.fragmentInterval, 10);
        int maxInterval = parseRangeMax(settings.fragmentInterval, 20);

        while (offset < data.length) {
            int span = (maxLen > minLen) ? (maxLen - minLen + 1) : 1;
            int chunkSize = minLen + rnd.nextInt(span);
            if (offset + chunkSize > data.length) {
                chunkSize = data.length - offset;
            }
            out.write(data, offset, chunkSize);
            out.flush();
            offset += chunkSize;

            if (offset < data.length) {
                int intSpan = (maxInterval > minInterval) ? (maxInterval - minInterval + 1) : 1;
                int delay = minInterval + rnd.nextInt(intSpan);
                if (delay > 0) {
                    Thread.sleep(delay);
                }
            }
        }
    }

    private int countHttpRequests(String formattedPayload) {
        if (formattedPayload == null || formattedPayload.isEmpty()) return 1;
        String clean = formattedPayload.replaceAll("(?i)(\\[split\\]|\\[delay_split\\]|\\[instant_split\\])", "");
        String[] blocks = clean.split("\r\n\r\n");
        int count = 0;
        for (String block : blocks) {
            if (!block.trim().isEmpty()) {
                count++;
            }
        }
        return Math.max(1, count);
    }

    private HandshakeResult consumeHttpHandshakeResponses(PushbackInputStream in, Socket remoteSocket, String formattedPayload, boolean shouldLogVerbose) throws IOException {
        int expectedRequests = countHttpRequests(formattedPayload);
        boolean hasWsAccept = false;

        for (int r = 0; r < expectedRequests; r++) {
            String headerStr = readSingleHttpHeader(in);
            String firstLine = headerStr.contains("\r\n") ? headerStr.substring(0, headerStr.indexOf("\r\n")) : headerStr;
            if (shouldLogVerbose) {
                VortexLogManager.log("HTTP", "Server response: " + firstLine);
            }
            String lowerHeader = headerStr.toLowerCase(Locale.ROOT);
            if (lowerHeader.contains("sec-websocket-accept:")) {
                hasWsAccept = true;
            }

            if (headerStr.contains(" 101 ") || headerStr.contains("101 Switching") || headerStr.contains("200 Connection established")) {
                // If this was an early request in a multi-request payload, check if a second HTTP response immediately follows
                if (r < expectedRequests - 1) {
                    hasWsAccept |= consumeOptionalTrailingHttpResponses(in, remoteSocket, shouldLogVerbose);
                }
                return new HandshakeResult(hasWsAccept);
            }

            if (r == expectedRequests - 1) {
                if (headerStr.contains(" 200 ") || headerStr.startsWith("HTTP/1.1 200") || headerStr.startsWith("HTTP/1.0 200")) {
                    return new HandshakeResult(hasWsAccept);
                }
                throw new IOException("Unexpected HTTP handshake status: " + firstLine);
            }

            // Consume intermediate response body before reading next HTTP response
            long contentLength = parseContentLength(headerStr);
            if (contentLength > 0 && contentLength < 262144) {
                discardBytes(in, contentLength);
            } else if (lowerHeader.contains("transfer-encoding: chunked")) {
                consumeChunkedBody(in);
            } else {
                // Advance to the start of the next "HTTP/1." response if an unchunked body without Content-Length was sent
                skipUntilNextHttpHeader(in);
            }
        }
        return new HandshakeResult(hasWsAccept);
    }

    private boolean consumeOptionalTrailingHttpResponses(PushbackInputStream in, Socket remoteSocket, boolean shouldLogVerbose) {
        boolean foundWsAccept = false;
        int prevTimeout = 0;
        try {
            prevTimeout = remoteSocket.getSoTimeout();
            remoteSocket.setSoTimeout(250);
            while (peekStartsWithHttp(in)) {
                String headerStr = readSingleHttpHeader(in);
                String firstLine = headerStr.contains("\r\n") ? headerStr.substring(0, headerStr.indexOf("\r\n")) : headerStr;
                if (shouldLogVerbose) {
                    VortexLogManager.log("HTTP", "Server response: " + firstLine);
                }
                String lowerHeader = headerStr.toLowerCase(Locale.ROOT);
                if (lowerHeader.contains("sec-websocket-accept:")) {
                    foundWsAccept = true;
                }
                if (!headerStr.contains(" 101 ") && !headerStr.contains("101 Switching")) {
                    long contentLength = parseContentLength(headerStr);
                    if (contentLength > 0 && contentLength < 262144) {
                        discardBytes(in, contentLength);
                    } else if (lowerHeader.contains("transfer-encoding: chunked")) {
                        consumeChunkedBody(in);
                    }
                }
            }
        } catch (IOException ignored) {
            // Timeout or no additional HTTP response immediately buffered
        } finally {
            try {
                remoteSocket.setSoTimeout(prevTimeout);
            } catch (IOException ignored) {
            }
        }
        return foundWsAccept;
    }

    private boolean peekStartsWithHttp(PushbackInputStream in) throws IOException {
        byte[] peek = new byte[5];
        int read = 0;
        while (read < 5) {
            int b;
            try {
                b = in.read();
            } catch (SocketTimeoutException e) {
                if (read > 0) {
                    in.unread(peek, 0, read);
                }
                throw e;
            }
            if (b == -1) {
                if (read > 0) {
                    in.unread(peek, 0, read);
                }
                return false;
            }
            peek[read++] = (byte) b;
            // Quick exit on first byte if it cannot be 'H'
            if (read == 1 && peek[0] != 'H') {
                in.unread(peek, 0, 1);
                return false;
            }
        }
        boolean isHttp = (peek[0] == 'H' && peek[1] == 'T' && peek[2] == 'T' && peek[3] == 'P' && peek[4] == '/');
        in.unread(peek, 0, read);
        return isHttp;
    }

    private void skipUntilNextHttpHeader(PushbackInputStream in) throws IOException {
        // Scan until we see "HTTP/" at the start of the next response
        int state = 0;
        int scanned = 0;
        while (scanned < 262144) {
            int b = in.read();
            if (b == -1) {
                throw new EOFException("Remote server closed connection before final HTTP response");
            }
            scanned++;
            if (state == 0 && b == 'H') state = 1;
            else if (state == 1 && b == 'T') state = 2;
            else if (state == 2 && b == 'T') state = 3;
            else if (state == 3 && b == 'P') state = 4;
            else if (state == 4 && b == '/') {
                in.unread(new byte[]{'H', 'T', 'T', 'P', '/'});
                return;
            } else if (b == 'H') {
                state = 1;
            } else {
                state = 0;
            }
        }
    }

    private String readSingleHttpHeader(InputStream in) throws IOException {
        ByteArrayOutputStream headerBuf = new ByteArrayOutputStream();
        int matched = 0;
        int b;
        while ((b = in.read()) != -1) {
            headerBuf.write(b);
            if (headerBuf.size() > 65536) {
                throw new IOException("HTTP response header too large");
            }
            if ((matched == 0 || matched == 2) && b == '\r') {
                matched++;
            } else if ((matched == 1 || matched == 3) && b == '\n') {
                matched++;
                if (matched == 4) {
                    break;
                }
            } else if (b == '\r') {
                matched = 1;
            } else {
                matched = 0;
            }
        }

        if (headerBuf.size() == 0 && b == -1) {
            throw new IOException("Remote server closed connection before HTTP handshake response");
        }
        return headerBuf.toString(StandardCharsets.ISO_8859_1.name());
    }

    private void discardBytes(InputStream in, long count) throws IOException {
        long remaining = count;
        byte[] buf = new byte[4096];
        while (remaining > 0) {
            int toRead = (int) Math.min(buf.length, remaining);
            int n = in.read(buf, 0, toRead);
            if (n == -1) {
                throw new EOFException("Unexpected EOF while discarding HTTP response body");
            }
            remaining -= n;
        }
    }

    private void consumeChunkedBody(InputStream in) throws IOException {
        while (true) {
            String line = readAsciiLineCrlf(in);
            String hex = line.split(";")[0].trim();
            if (hex.isEmpty()) continue;
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                break;
            }
            if (chunkSize == 0) {
                // Consume trailing CRLF after 0-chunk
                readAsciiLineCrlf(in);
                break;
            }
            discardBytes(in, chunkSize);
            // Consume CRLF after chunk data
            readAsciiLineCrlf(in);
        }
    }

    private String readAsciiLineCrlf(InputStream in) throws IOException {
        ByteArrayOutputStream lineBuf = new ByteArrayOutputStream();
        int prev = -1;
        int b;
        while ((b = in.read()) != -1) {
            if (prev == '\r' && b == '\n') {
                byte[] bytes = lineBuf.toByteArray();
                return new String(bytes, 0, Math.max(0, bytes.length - 1), StandardCharsets.US_ASCII);
            }
            lineBuf.write(b);
            prev = b;
            if (lineBuf.size() > 4096) break;
        }
        return lineBuf.toString(StandardCharsets.US_ASCII.name());
    }

    private long parseContentLength(String headers) {
        Pattern pattern = Pattern.compile("(?i)Content-Length:\\s*(\\d+)");
        Matcher matcher = pattern.matcher(headers);
        if (matcher.find()) {
            try {
                return Long.parseLong(matcher.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        return 0;
    }

    private void pipeTraffic(Socket clientSocket, Socket remoteSocket, PushbackInputStream remoteIn, boolean isWebSocketFramed) throws InterruptedException {
        if (isWebSocketFramed) {
            pipeWebSocketFramed(clientSocket, remoteSocket, remoteIn);
        } else {
            pipeBidirectional(clientSocket, remoteSocket, remoteIn);
        }
    }

    private void pipeBidirectional(Socket clientSocket, Socket remoteSocket, PushbackInputStream remoteIn) throws InterruptedException {
        Thread t1 = new Thread(() -> {
            byte[] buffer = new byte[16384];
            try {
                InputStream in = clientSocket.getInputStream();
                OutputStream out = remoteSocket.getOutputStream();
                int n;
                while ((n = in.read(buffer)) != -1) {
                    out.write(buffer, 0, n);
                    out.flush();
                }
            } catch (IOException ignored) {
            } finally {
                closeQuietly(clientSocket);
                closeQuietly(remoteSocket);
            }
        }, "Pipe-ClientToRemote");

        Thread t2 = new Thread(() -> {
            byte[] buffer = new byte[16384];
            try {
                OutputStream out = clientSocket.getOutputStream();
                stripLeadingHttpHeaders(remoteIn);
                int n;
                while ((n = remoteIn.read(buffer)) != -1) {
                    out.write(buffer, 0, n);
                    out.flush();
                }
            } catch (IOException ignored) {
            } finally {
                closeQuietly(remoteSocket);
                closeQuietly(clientSocket);
            }
        }, "Pipe-RemoteToClient");

        t1.start();
        t2.start();
        t1.join();
        t2.join();
    }

    private void stripLeadingHttpHeaders(PushbackInputStream in) throws IOException {
        while (peekStartsWithHttp(in)) {
            String headerStr = readSingleHttpHeader(in);
            String lowerHeader = headerStr.toLowerCase(Locale.ROOT);
            if (!headerStr.contains(" 101 ") && !headerStr.contains("101 Switching")) {
                long contentLength = parseContentLength(headerStr);
                if (contentLength > 0 && contentLength < 262144) {
                    discardBytes(in, contentLength);
                } else if (lowerHeader.contains("transfer-encoding: chunked")) {
                    consumeChunkedBody(in);
                }
            }
        }
    }

    /**
     * Bridges raw TCP stream from local Xray client <-> RFC 6455 WebSocket frames on remoteSocket.
     */
    private void pipeWebSocketFramed(Socket clientSocket, Socket remoteSocket, PushbackInputStream in) throws InterruptedException {
        final Object remoteWriteLock = new Object();

        Thread clientToRemote = new Thread(() -> {
            byte[] buffer = new byte[16384];
            byte[] maskKey = new byte[4];
            try {
                InputStream clientIn = clientSocket.getInputStream();
                OutputStream out = remoteSocket.getOutputStream();
                int n;
                while ((n = clientIn.read(buffer)) != -1) {
                    secureRandom.nextBytes(maskKey);
                    byte[] frame = buildMaskedWebSocketFrame((byte) 0x82, buffer, 0, n, maskKey);
                    synchronized (remoteWriteLock) {
                        out.write(frame);
                        out.flush();
                    }
                }
            } catch (IOException ignored) {
            } finally {
                closeQuietly(clientSocket);
                closeQuietly(remoteSocket);
            }
        }, "WS-ClientToRemote");

        Thread remoteToClient = new Thread(() -> {
            try {
                OutputStream clientOut = clientSocket.getOutputStream();
                OutputStream remoteOut = remoteSocket.getOutputStream();
                stripLeadingHttpHeaders(in);

                byte[] header2 = new byte[2];
                byte[] maskKey = new byte[4];
                byte[] chunkBuf = new byte[16384];

                while (true) {
                    if (!readFullyOrEof(in, header2, 2)) {
                        break;
                    }
                    int b0 = header2[0] & 0xFF;
                    int b1 = header2[1] & 0xFF;
                    int opcode = b0 & 0x0F;
                    boolean masked = (b1 & 0x80) != 0;
                    long payloadLen = b1 & 0x7F;

                    if (payloadLen == 126) {
                        byte[] ext2 = new byte[2];
                        readFully(in, ext2, 2);
                        payloadLen = ((ext2[0] & 0xFF) << 8) | (ext2[1] & 0xFF);
                    } else if (payloadLen == 127) {
                        byte[] ext8 = new byte[8];
                        readFully(in, ext8, 8);
                        payloadLen = 0;
                        for (int i = 0; i < 8; i++) {
                            payloadLen = (payloadLen << 8) | (ext8[i] & 0xFF);
                        }
                    }

                    if (masked) {
                        readFully(in, maskKey, 4);
                    }

                    if (opcode == 0x0 || opcode == 0x1 || opcode == 0x2) {
                        // Data frame (Continuation, Text, or Binary)
                        long remaining = payloadLen;
                        long maskOffset = 0;
                        while (remaining > 0) {
                            int toRead = (int) Math.min(chunkBuf.length, remaining);
                            int r = in.read(chunkBuf, 0, toRead);
                            if (r == -1) {
                                throw new EOFException("Unexpected EOF in WebSocket data frame");
                            }
                            if (masked) {
                                for (int i = 0; i < r; i++) {
                                    chunkBuf[i] ^= maskKey[(int) ((maskOffset + i) & 3)];
                                }
                                maskOffset += r;
                            }
                            clientOut.write(chunkBuf, 0, r);
                            remaining -= r;
                        }
                        clientOut.flush();
                    } else if (opcode == 0x8) {
                        // Close frame
                        if (payloadLen > 0 && payloadLen <= 4096) {
                            discardBytes(in, payloadLen);
                        }
                        break;
                    } else if (opcode == 0x9) {
                        // Ping frame -> reply with Pong (0x8A)
                        int pingLen = (int) Math.min(payloadLen, 125);
                        byte[] pingData = new byte[pingLen];
                        if (pingLen > 0) {
                            readFully(in, pingData, pingLen);
                            if (masked) {
                                for (int i = 0; i < pingLen; i++) {
                                    pingData[i] ^= maskKey[i & 3];
                                }
                            }
                        }
                        if (payloadLen > pingLen) {
                            discardBytes(in, payloadLen - pingLen);
                        }
                        byte[] pongMask = new byte[4];
                        secureRandom.nextBytes(pongMask);
                        byte[] pongFrame = buildMaskedWebSocketFrame((byte) 0x8A, pingData, 0, pingLen, pongMask);
                        synchronized (remoteWriteLock) {
                            remoteOut.write(pongFrame);
                            remoteOut.flush();
                        }
                    } else {
                        // Pong (0xA) or other control frame
                        if (payloadLen > 0) {
                            discardBytes(in, payloadLen);
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                closeQuietly(clientSocket);
                closeQuietly(remoteSocket);
            }
        }, "WS-RemoteToClient");

        clientToRemote.start();
        remoteToClient.start();
        clientToRemote.join();
        remoteToClient.join();
    }

    private byte[] buildMaskedWebSocketFrame(byte firstByte, byte[] data, int offset, int length, byte[] maskKey) {
        int headerLen;
        if (length <= 125) {
            headerLen = 2 + 4;
        } else if (length <= 65535) {
            headerLen = 4 + 4;
        } else {
            headerLen = 10 + 4;
        }

        byte[] frame = new byte[headerLen + length];
        int pos = 0;
        frame[pos++] = firstByte;

        if (length <= 125) {
            frame[pos++] = (byte) (0x80 | length);
        } else if (length <= 65535) {
            frame[pos++] = (byte) (0x80 | 126);
            frame[pos++] = (byte) ((length >> 8) & 0xFF);
            frame[pos++] = (byte) (length & 0xFF);
        } else {
            frame[pos++] = (byte) (0x80 | 127);
            long l = length;
            for (int i = 7; i >= 0; i--) {
                frame[pos + i] = (byte) (l & 0xFF);
                l >>= 8;
            }
            pos += 8;
        }

        System.arraycopy(maskKey, 0, frame, pos, 4);
        pos += 4;

        for (int i = 0; i < length; i++) {
            frame[pos + i] = (byte) (data[offset + i] ^ maskKey[i & 3]);
        }
        return frame;
    }

    private boolean readFullyOrEof(InputStream in, byte[] buf, int len) throws IOException {
        int offset = 0;
        while (offset < len) {
            int r = in.read(buf, offset, len - offset);
            if (r == -1) {
                if (offset == 0) return false;
                throw new EOFException("Unexpected EOF in WebSocket frame header");
            }
            offset += r;
        }
        return true;
    }

    private void readFully(InputStream in, byte[] buf, int len) throws IOException {
        if (!readFullyOrEof(in, buf, len)) {
            throw new EOFException("Unexpected EOF");
        }
    }

    private RemoteProxyInfo parseRemoteProxy(String proxyStr) {
        if (proxyStr == null || proxyStr.trim().isEmpty()) {
            return null;
        }
        proxyStr = proxyStr.trim();
        RemoteProxyInfo info = new RemoteProxyInfo();

        String hostPortStr;
        if (proxyStr.contains("@")) {
            int atIndex = proxyStr.indexOf('@');
            String userPass = proxyStr.substring(0, atIndex);
            hostPortStr = proxyStr.substring(atIndex + 1);
            info.authHeader = "Basic " + Base64.encodeToString(userPass.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        } else {
            hostPortStr = proxyStr;
        }

        if (hostPortStr.startsWith("[")) {
            int endBracket = hostPortStr.indexOf(']');
            info.host = hostPortStr.substring(1, endBracket);
            int colonIndex = hostPortStr.lastIndexOf(':');
            if (colonIndex > endBracket) {
                info.port = Integer.parseInt(hostPortStr.substring(colonIndex + 1));
            } else {
                info.port = 80;
            }
        } else {
            String[] parts = hostPortStr.split(":", 2);
            info.host = parts[0];
            info.port = (parts.length > 1) ? Integer.parseInt(parts[1]) : 80;
        }

        return info;
    }

    private String replaceIgnoreCase(String source, String target, String replacement) {
        return Pattern.compile(Pattern.quote(target), Pattern.CASE_INSENSITIVE)
                .matcher(source)
                .replaceAll(Matcher.quoteReplacement(replacement));
    }

    private int parseRangeMin(String rangeStr, int defaultVal) {
        if (rangeStr == null || rangeStr.isEmpty()) return defaultVal;
        try {
            if (rangeStr.contains("-")) {
                return Integer.parseInt(rangeStr.split("-")[0].trim());
            }
            return Integer.parseInt(rangeStr.trim());
        } catch (Exception e) {
            return defaultVal;
        }
    }

    private int parseRangeMax(String rangeStr, int defaultVal) {
        if (rangeStr == null || rangeStr.isEmpty()) return defaultVal;
        try {
            if (rangeStr.contains("-")) {
                return Integer.parseInt(rangeStr.split("-")[1].trim());
            }
            return Integer.parseInt(rangeStr.trim());
        } catch (Exception e) {
            return defaultVal;
        }
    }

    private void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }
}
