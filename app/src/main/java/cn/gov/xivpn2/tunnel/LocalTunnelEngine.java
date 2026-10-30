package cn.gov.xivpn2.tunnel;

import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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

import cn.gov.xivpn2.Utils;
import cn.gov.xivpn2.service.SocketProtect;

public class LocalTunnelEngine {

    private static final String TAG = "LocalTunnelEngine";
    private static final String DEFAULT_USER_AGENT = "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";

    private final SocketProtect socketProtect;
    private final VortexTunnelSettings settings;
    private final String serverHost;
    private final int serverPort;

    private ServerSocket serverSocket;
    private Thread acceptThread;
    private ExecutorService threadPool;
    private volatile boolean isRunning = false;
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());

    private static class RemoteProxyInfo {
        String host;
        int port;
        String authHeader;
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort) {
        this.socketProtect = socketProtect;
        this.settings = settings;
        this.serverHost = serverHost;
        this.serverPort = serverPort;
    }

    public synchronized int start() throws IOException {
        serverSocket = new ServerSocket();
        serverSocket.bind(new InetSocketAddress("127.0.0.1", 0));
        int localPort = serverSocket.getLocalPort();

        threadPool = Executors.newCachedThreadPool();
        isRunning = true;

        acceptThread = new Thread(this::acceptLoop, "LocalTunnelEngine-Accept");
        acceptThread.start();

        Log.i(TAG, "Started LocalTunnelEngine on 127.0.0.1:" + localPort + " for " + serverHost + ":" + serverPort);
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
        try {
            RemoteProxyInfo proxyInfo = parseRemoteProxy(settings.remoteProxy);
            boolean hasProxy = (proxyInfo != null && proxyInfo.host != null && !proxyInfo.host.isEmpty());

            String connectHost = hasProxy ? proxyInfo.host : serverHost;
            int connectPort = hasProxy ? proxyInfo.port : serverPort;

            boolean usePayload = settings.usePayload;
            boolean useTls = settings.useTls;

            if (usePayload && !useTls) {
                // MODE A: Payload = ON, TLS = OFF
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);

                String formattedPayload = formatPayload(settings.customPayload, serverHost, serverPort, settings.sni, proxyInfo != null ? proxyInfo.authHeader : null);
                sendPayload(remoteSocket.getOutputStream(), formattedPayload);
                consumeHttpHandshakeResponses(remoteSocket.getInputStream(), settings.customPayload);
                pipeBidirectional(clientSocket, remoteSocket);

            } else if (!usePayload && useTls) {
                // MODE B: Payload = OFF, TLS = ON
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);

                if (hasProxy) {
                    if (proxyInfo.port != 443) {
                        String connectReq = "CONNECT " + serverHost + ":" + serverPort + " HTTP/1.1\r\nHost: " + serverHost + ":" + serverPort + "\r\n";
                        if (proxyInfo.authHeader != null) {
                            connectReq += "Proxy-Authorization: " + proxyInfo.authHeader + "\r\n";
                        }
                        connectReq += "\r\n";
                        remoteSocket.getOutputStream().write(connectReq.getBytes(StandardCharsets.US_ASCII));
                        remoteSocket.getOutputStream().flush();
                        consumeHttpHandshakeResponses(remoteSocket.getInputStream(), "");
                    }
                }

                String sniHost = (settings.sni != null && !settings.sni.isEmpty()) ? settings.sni : serverHost;
                SSLSocket sslSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure);
                activeSockets.add(sslSocket);
                pipeBidirectional(clientSocket, sslSocket);

            } else if (usePayload && useTls) {
                // MODE C: Payload = ON AND TLS = ON
                boolean isSubModeC2 = hasProxy && proxyInfo.port != 443 && (settings.customPayload.contains("[ssl_split]") || settings.customPayload.toUpperCase().startsWith("CONNECT"));

                if (isSubModeC2) {
                    remoteSocket = connectRemoteSocket(connectHost, connectPort);
                    activeSockets.add(remoteSocket);

                    String payload = settings.customPayload;
                    String stage1;
                    String stage2;
                    int splitIdx = payload.indexOf("[ssl_split]");
                    if (splitIdx >= 0) {
                        stage1 = payload.substring(0, splitIdx);
                        stage2 = payload.substring(splitIdx + "[ssl_split]".length());
                    } else {
                        stage1 = "CONNECT " + serverHost + ":" + serverPort + " HTTP/1.1\r\nHost: " + serverHost + ":" + serverPort + "\r\n\r\n";
                        stage2 = payload;
                    }

                    String formattedStage1 = formatPayload(stage1, serverHost, serverPort, settings.sni, proxyInfo.authHeader);
                    sendPayload(remoteSocket.getOutputStream(), formattedStage1);
                    consumeHttpHandshakeResponses(remoteSocket.getInputStream(), stage1);

                    String sniHost = (settings.sni != null && !settings.sni.isEmpty()) ? settings.sni : serverHost;
                    SSLSocket sslSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure);
                    activeSockets.add(sslSocket);

                    String formattedStage2 = formatPayload(stage2, serverHost, serverPort, settings.sni, null);
                    sendPayload(sslSocket.getOutputStream(), formattedStage2);
                    consumeHttpHandshakeResponses(sslSocket.getInputStream(), stage2);
                    pipeBidirectional(clientSocket, sslSocket);

                } else {
                    // Sub-mode C1 with automatic fallback
                    boolean tlsHandshakeSucceeded = false;
                    SSLSocket sslSocket = null;

                    try {
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);

                        String sniHost = (settings.sni != null && !settings.sni.isEmpty()) ? settings.sni : serverHost;
                        sslSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure);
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
                        sendPayload(sslSocket.getOutputStream(), formattedPayload);
                        consumeHttpHandshakeResponses(sslSocket.getInputStream(), settings.customPayload);
                        pipeBidirectional(clientSocket, sslSocket);
                    } else {
                        // Fallback: Plaintext payload to proxy first, consume response, then wrap upgraded socket in SSL
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);

                        String formattedPayload = formatPayload(settings.customPayload, serverHost, serverPort, settings.sni, proxyInfo.authHeader);
                        sendPayload(remoteSocket.getOutputStream(), formattedPayload);
                        consumeHttpHandshakeResponses(remoteSocket.getInputStream(), settings.customPayload);

                        String sniHost = (settings.sni != null && !settings.sni.isEmpty()) ? settings.sni : serverHost;
                        SSLSocket upgradedSsl = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure);
                        activeSockets.add(upgradedSsl);
                        pipeBidirectional(clientSocket, upgradedSsl);
                    }
                }

            } else {
                // Neither chip active: direct TCP stream pipe
                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                activeSockets.add(remoteSocket);
                pipeBidirectional(clientSocket, remoteSocket);
            }

        } catch (Exception e) {
            Log.e(TAG, "Tunnel session failed: " + e.getMessage(), e);
        } finally {
            closeQuietly(remoteSocket);
            activeSockets.remove(remoteSocket);
        }
    }

    private Socket connectRemoteSocket(String host, int port) throws IOException {
        Socket socket = new Socket();
        if (socketProtect != null) {
            socketProtect.protectSocket(socket);
        }
        socket.connect(new InetSocketAddress(host, port), 15000);
        socket.setTcpNoDelay(true);
        return socket;
    }

    private SSLSocket wrapInTls(Socket plainSocket, String host, int port, String sniHost, String tlsVersion, boolean allowInsecure) throws Exception {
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
        sslParams.setServerNames(Collections.singletonList(new SNIHostName(effectiveSni)));
        sslSocket.setSSLParameters(sslParams);

        sslSocket.startHandshake();
        return sslSocket;
    }

    private String formatPayload(String rawPayload, String sHost, int sPort, String sniHost, String proxyAuthHeader) {
        if (rawPayload == null) rawPayload = "";

        String effectiveSni = (sniHost != null && !sniHost.isEmpty()) ? sniHost : sHost;
        String p = rawPayload;

        p = replaceIgnoreCase(p, "[host_port]", sHost + ":" + sPort);
        p = replaceIgnoreCase(p, "[host]", sHost);
        p = replaceIgnoreCase(p, "[port]", String.valueOf(sPort));
        p = replaceIgnoreCase(p, "[sni]", effectiveSni);
        p = replaceIgnoreCase(p, "[protocol]", "HTTP/1.1");
        p = replaceIgnoreCase(p, "[ua]", DEFAULT_USER_AGENT);
        p = replaceIgnoreCase(p, "[user-agent]", DEFAULT_USER_AGENT);
        p = replaceIgnoreCase(p, "[crlf]", "\r\n");
        p = replaceIgnoreCase(p, "[lf]", "\n");
        p = replaceIgnoreCase(p, "[cr]", "\r");

        if (proxyAuthHeader != null && !proxyAuthHeader.isEmpty()) {
            if (!p.toLowerCase().contains("proxy-authorization")) {
                int firstCrlf = p.indexOf("\r\n");
                if (firstCrlf >= 0) {
                    p = p.substring(0, firstCrlf + 2) + "Proxy-Authorization: " + proxyAuthHeader + "\r\n" + p.substring(firstCrlf + 2);
                } else {
                    p += "\r\nProxy-Authorization: " + proxyAuthHeader;
                }
            }
        }

        if (!p.endsWith("\r\n\r\n")) {
            if (p.endsWith("\r\n")) {
                p += "\r\n";
            } else {
                p += "\r\n\r\n";
            }
        }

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

            writeSegment(out, segment);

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

    private void consumeHttpHandshakeResponses(InputStream in, String rawPayload) throws IOException {
        int maxHeaders = 4;
        boolean hasMultipleRequests = rawPayload != null && (rawPayload.contains("[crlf][crlf]") || countSubstrings(rawPayload, "\r\n\r\n") > 1);

        for (int h = 0; h < maxHeaders; h++) {
            ByteArrayOutputStream headerBuf = new ByteArrayOutputStream();
            int matched = 0;
            int b;

            while ((b = in.read()) != -1) {
                headerBuf.write(b);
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

            String headerStr = headerBuf.toString(StandardCharsets.US_ASCII.name());
            Log.d(TAG, "Consumed handshake response header #" + h + ": " + (headerStr.length() > 120 ? headerStr.substring(0, 120) + "..." : headerStr));

            if (headerStr.contains(" 101 ") || headerStr.contains("101 Switching") || headerStr.contains("200 Connection established")) {
                return;
            }

            if (!hasMultipleRequests && (headerStr.contains(" 200 ") || headerStr.startsWith("HTTP/1.1 200") || headerStr.startsWith("HTTP/1.0 200"))) {
                return;
            }

            long contentLength = parseContentLength(headerStr);
            if (contentLength > 0 && contentLength < 131072) {
                for (long i = 0; i < contentLength; i++) {
                    int bodyByte = in.read();
                    if (bodyByte == -1) {
                        throw new IOException("Unexpected EOF while reading HTTP response body");
                    }
                }
            }

            if (!hasMultipleRequests) {
                return;
            }
        }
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

    private void pipeBidirectional(Socket s1, Socket s2) throws InterruptedException {
        Thread t1 = new Thread(() -> pipeStream(s1, s2), "Pipe-ClientToRemote");
        Thread t2 = new Thread(() -> pipeStream(s2, s1), "Pipe-RemoteToClient");
        t1.start();
        t2.start();
        t1.join();
        t2.join();
    }

    private void pipeStream(Socket src, Socket dst) {
        byte[] buffer = new byte[8192];
        try (InputStream in = src.getInputStream(); OutputStream out = dst.getOutputStream()) {
            int n;
            while ((n = in.read(buffer)) != -1) {
                out.write(buffer, 0, n);
                out.flush();
            }
        } catch (IOException ignored) {
        } finally {
            closeQuietly(src);
            closeQuietly(dst);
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

    private int countSubstrings(String str, String sub) {
        int count = 0;
        int idx = 0;
        while ((idx = str.indexOf(sub, idx)) != -1) {
            count++;
            idx += sub.length();
        }
        return count;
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
