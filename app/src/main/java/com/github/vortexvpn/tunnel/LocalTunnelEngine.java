package com.github.vortexvpn.tunnel;

import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

import com.github.vortexvpn.Utils;
import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

public class LocalTunnelEngine {

    private static final String TAG = "LocalTunnelEngine";
    private static final String DEFAULT_USER_AGENT = "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final long DNS_CACHE_TTL_MS = 300_000L;
    private static final long ERROR_LOG_COOLDOWN_MS = 2_500L;
    private static final int CONNECT_TIMEOUT_MS = 12_000;
    private static final int HANDSHAKE_READ_TIMEOUT_MS = 12_000;
    public static final int DEFAULT_RELAY_IDLE_TIMEOUT_MS = 180_000;
    public static final int LONG_LIVED_RELAY_IDLE_TIMEOUT_MS = 300_000;
    public static final int DEFAULT_MAX_IDLE_RENEWALS = 12; // Up to 60 minutes for idle SSH/OpenVPN/WS/Gaming TCP streams
    private static final long WS_KEEPALIVE_INTERVAL_MS = 25_000L;
    private static final int MAX_HTTP_HEADER_BYTES = 65_536;
    private static final long MAX_WS_FRAME_PAYLOAD_BYTES = 16L * 1024L * 1024L;
    public static final int RELAY_BUFFER_SIZE = 16_384;
    private static final int MAX_POOLED_BUFFERS = 96;
    private static final int BACKPRESSURE_QUEUE_CAPACITY = 256;
    private static final long BACKPRESSURE_OFFER_TIMEOUT_MS = 5_000L;

    private static final ConcurrentLinkedQueue<byte[]> RELAY_BUFFER_POOL = new ConcurrentLinkedQueue<>();
    private static final AtomicInteger pooledBufferCount = new AtomicInteger(0);

    public static byte[] acquireRelayBuffer() {
        byte[] buf = RELAY_BUFFER_POOL.poll();
        if (buf != null) {
            pooledBufferCount.decrementAndGet();
            return buf;
        }
        return new byte[RELAY_BUFFER_SIZE];
    }

    public static void releaseRelayBuffer(byte[] buf) {
        if (buf == null || buf.length != RELAY_BUFFER_SIZE) {
            return;
        }
        int current = pooledBufferCount.get();
        if (current < MAX_POOLED_BUFFERS && pooledBufferCount.compareAndSet(current, current + 1)) {
            RELAY_BUFFER_POOL.offer(buf);
        }
    }

    public static int getPooledBufferCount() {
        return Math.max(0, pooledBufferCount.get());
    }

    public static int computeDynamicCoreThreads() {
        int cores = Math.max(2, Runtime.getRuntime().availableProcessors());
        return Math.max(8, Math.min(32, cores * 4));
    }

    public static int computeDynamicMaxThreads() {
        int cores = Math.max(2, Runtime.getRuntime().availableProcessors());
        long maxHeapMb = Runtime.getRuntime().maxMemory() / (1024L * 1024L);
        if (maxHeapMb <= 128L) {
            return Math.min(128, Math.max(64, cores * 24));
        } else if (maxHeapMb <= 256L) {
            return Math.min(192, Math.max(128, cores * 32));
        }
        return Math.min(256, Math.max(192, cores * 48));
    }

    /**
     * Bounded task queue that prefers scaling worker threads up to maximumPoolSize before queuing,
     * eliminating thread starvation while strictly preventing unbounded thread creation.
     */
    static final class EagerScalingTaskQueue extends LinkedBlockingQueue<Runnable> {
        private volatile ThreadPoolExecutor executor;

        EagerScalingTaskQueue(int capacity) {
            super(capacity);
        }

        void setExecutor(ThreadPoolExecutor executor) {
            this.executor = executor;
        }

        @Override
        public boolean offer(Runnable runnable) {
            ThreadPoolExecutor exec = this.executor;
            if (exec != null) {
                int poolSize = exec.getPoolSize();
                // If all current worker threads are busy and we haven't reached maximumPoolSize yet,
                // return false so ThreadPoolExecutor immediately spawns a new worker thread.
                if (exec.getActiveCount() >= poolSize && poolSize < exec.getMaximumPoolSize()) {
                    return false;
                }
            }
            return super.offer(runnable);
        }
    }

    public static ThreadPoolExecutor createBoundedTunnelExecutor(
            String threadPrefix,
            int coreThreads,
            int maxThreads,
            int queueCapacity,
            AtomicLong rejectedCounter) {
        int safeCore = Math.max(4, coreThreads);
        int safeMax = Math.max(safeCore, maxThreads);
        EagerScalingTaskQueue queue = new EagerScalingTaskQueue(Math.max(16, queueCapacity));
        AtomicInteger threadSeq = new AtomicInteger(1);
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                safeCore,
                safeMax,
                45L,
                TimeUnit.SECONDS,
                queue,
                r -> {
                    Thread t = new Thread(r, threadPrefix + "-" + threadSeq.getAndIncrement());
                    t.setDaemon(true);
                    return t;
                },
                (r, exec) -> {
                    if (exec.isShutdown()) {
                        if (rejectedCounter != null) rejectedCounter.incrementAndGet();
                        throw new RejectedExecutionException("Tunnel executor is shut down");
                    }
                    try {
                        // Backpressure: wait up to 5 seconds for an active stream/handshake to free a slot
                        if (!exec.getQueue().offer(r, BACKPRESSURE_OFFER_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                            if (rejectedCounter != null) rejectedCounter.incrementAndGet();
                            throw new RejectedExecutionException("Tunnel executor saturated (maxThreads=" + safeMax + ")");
                        }
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        if (rejectedCounter != null) rejectedCounter.incrementAndGet();
                        throw new RejectedExecutionException("Interrupted while waiting for tunnel executor slot", ie);
                    }
                }
        );
        queue.setExecutor(executor);
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    public static class EngineMetrics {
        public final int activeConnections;
        public final int queuedConnections;
        public final long rejectedConnections;
        public final int peakConcurrentConnections;
        public final long totalAcceptedConnections;
        public final long totalBytesUplink;
        public final long totalBytesDownlink;
        public final int currentPoolSize;
        public final int maxPoolSize;

        public EngineMetrics(
                int activeConnections,
                int queuedConnections,
                long rejectedConnections,
                int peakConcurrentConnections,
                long totalAcceptedConnections,
                long totalBytesUplink,
                long totalBytesDownlink,
                int currentPoolSize,
                int maxPoolSize) {
            this.activeConnections = activeConnections;
            this.queuedConnections = queuedConnections;
            this.rejectedConnections = rejectedConnections;
            this.peakConcurrentConnections = peakConcurrentConnections;
            this.totalAcceptedConnections = totalAcceptedConnections;
            this.totalBytesUplink = totalBytesUplink;
            this.totalBytesDownlink = totalBytesDownlink;
            this.currentPoolSize = currentPoolSize;
            this.maxPoolSize = maxPoolSize;
        }
    }

    public enum ConnectionMode {
        DIRECT,
        PAYLOAD_ONLY,
        PROXY_ONLY,
        TLS_ONLY,
        PROXY_PAYLOAD,
        TLS_PAYLOAD,
        PROXY_TLS,
        PROXY_TLS_PAYLOAD
    }

    public enum PayloadFinalKind {
        NONE,
        HTTP_CONNECT,
        HTTP_REQUEST,
        WEBSOCKET_UPGRADE,
        HTTP_UPGRADE
    }

    public static class TunnelLayerPlan {
        public final ConnectionMode mode;
        public final boolean usePayload;
        public final boolean useProxy;
        public final boolean useTls;
        public final boolean useFragment;
        public final PayloadFinalKind payloadKind;
        public final boolean engineOwnsTls;
        public final boolean engineOwnsWebSocket;
        public final boolean engineOwnsHttpUpgrade;
        public final String effectiveXrayNetwork;
        public final String effectiveXraySecurity;

        public TunnelLayerPlan(
                ConnectionMode mode,
                boolean usePayload,
                boolean useProxy,
                boolean useTls,
                boolean useFragment,
                PayloadFinalKind payloadKind,
                boolean engineOwnsTls,
                boolean engineOwnsWebSocket,
                boolean engineOwnsHttpUpgrade,
                String effectiveXrayNetwork,
                String effectiveXraySecurity) {
            this.mode = mode;
            this.usePayload = usePayload;
            this.useProxy = useProxy;
            this.useTls = useTls;
            this.useFragment = useFragment;
            this.payloadKind = payloadKind;
            this.engineOwnsTls = engineOwnsTls;
            this.engineOwnsWebSocket = engineOwnsWebSocket;
            this.engineOwnsHttpUpgrade = engineOwnsHttpUpgrade;
            this.effectiveXrayNetwork = effectiveXrayNetwork;
            this.effectiveXraySecurity = effectiveXraySecurity;
        }
    }

    public static class TunnelException extends IOException {
        public final ErrorCode errorCode;

        public TunnelException(ErrorCode errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }

        public TunnelException(ErrorCode errorCode, String message, Throwable cause) {
            super(message, cause);
            this.errorCode = errorCode;
        }
    }

    public interface TunnelEventListener {
        default void onPhaseChanged(String phase) {}
        default void onHandshakeSuccess(ConnectionMode mode, boolean isWebSocketFramed) {}
        default void onHandshakeFailure(ErrorCode errorCode, String message) {}
    }

    private static class CachedDnsEntry {
        final InetAddress address;
        final long timestamp;
        volatile boolean pinnedWorking;

        CachedDnsEntry(InetAddress address, long timestamp, boolean pinnedWorking) {
            this.address = address;
            this.timestamp = timestamp;
            this.pinnedWorking = pinnedWorking;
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
    private ThreadPoolExecutor threadPool;
    private volatile boolean isRunning = false;
    private final Set<Socket> activeSockets = Collections.synchronizedSet(new HashSet<>());
    private final SecureRandom secureRandom = new SecureRandom();
    private final Semaphore handshakeSemaphore = new Semaphore(128);
    private final AtomicBoolean firstHandshakeCompleted = new AtomicBoolean(false);
    private final AtomicBoolean tunnelVerified = new AtomicBoolean(false);
    private final AtomicBoolean firstConnectLogged = new AtomicBoolean(false);
    private final AtomicBoolean reconnectingPaused = new AtomicBoolean(false);
    private final AtomicBoolean reconnectNotified = new AtomicBoolean(false);
    private final AtomicInteger activeRelayStreams = new AtomicInteger(0);
    private final AtomicInteger inFlightHandshakes = new AtomicInteger(0);
    private final AtomicInteger peakConcurrentStreams = new AtomicInteger(0);
    private final AtomicLong totalAcceptedConnections = new AtomicLong(0L);
    private final AtomicLong rejectedConnections = new AtomicLong(0L);
    private final AtomicLong totalBytesUplink = new AtomicLong(0L);
    private final AtomicLong totalBytesDownlink = new AtomicLong(0L);
    private final AtomicLong lastRelayActivityTimeMs = new AtomicLong(0L);
    private final AtomicLong lastDownlinkActivityTimeMs = new AtomicLong(0L);
    private final AtomicLong lastPongReceivedTimeMs = new AtomicLong(0L);
    private final AtomicLong lastErrorLogTime = new AtomicLong(0L);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);
    private volatile int customRelayIdleTimeoutMs = 0;
    private volatile int maxIdleRenewals = DEFAULT_MAX_IDLE_RENEWALS;

    private volatile TunnelEventListener eventListener;
    private volatile SSLSocketFactory customSslSocketFactory;
    private volatile boolean skipHostnameVerificationForTesting = false;

    public static class RemoteProxyInfo {
        public String host;
        public int port;
        public String username;
        public String password;
        public String authHeader;
        public boolean isSocks5;
    }

    private static class HandshakeResult {
        final boolean isWebSocketFramed;
        final int finalStatusCode;

        HandshakeResult(boolean isWebSocketFramed, int finalStatusCode) {
            this.isWebSocketFramed = isWebSocketFramed;
            this.finalStatusCode = finalStatusCode;
        }
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort) {
        this(socketProtect, settings, serverHost, serverPort, "tcp", "", "/");
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort, String transportNetwork, String wsHost, String wsPath) {
        this.socketProtect = socketProtect;
        this.settings = settings != null ? settings : new VortexTunnelSettings();
        this.settings.normalizeAndMigrate();
        this.serverHost = serverHost != null ? serverHost.trim() : "";
        this.serverPort = serverPort;
        this.transportNetwork = transportNetwork != null ? transportNetwork.trim() : "tcp";
        this.wsHost = wsHost != null ? wsHost.trim() : "";
        if (wsPath == null || wsPath.trim().isEmpty()) {
            this.wsPath = "/";
        } else {
            String trimmed = wsPath.trim();
            this.wsPath = trimmed.startsWith("/") ? trimmed : ("/" + trimmed);
        }
    }

    public void setEventListener(TunnelEventListener listener) {
        this.eventListener = listener;
    }

    public void setRelayIdleTimeoutMs(int timeoutMs, int maxRenewals) {
        this.customRelayIdleTimeoutMs = Math.max(0, timeoutMs);
        this.maxIdleRenewals = Math.max(0, maxRenewals);
    }

    public int getEffectiveRelayIdleTimeoutMs(boolean isWebSocketFramed) {
        if (customRelayIdleTimeoutMs > 0) {
            return customRelayIdleTimeoutMs;
        }
        if (isWebSocketFramed || "ws".equalsIgnoreCase(transportNetwork) || "ssh".equalsIgnoreCase(transportNetwork) || "openvpn".equalsIgnoreCase(transportNetwork)) {
            return LONG_LIVED_RELAY_IDLE_TIMEOUT_MS;
        }
        return DEFAULT_RELAY_IDLE_TIMEOUT_MS;
    }

    public long getLastRelayActivityTimeMs() {
        return lastRelayActivityTimeMs.get();
    }

    public long getLastDownlinkActivityTimeMs() {
        return lastDownlinkActivityTimeMs.get();
    }

    public long getLastPongReceivedTimeMs() {
        return lastPongReceivedTimeMs.get();
    }

    public int getActiveRelayStreams() {
        return activeRelayStreams.get();
    }

    public long getTotalBytesUplink() {
        return totalBytesUplink.get();
    }

    public long getTotalBytesDownlink() {
        return totalBytesDownlink.get();
    }

    public long getRejectedConnectionsCount() {
        return rejectedConnections.get();
    }

    public int getPeakConcurrentConnections() {
        return peakConcurrentStreams.get();
    }

    public EngineMetrics getMetrics() {
        ThreadPoolExecutor pool = this.threadPool;
        int queued = (pool != null ? pool.getQueue().size() : 0) + inFlightHandshakes.get();
        int poolSize = pool != null ? pool.getPoolSize() : 0;
        int maxPool = pool != null ? pool.getMaximumPoolSize() : computeDynamicMaxThreads();
        return new EngineMetrics(
                activeRelayStreams.get(),
                queued,
                rejectedConnections.get(),
                peakConcurrentStreams.get(),
                totalAcceptedConnections.get(),
                totalBytesUplink.get(),
                totalBytesDownlink.get(),
                poolSize,
                maxPool
        );
    }

    public void markTunnelVerified() {
        tunnelVerified.set(true);
        firstHandshakeCompleted.set(true);
        long now = System.currentTimeMillis();
        lastRelayActivityTimeMs.set(now);
        lastDownlinkActivityTimeMs.set(now);
        consecutiveFailures.set(0);
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
    }

    public void setCustomSslSocketFactory(SSLSocketFactory factory, boolean skipHostnameVerification) {
        this.customSslSocketFactory = factory;
        this.skipHostnameVerificationForTesting = skipHostnameVerification;
    }

    /**
     * Builds and validates the layered execution plan for an outbound + VortexTunnelSettings.
     * Enforces single-handshake ownership so neither TLS nor WebSocket is ever negotiated twice.
     */
    public static TunnelLayerPlan buildLayerPlan(
            String protocol,
            String transportNetwork,
            String streamSecurity,
            VortexTunnelSettings vt) throws TunnelException {
        String proto = protocol != null ? protocol.trim().toLowerCase(Locale.ROOT) : "vless";
        String net = (transportNetwork != null && !transportNetwork.trim().isEmpty())
                ? transportNetwork.trim().toLowerCase(Locale.ROOT) : "tcp";
        String sec = (streamSecurity != null && !streamSecurity.trim().isEmpty())
                ? streamSecurity.trim().toLowerCase(Locale.ROOT) : "none";

        if (vt == null) {
            if ("tls".equals(sec) && !"udp".equals(net) && !"wireguard".equals(proto)
                    && !"hysteria".equals(proto) && !"hysteria".equals(net) && !"kcp".equals(net)) {
                vt = new VortexTunnelSettings();
            } else {
                return new TunnelLayerPlan(
                        ConnectionMode.DIRECT,
                        false, false, false, false,
                        PayloadFinalKind.NONE,
                        false, false, false,
                        net, sec
                );
            }
        }

        vt.normalizeAndMigrate();
        boolean usePayload = vt.usePayload;
        boolean useProxy = vt.useProxy;
        boolean useTls = vt.useTls;
        boolean useFragment = vt.fragmentEnabled;

        // 1. Validate unsupported protocol/transport combinations
        if ("udp".equals(net) && (usePayload || useProxy || useTls)) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "UDP transport does not support Payload, Proxy, or TLS tunnel layers");
        }
        if (("wireguard".equals(proto) || "hysteria".equals(proto) || "hysteria".equals(net) || "kcp".equals(net))
                && (usePayload || useProxy || useTls)) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "UDP/QUIC protocol (" + proto + "/" + net + ") cannot be wrapped in TCP Payload/Proxy/TLS layers");
        }
        if (useTls && "reality".equals(sec)) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "Cannot combine Vortex TLS wrapper with Xray REALITY security (double TLS conflict)");
        }
        if (usePayload && "reality".equals(sec)) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "Cannot combine HTTP Payload injection with Xray REALITY security");
        }

        // 2. Validate active layer inputs
        if (usePayload) {
            validatePayloadTemplate(vt.customPayload);
        }
        if (useProxy) {
            RemoteProxyInfo pInfo = parseRemoteProxy(vt.remoteProxy);
            if (pInfo == null || pInfo.host == null || pInfo.host.isEmpty() || pInfo.port <= 0 || pInfo.port > 65535) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                        "Proxy mode is enabled but remote proxy address is invalid: " + vt.remoteProxy);
            }
        }
        if (useFragment) {
            int minLen = parseRangeMin(vt.fragmentLength, -1);
            int maxLen = parseRangeMax(vt.fragmentLength, -1);
            int minInt = parseRangeMin(vt.fragmentInterval, -1);
            int maxInt = parseRangeMax(vt.fragmentInterval, -1);
            if (minLen < 1 || maxLen < minLen || maxLen > 16384 || minInt < 0 || maxInt < minInt || maxInt > 5000) {
                throw new TunnelException(ErrorCode.PAYLOAD_INVALID,
                        "Invalid fragmentation parameters: length=" + vt.fragmentLength + ", interval=" + vt.fragmentInterval);
            }
        }

        boolean effectiveUseTls = (usePayload || useProxy) ? useTls : (useTls || "tls".equals(sec));

        ConnectionMode mode;
        if (!usePayload && !useProxy && !effectiveUseTls) {
            mode = ConnectionMode.DIRECT;
        } else if (usePayload && !useProxy && !effectiveUseTls) {
            mode = ConnectionMode.PAYLOAD_ONLY;
        } else if (!usePayload && useProxy && !effectiveUseTls) {
            mode = ConnectionMode.PROXY_ONLY;
        } else if (!usePayload && !useProxy && effectiveUseTls) {
            mode = ConnectionMode.TLS_ONLY;
        } else if (usePayload && useProxy && !effectiveUseTls) {
            mode = ConnectionMode.PROXY_PAYLOAD;
        } else if (usePayload && !useProxy && effectiveUseTls) {
            mode = ConnectionMode.TLS_PAYLOAD;
        } else if (!usePayload && useProxy && effectiveUseTls) {
            mode = ConnectionMode.PROXY_TLS;
        } else {
            mode = ConnectionMode.PROXY_TLS_PAYLOAD;
        }

        boolean engineActive = usePayload || useProxy || effectiveUseTls || useFragment;
        if (!engineActive) {
            return new TunnelLayerPlan(
                    ConnectionMode.DIRECT,
                    false, false, false, false,
                    PayloadFinalKind.NONE,
                    false, false, false,
                    net, sec
            );
        }

        PayloadFinalKind payloadKind = usePayload
                ? classifyFinalPayloadRequest(vt.customPayload, net)
                : PayloadFinalKind.NONE;

        // Single TLS Owner:
        // Whenever effectiveUseTls is true (Vortex TLS chip enabled, or Xray security="tls" without plaintext Payload/Proxy override),
        // LocalTunnelEngine performs the single TLS handshake (honoring allowInsecure, SNI, and fragmentation)
        // and Xray security becomes "none" so TLS is never negotiated twice.
        boolean engineOwnsTls = effectiveUseTls;
        String effectiveXraySecurity = (engineOwnsTls || usePayload || useProxy) ? "none" : sec;

        // Single WebSocket / HTTPUpgrade Owner:
        // When usePayload is true and transport is "ws" with a WebSocket upgrade payload, LocalTunnelEngine
        // performs the outer WebSocket upgrade (injecting Sec-WebSocket-Key if missing) and frames Xray's raw stream.
        // When usePayload is false (e.g. TLS_ONLY, PROXY_ONLY, PROXY_TLS) or payload is HTTP_CONNECT, Xray retains "ws".
        boolean engineOwnsWs = usePayload && "ws".equals(net) && payloadKind == PayloadFinalKind.WEBSOCKET_UPGRADE;
        boolean engineOwnsHttpUpgrade = usePayload && "httpupgrade".equals(net) && payloadKind == PayloadFinalKind.HTTP_UPGRADE;
        String effectiveXrayNetwork = (engineOwnsWs || engineOwnsHttpUpgrade) ? "tcp" : net;

        return new TunnelLayerPlan(
                mode,
                usePayload,
                useProxy,
                engineOwnsTls,
                useFragment,
                payloadKind,
                engineOwnsTls,
                engineOwnsWs,
                engineOwnsHttpUpgrade,
                effectiveXrayNetwork,
                effectiveXraySecurity
        );
    }

    public static void validatePayloadTemplate(String rawPayload) throws TunnelException {
        if (rawPayload == null || rawPayload.trim().isEmpty()) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Custom payload cannot be empty when Payload is enabled");
        }
        if (rawPayload.length() > MAX_HTTP_HEADER_BYTES) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Custom payload exceeds maximum size of 64KB");
        }
        // Check balanced square brackets for placeholders
        int openBrackets = 0;
        for (int i = 0; i < rawPayload.length(); i++) {
            char c = rawPayload.charAt(i);
            if (c == '[') {
                openBrackets++;
            } else if (c == ']') {
                if (openBrackets > 0) openBrackets--;
            }
        }
        if (openBrackets != 0) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Malformed placeholder bracket in payload template");
        }
    }

    public static PayloadFinalKind classifyFinalPayloadRequest(String rawPayload, String transportNetwork) {
        if (rawPayload == null || rawPayload.trim().isEmpty()) {
            if ("ws".equalsIgnoreCase(transportNetwork)) {
                return PayloadFinalKind.WEBSOCKET_UPGRADE;
            } else if ("httpupgrade".equalsIgnoreCase(transportNetwork)) {
                return PayloadFinalKind.HTTP_UPGRADE;
            }
            return PayloadFinalKind.HTTP_REQUEST;
        }

        // If [ssl_split] is present, inspect the stage after [ssl_split]
        String targetStage = rawPayload;
        int sslSplitIdx = targetStage.toLowerCase(Locale.ROOT).lastIndexOf("[ssl_split]");
        if (sslSplitIdx >= 0) {
            String after = targetStage.substring(sslSplitIdx + "[ssl_split]".length()).trim();
            if (!after.isEmpty()) {
                targetStage = after;
            }
        }

        // Normalize line endings and remove split markers to inspect the final HTTP request block
        String normalized = targetStage
                .replaceAll("(?i)\\[crlf\\]", "\r\n")
                .replaceAll("(?i)\\[lf\\]", "\n")
                .replaceAll("(?i)\\[cr\\]", "\r")
                .replace("\r\n", "\n")
                .replace("\r", "\n")
                .replace("\n", "\r\n");

        normalized = Pattern.compile("(?i)(\\r\\n|\\[split\\]|\\[delay_split\\]|\\[instant_split\\]|\\s)+$")
                .matcher(normalized)
                .replaceFirst("");

        String withoutSplits = normalized.replaceAll("(?i)\\[(?:split|delay_split|instant_split)\\]", "");
        int lastDoubleCrlf = withoutSplits.lastIndexOf("\r\n\r\n");
        String cleanFinal = (lastDoubleCrlf >= 0) ? withoutSplits.substring(lastDoubleCrlf + 4).trim() : withoutSplits.trim();
        String lowerFinal = cleanFinal.toLowerCase(Locale.ROOT);

        if (lowerFinal.startsWith("connect ") && !lowerFinal.contains("upgrade:")) {
            return PayloadFinalKind.HTTP_CONNECT;
        }
        if ("httpupgrade".equalsIgnoreCase(transportNetwork)
                && (lowerFinal.contains("upgrade:") || !lowerFinal.startsWith("connect "))) {
            return PayloadFinalKind.HTTP_UPGRADE;
        }
        if (lowerFinal.contains("upgrade: websocket") || lowerFinal.contains("sec-websocket-key:")) {
            return PayloadFinalKind.WEBSOCKET_UPGRADE;
        }
        if ("ws".equalsIgnoreCase(transportNetwork) && !lowerFinal.startsWith("connect ")) {
            return PayloadFinalKind.WEBSOCKET_UPGRADE;
        }
        return PayloadFinalKind.HTTP_REQUEST;
    }

    public synchronized int start() throws IOException {
        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new InetSocketAddress("127.0.0.1", 0), BACKPRESSURE_QUEUE_CAPACITY);
        int localPort = serverSocket.getLocalPort();

        int coreThreads = computeDynamicCoreThreads();
        int maxThreads = computeDynamicMaxThreads();
        threadPool = createBoundedTunnelExecutor(
                "LocalTunnel-Worker",
                coreThreads,
                maxThreads,
                BACKPRESSURE_QUEUE_CAPACITY,
                rejectedConnections
        );
        isRunning = true;
        firstHandshakeCompleted.set(false);
        tunnelVerified.set(false);
        firstConnectLogged.set(false);
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
        activeRelayStreams.set(0);
        inFlightHandshakes.set(0);
        peakConcurrentStreams.set(0);
        totalAcceptedConnections.set(0L);
        rejectedConnections.set(0L);
        totalBytesUplink.set(0L);
        totalBytesDownlink.set(0L);
        lastRelayActivityTimeMs.set(0L);
        lastDownlinkActivityTimeMs.set(0L);
        lastPongReceivedTimeMs.set(0L);
        consecutiveFailures.set(0);

        acceptThread = new Thread(this::acceptLoop, "LocalTunnelEngine-Accept");
        acceptThread.start();

        Log.i(TAG, "Started LocalTunnelEngine on 127.0.0.1:" + localPort + " for " + serverHost + ":" + serverPort
                + " (coreThreads=" + coreThreads + ", maxThreads=" + maxThreads + ")");
        return localPort;
    }

    public void pauseForReconnect() {
        reconnectingPaused.set(true);
        synchronized (activeSockets) {
            for (Socket s : activeSockets) {
                closeQuietly(s);
            }
            activeSockets.clear();
        }
    }

    public synchronized void stop() {
        isRunning = false;
        reconnectingPaused.set(true);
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
                if (!isRunning || reconnectingPaused.get()) {
                    closeQuietly(clientSocket);
                    if (!isRunning) break;
                    continue;
                }
                totalAcceptedConnections.incrementAndGet();
                // Backpressure cooldown if upstream repeatedly fails before initial verification
                int failures = consecutiveFailures.get();
                if (failures > 0 && !firstHandshakeCompleted.get() && !tunnelVerified.get()) {
                    long delayMs = Math.min(2_000L, 250L * failures);
                    try {
                        Thread.sleep(delayMs);
                    } catch (InterruptedException ie) {
                        closeQuietly(clientSocket);
                        Thread.currentThread().interrupt();
                        break;
                    }
                }

                clientSocket.setTcpNoDelay(true);
                clientSocket.setKeepAlive(true);
                activeSockets.add(clientSocket);
                ThreadPoolExecutor pool = this.threadPool;
                if (pool != null && !pool.isShutdown()) {
                    try {
                        pool.execute(() -> {
                            try {
                                handleClient(clientSocket);
                            } finally {
                                closeQuietly(clientSocket);
                                activeSockets.remove(clientSocket);
                            }
                        });
                    } catch (RejectedExecutionException ree) {
                        closeQuietly(clientSocket);
                        activeSockets.remove(clientSocket);
                        long now = System.currentTimeMillis();
                        long prevLog = lastErrorLogTime.get();
                        if (now - prevLog > ERROR_LOG_COOLDOWN_MS && lastErrorLogTime.compareAndSet(prevLog, now)) {
                            VortexLogManager.logError("Tunnel", ErrorCode.RESOURCE_EXHAUSTED,
                                    "Connection backpressure limit reached (active=" + activeRelayStreams.get()
                                            + ", maxThreads=" + pool.getMaximumPoolSize() + ")");
                        }
                    }
                } else {
                    closeQuietly(clientSocket);
                    activeSockets.remove(clientSocket);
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
        if (!isRunning || reconnectingPaused.get()) {
            return;
        }
        Socket remoteSocket = null;
        Socket tlsOrPlainSocket = null;
        boolean permitAcquired = false;
        boolean handshakeCounted = false;
        String connectHost = serverHost;
        try {
            inFlightHandshakes.incrementAndGet();
            handshakeCounted = true;
            if (!handshakeSemaphore.tryAcquire(15, TimeUnit.SECONDS)) {
                rejectedConnections.incrementAndGet();
                return;
            }
            permitAcquired = true;

            if (!isRunning || reconnectingPaused.get()) {
                return;
            }

            TunnelLayerPlan plan = buildLayerPlan("tunnel", transportNetwork, settings.useTls ? "tls" : "none", settings);
            RemoteProxyInfo proxyInfo = plan.useProxy ? parseRemoteProxy(settings.remoteProxy) : null;
            boolean hasProxy = plan.useProxy && proxyInfo != null && proxyInfo.host != null && !proxyInfo.host.isEmpty();

            connectHost = hasProxy ? proxyInfo.host : serverHost;
            int connectPort = hasProxy ? proxyInfo.port : serverPort;

            boolean shouldLogVerbose = firstConnectLogged.compareAndSet(false, true);

            notifyPhase(hasProxy ? "CONNECTING_PROXY" : "RESOLVING_DNS");
            if (shouldLogVerbose) {
                VortexLogManager.log("Tunnel", "Connecting to " + connectHost + ":" + connectPort
                        + (hasProxy ? (proxyInfo.isSocks5 ? " (SOCKS5 Proxy)" : " (Remote Proxy)") : " (Direct)"));
            }

            // Transparent upstream handshake retry:
            // Because no bytes have been consumed from clientSocket yet, if a CDN/Proxy edge node drops or resets
            // the outer TCP/TLS/Payload handshake, we can transparently dial a fresh upstream socket on the spot
            // without failing Xray's stream.
            int maxHandshakeAttempts = (tunnelVerified.get() || firstHandshakeCompleted.get()) ? 3 : 1;
            PushbackInputStream relayIn = null;
            OutputStream relayOut = null;
            Socket relaySocket = null;
            boolean isWsFramed = false;

            for (int attempt = 0; attempt < maxHandshakeAttempts; attempt++) {
                try {
                    remoteSocket = connectRemoteSocket(connectHost, connectPort);
                    activeSockets.add(remoteSocket);
                    remoteSocket.setSoTimeout(HANDSHAKE_READ_TIMEOUT_MS);

                    // Step 1: If SOCKS5 Proxy is enabled, complete SOCKS5 handshake to serverHost:serverPort first
                    if (hasProxy && proxyInfo.isSocks5) {
                        notifyPhase("PROXY_HANDSHAKE");
                        performSocks5Handshake(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                    }

                    // Step 2: Execute layered TLS and/or HTTP Payload handshakes according to mode
                    if (plan.usePayload && !plan.useTls) {
                        // PAYLOAD_ONLY or PROXY_PAYLOAD
                        notifyPhase(hasProxy && !proxyInfo.isSocks5 ? "PROXY_HANDSHAKE" : "TRANSPORT_HANDSHAKE");
                        String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                        FormattedPayloadResult fp = buildFormattedPayload(
                                settings.customPayload, serverHost, serverPort, settings.sni, authHeader, plan.payloadKind);
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Payload", "Injecting HTTP payload (" + fp.payload.length() + " bytes, kind=" + plan.payloadKind + ")");
                        }
                        OutputStream payloadOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), false);
                        sendPayload(payloadOut, fp.payload);
                        PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 16384);
                        HandshakeResult hs = consumeHttpHandshakeResponses(remoteSocket, remoteIn, fp, shouldLogVerbose);

                        relaySocket = remoteSocket;
                        relayIn = remoteIn;
                        relayOut = payloadOut;
                        isWsFramed = hs.isWebSocketFramed;

                    } else if (!plan.usePayload && plan.useTls) {
                        // TLS_ONLY or PROXY_TLS
                        if (hasProxy && !proxyInfo.isSocks5) {
                            notifyPhase("PROXY_HANDSHAKE");
                            performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                        }
                        notifyPhase("TLS_HANDSHAKE");
                        String sniHost = resolveEffectiveSni(settings.sni);
                        tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                        activeSockets.add(tlsOrPlainSocket);

                        relaySocket = tlsOrPlainSocket;
                        relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 16384);
                        relayOut = tlsOrPlainSocket.getOutputStream();
                        isWsFramed = false;

                    } else if (plan.usePayload && plan.useTls) {
                        // TLS_PAYLOAD or PROXY_TLS_PAYLOAD
                        String rawPayload = settings.customPayload != null ? settings.customPayload : "";
                        int sslSplitIdx = rawPayload.toLowerCase(Locale.ROOT).indexOf("[ssl_split]");
                        boolean isConnectThenTls = hasProxy && !proxyInfo.isSocks5 && sslSplitIdx >= 0;
                        boolean isPureConnectBeforeTls = plan.payloadKind == PayloadFinalKind.HTTP_CONNECT && sslSplitIdx < 0;

                        if (isConnectThenTls) {
                            notifyPhase("PROXY_HANDSHAKE");
                            String stage1 = rawPayload.substring(0, sslSplitIdx);
                            String stage2 = rawPayload.substring(sslSplitIdx + "[ssl_split]".length());

                            FormattedPayloadResult fp1 = buildFormattedPayload(
                                    stage1, serverHost, serverPort, settings.sni, proxyInfo.authHeader, PayloadFinalKind.HTTP_CONNECT);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting Stage-1 Proxy payload (" + fp1.payload.length() + " bytes)");
                            }
                            sendPayload(remoteSocket.getOutputStream(), fp1.payload);
                            PushbackInputStream stage1In = new PushbackInputStream(remoteSocket.getInputStream(), 16384);
                            consumeHttpHandshakeResponses(remoteSocket, stage1In, fp1, shouldLogVerbose);

                            notifyPhase("TLS_HANDSHAKE");
                            String sniHost = resolveEffectiveSni(settings.sni);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);

                            notifyPhase("TRANSPORT_HANDSHAKE");
                            PayloadFinalKind stage2Kind = classifyFinalPayloadRequest(stage2, transportNetwork);
                            FormattedPayloadResult fp2 = buildFormattedPayload(
                                    stage2, serverHost, serverPort, settings.sni, null, stage2Kind);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting Stage-2 TLS payload (" + fp2.payload.length() + " bytes)");
                            }
                            sendPayload(tlsOrPlainSocket.getOutputStream(), fp2.payload);
                            PushbackInputStream sslIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 16384);
                            HandshakeResult hs = consumeHttpHandshakeResponses(tlsOrPlainSocket, sslIn, fp2, shouldLogVerbose);

                            relaySocket = tlsOrPlainSocket;
                            relayIn = sslIn;
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = hs.isWebSocketFramed;

                        } else if (isPureConnectBeforeTls) {
                            notifyPhase("PROXY_HANDSHAKE");
                            String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                            FormattedPayloadResult fp1 = buildFormattedPayload(
                                    rawPayload, serverHost, serverPort, settings.sni, authHeader, PayloadFinalKind.HTTP_CONNECT);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting CONNECT payload (" + fp1.payload.length() + " bytes)");
                            }
                            sendPayload(remoteSocket.getOutputStream(), fp1.payload);
                            PushbackInputStream plainIn = new PushbackInputStream(remoteSocket.getInputStream(), 16384);
                            consumeHttpHandshakeResponses(remoteSocket, plainIn, fp1, shouldLogVerbose);

                            notifyPhase("TLS_HANDSHAKE");
                            String sniHost = resolveEffectiveSni(settings.sni);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);

                            relaySocket = tlsOrPlainSocket;
                            relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 16384);
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = false;

                        } else {
                            notifyPhase("TLS_HANDSHAKE");
                            String sniHost = resolveEffectiveSni(settings.sni);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);

                            notifyPhase("TRANSPORT_HANDSHAKE");
                            String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                            FormattedPayloadResult fp = buildFormattedPayload(
                                    rawPayload, serverHost, serverPort, settings.sni, authHeader, plan.payloadKind);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting HTTP payload over TLS (" + fp.payload.length() + " bytes, kind=" + plan.payloadKind + ")");
                            }
                            sendPayload(tlsOrPlainSocket.getOutputStream(), fp.payload);
                            PushbackInputStream sslIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 16384);
                            HandshakeResult hs = consumeHttpHandshakeResponses(tlsOrPlainSocket, sslIn, fp, shouldLogVerbose);

                            relaySocket = tlsOrPlainSocket;
                            relayIn = sslIn;
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = hs.isWebSocketFramed;
                        }

                    } else {
                        // PROXY_ONLY or DIRECT (with Fragmentation)
                        PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 16384);
                        if (hasProxy && !proxyInfo.isSocks5) {
                            notifyPhase("PROXY_HANDSHAKE");
                            performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                        }
                        OutputStream remoteOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), true);
                        relaySocket = remoteSocket;
                        relayIn = remoteIn;
                        relayOut = remoteOut;
                        isWsFramed = false;
                    }

                    // Upstream handshake succeeded!
                    break;
                } catch (Exception handshakeErr) {
                    closeQuietly(tlsOrPlainSocket);
                    closeQuietly(remoteSocket);
                    if (tlsOrPlainSocket != null) activeSockets.remove(tlsOrPlainSocket);
                    if (remoteSocket != null) activeSockets.remove(remoteSocket);
                    tlsOrPlainSocket = null;
                    remoteSocket = null;

                    invalidateHostCache(connectHost);
                    if (handshakeErr instanceof TunnelException && !((TunnelException) handshakeErr).errorCode.isRetryable()) {
                        throw handshakeErr;
                    }
                    if (attempt >= maxHandshakeAttempts - 1 || !isRunning || reconnectingPaused.get() || clientSocket.isClosed()) {
                        throw handshakeErr;
                    }
                    try {
                        Thread.sleep(150L * (attempt + 1));
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw handshakeErr;
                    }
                }
            }

            onUpstreamHandshakeSucceeded(plan.mode, isWsFramed, connectHost, shouldLogVerbose);
            handshakeSemaphore.release();
            permitAcquired = false;
            if (handshakeCounted) {
                inFlightHandshakes.decrementAndGet();
                handshakeCounted = false;
            }

            if (relaySocket != null) {
                int effectiveIdleMs = getEffectiveRelayIdleTimeoutMs(isWsFramed);
                relaySocket.setSoTimeout(effectiveIdleMs);
                pipeTraffic(clientSocket, relaySocket, relayIn, relayOut, isWsFramed);
            }

        } catch (TunnelException te) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(te.errorCode, te.getMessage(), te);
        } catch (SocketTimeoutException ste) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.REMOTE_TIMEOUT, "Timed out waiting for remote endpoint: " + ste.getMessage(), ste);
        } catch (UnknownHostException uhe) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.DNS_RESOLUTION_FAILED, "Could not resolve host: " + uhe.getMessage(), uhe);
        } catch (SSLException ssle) {
            invalidateHostCache(connectHost);
            ErrorCode code = classifySslError(ssle);
            handleTunnelFailure(code, ssle.getMessage(), ssle);
        } catch (Exception e) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.PROXY_CONNECT_REJECTED, e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName(), e);
        } finally {
            if (handshakeCounted) {
                inFlightHandshakes.decrementAndGet();
            }
            if (permitAcquired) {
                handshakeSemaphore.release();
            }
            closeQuietly(tlsOrPlainSocket);
            closeQuietly(remoteSocket);
            if (tlsOrPlainSocket != null) activeSockets.remove(tlsOrPlainSocket);
            if (remoteSocket != null) activeSockets.remove(remoteSocket);
        }
    }

    private void notifyPhase(String phase) {
        if (firstHandshakeCompleted.get() || reconnectingPaused.get()) {
            return;
        }
        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            listener.onPhaseChanged(phase);
        }
    }

    private void onUpstreamHandshakeSucceeded(ConnectionMode mode, boolean isWsFramed, String connectedHost, boolean shouldLogVerbose) {
        pinVerifiedHostAddress(connectedHost);
        pinVerifiedHostAddress(serverHost);
        lastRelayActivityTimeMs.set(System.currentTimeMillis());
        consecutiveFailures.set(0);
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
        boolean wasFirst = firstHandshakeCompleted.compareAndSet(false, true);
        if (wasFirst) {
            VortexLogManager.log("Tunnel", "Tunnel transport ready (" + mode.name() + ")");
        }
        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            listener.onHandshakeSuccess(mode, isWsFramed);
        }
    }

    private void handleTunnelFailure(ErrorCode code, String msg, Throwable cause) {
        if (!isRunning || reconnectingPaused.get()) {
            return;
        }
        // Once the tunnel has passed end-to-end internet verification (tunnelVerified == true),
        // individual socket failures are normal (CDN timeouts, browser cancellations, idle closes)
        // and self-heal on the next socket via transparent retries + DNS cache invalidation.
        // Never trigger VPN teardown or pause the tunnel engine once verified!
        if (tunnelVerified.get()) {
            if (activeRelayStreams.get() > 0) {
                consecutiveFailures.set(0);
            }
            Log.d(TAG, "Self-healing stream failure on verified tunnel [" + code + "]: " + msg);
            return;
        }

        long now = System.currentTimeMillis();
        if (firstHandshakeCompleted.get()) {
            int activeStreams = activeRelayStreams.get();
            long sinceLastActivity = now - lastRelayActivityTimeMs.get();
            if (activeStreams > 0 || sinceLastActivity < 25_000L) {
                Log.d(TAG, "Ignoring secondary stream failure while tunnel is active (activeStreams=" + activeStreams + "): " + msg);
                return;
            }
            int fails = consecutiveFailures.incrementAndGet();
            if (fails < 4) {
                return;
            }
        } else {
            consecutiveFailures.incrementAndGet();
        }

        // Gate failure notifications to a single event per cycle to prevent multi-thread log storms,
        // without setting reconnectingPaused=true so concurrent verification/relay streams can still proceed.
        if (!reconnectNotified.compareAndSet(false, true)) {
            return;
        }

        Log.e(TAG, "Tunnel session failed [" + code + "]: " + msg, cause);
        long prevLog = lastErrorLogTime.get();
        if (now - prevLog > ERROR_LOG_COOLDOWN_MS && lastErrorLogTime.compareAndSet(prevLog, now)) {
            VortexLogManager.logError("Tunnel", code, msg != null ? msg : "Connection failed");
        }

        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            listener.onHandshakeFailure(code, msg != null ? msg : code.name());
        }
    }

    public static ErrorCode classifySslError(Throwable error) {
        Throwable cur = error;
        while (cur != null) {
            if (cur instanceof SSLPeerUnverifiedException) {
                return ErrorCode.HOSTNAME_MISMATCH;
            }
            if (cur instanceof CertPathValidatorException || cur instanceof CertificateException) {
                return ErrorCode.CERTIFICATE_VERIFY_FAILED;
            }
            String msg = cur.getMessage();
            if (msg != null) {
                String lower = msg.toLowerCase(Locale.ROOT);
                if (lower.contains("hostname") || lower.contains("subject alternative")) {
                    return ErrorCode.HOSTNAME_MISMATCH;
                }
                if (lower.contains("cert") || lower.contains("trust anchor") || lower.contains("pkix") || lower.contains("untrusted")) {
                    return ErrorCode.CERTIFICATE_VERIFY_FAILED;
                }
            }
            cur = cur.getCause();
        }
        return ErrorCode.TLS_HANDSHAKE_FAILED;
    }

    /**
     * Resolves the effective SNI strictly from configured SNI or serverHost.
     * Does NOT implicitly conflate WebSocket Host with TLS SNI unless SNI is explicitly set to it.
     */
    public String resolveEffectiveSni(String configuredSni) {
        if (configuredSni != null && !configuredSni.trim().isEmpty()) {
            return configuredSni.trim();
        }
        return serverHost;
    }

    private Socket connectRemoteSocket(String host, int port) throws IOException {
        InetAddress targetAddress;
        try {
            targetAddress = resolveHostAddress(host, socketProtect);
        } catch (IOException e) {
            throw new TunnelException(ErrorCode.DNS_RESOLUTION_FAILED, "Failed to resolve " + host + ": " + e.getMessage(), e);
        }
        Socket socket = new Socket();
        // Bind explicitly to IPv4 0.0.0.0:0 when connecting to an IPv4 target so Android never binds to IPv6 wildcard /::
        if (targetAddress instanceof Inet4Address) {
            socket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
        } else {
            socket.bind(new InetSocketAddress(0));
        }
        if (socketProtect != null) {
            socketProtect.protectSocket(socket);
        }
        try {
            socket.connect(new InetSocketAddress(targetAddress, port), CONNECT_TIMEOUT_MS);
        } catch (SocketTimeoutException ste) {
            closeQuietly(socket);
            invalidateHostCache(host);
            throw new TunnelException(ErrorCode.REMOTE_TIMEOUT, "Connection timed out to " + host + ":" + port, ste);
        } catch (IOException ioe) {
            closeQuietly(socket);
            invalidateHostCache(host);
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Failed to connect to " + host + ":" + port + " (" + ioe.getMessage() + ")", ioe);
        }
        socket.setTcpNoDelay(true);
        socket.setKeepAlive(true);
        return socket;
    }

    public static InetAddress resolveHostAddress(String host) throws IOException {
        return resolveHostAddress(host, null);
    }

    public static InetAddress resolveHostAddress(String host, SocketProtect protect) throws IOException {
        if (host == null || host.trim().isEmpty()) {
            throw new UnknownHostException("Empty host");
        }
        String cleanHost = normalizeCacheHost(host);
        long now = System.currentTimeMillis();
        CachedDnsEntry cached = dnsCache.get(cleanHost);
        if (cached != null && (cached.pinnedWorking || (now - cached.timestamp) < DNS_CACHE_TTL_MS)) {
            return cached.address;
        }

        InetAddress[] addresses = null;
        if (protect != null) {
            try {
                addresses = protect.resolveOnUnderlyingNetwork(cleanHost);
            } catch (Exception ignored) {
            }
        }
        if (addresses == null || addresses.length == 0) {
            addresses = InetAddress.getAllByName(cleanHost);
        }
        if (addresses == null || addresses.length == 0) {
            throw new UnknownHostException("No addresses for " + cleanHost);
        }
        InetAddress selected = addresses[0];
        for (InetAddress addr : addresses) {
            if (addr instanceof Inet4Address) {
                selected = addr;
                break;
            }
        }
        dnsCache.put(cleanHost, new CachedDnsEntry(selected, now, false));
        return selected;
    }

    private static String normalizeCacheHost(String host) {
        if (host == null) return "";
        String cleanHost = host.trim();
        if (cleanHost.startsWith("[") && cleanHost.endsWith("]")) {
            cleanHost = cleanHost.substring(1, cleanHost.length() - 1);
        }
        return cleanHost;
    }

    public static void pinVerifiedHostAddress(String host) {
        String cleanHost = normalizeCacheHost(host);
        if (cleanHost.isEmpty()) return;
        CachedDnsEntry entry = dnsCache.get(cleanHost);
        if (entry != null) {
            entry.pinnedWorking = true;
        }
    }

    public static void invalidateHostCache(String host) {
        String cleanHost = normalizeCacheHost(host);
        if (!cleanHost.isEmpty()) {
            dnsCache.remove(cleanHost);
        }
    }

    public static void clearDnsCache() {
        dnsCache.clear();
    }

    private void performHttpProxyConnect(Socket socket, RemoteProxyInfo proxyInfo, String targetHost, int targetPort, boolean shouldLogVerbose) throws IOException {
        StringBuilder req = new StringBuilder();
        String hostPort = formatHostPort(targetHost, targetPort);
        req.append("CONNECT ").append(hostPort).append(" HTTP/1.1\r\n");
        req.append("Host: ").append(hostPort).append("\r\n");
        req.append("User-Agent: ").append(DEFAULT_USER_AGENT).append("\r\n");
        if (proxyInfo.authHeader != null && !proxyInfo.authHeader.isEmpty()) {
            req.append("Proxy-Authorization: ").append(proxyInfo.authHeader).append("\r\n");
        }
        req.append("\r\n");

        String connectStr = req.toString();
        socket.getOutputStream().write(connectStr.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();

        PushbackInputStream proxyIn = new PushbackInputStream(socket.getInputStream(), 8192);
        FormattedPayloadResult fp = new FormattedPayloadResult(connectStr, 1, PayloadFinalKind.HTTP_CONNECT, null);
        consumeHttpHandshakeResponses(proxyIn, fp, shouldLogVerbose);
    }

    private void performSocks5Handshake(Socket socket, RemoteProxyInfo proxyInfo, String targetHost, int targetPort, boolean shouldLogVerbose) throws IOException {
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        boolean hasAuth = proxyInfo.username != null && !proxyInfo.username.isEmpty();

        if (shouldLogVerbose) {
            VortexLogManager.log("Proxy", "Performing SOCKS5 handshake via " + proxyInfo.host + ":" + proxyInfo.port);
        }

        if (hasAuth) {
            out.write(new byte[]{0x05, 0x02, 0x00, 0x02});
        } else {
            out.write(new byte[]{0x05, 0x01, 0x00});
        }
        out.flush();

        byte[] greetingResp = new byte[2];
        readFully(in, greetingResp, 2);
        if (greetingResp[0] != 0x05) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid SOCKS5 version from proxy: " + greetingResp[0]);
        }
        int method = greetingResp[1] & 0xFF;
        if (method == 0xFF) {
            throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "SOCKS5 proxy rejected authentication methods");
        }
        if (method == 0x02) {
            if (!hasAuth) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "SOCKS5 proxy requires username/password authentication");
            }
            byte[] uBytes = proxyInfo.username.getBytes(StandardCharsets.UTF_8);
            byte[] pBytes = (proxyInfo.password != null ? proxyInfo.password : "").getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream authReq = new ByteArrayOutputStream();
            authReq.write(0x01);
            authReq.write(uBytes.length & 0xFF);
            authReq.write(uBytes);
            authReq.write(pBytes.length & 0xFF);
            authReq.write(pBytes);
            out.write(authReq.toByteArray());
            out.flush();

            byte[] authResp = new byte[2];
            readFully(in, authResp, 2);
            if (authResp[1] != 0x00) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "SOCKS5 authentication failed (status=" + authResp[1] + ")");
            }
        } else if (method != 0x00) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Unsupported SOCKS5 auth method: " + method);
        }

        // Send SOCKS5 CONNECT request using domain ATYP (0x03)
        byte[] hostBytes = targetHost.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream connReq = new ByteArrayOutputStream();
        connReq.write(0x05);
        connReq.write(0x01); // CONNECT
        connReq.write(0x00); // RSV
        connReq.write(0x03); // ATYP Domain
        connReq.write(hostBytes.length & 0xFF);
        connReq.write(hostBytes);
        connReq.write((targetPort >> 8) & 0xFF);
        connReq.write(targetPort & 0xFF);
        out.write(connReq.toByteArray());
        out.flush();

        byte[] connHdr = new byte[4];
        readFully(in, connHdr, 4);
        if (connHdr[1] != 0x00) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "SOCKS5 CONNECT rejected with reply code: " + connHdr[1]);
        }
        int atyp = connHdr[3] & 0xFF;
        if (atyp == 0x01) {
            discardBytes(in, 4 + 2);
        } else if (atyp == 0x03) {
            int len = in.read();
            if (len < 0) throw new EOFException("EOF in SOCKS5 domain reply");
            discardBytes(in, len + 2);
        } else if (atyp == 0x04) {
            discardBytes(in, 16 + 2);
        }
    }

    private SSLSocket wrapInTls(Socket plainSocket, String host, int port, String sniHost, String tlsVersion, boolean allowInsecure, boolean shouldLogVerbose) throws IOException {
        try {
            SSLSocketFactory factory = this.customSslSocketFactory;
            if (factory == null) {
                SSLContext sslContext = SSLContext.getInstance("TLS");
                TrustManager[] trustManagers;
                if (allowInsecure) {
                    trustManagers = Utils.trustAllCerts;
                } else {
                    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init((KeyStore) null);
                    trustManagers = tmf.getTrustManagers();
                }
                sslContext.init(null, trustManagers, secureRandom);
                factory = sslContext.getSocketFactory();
            }

            // If TLS ClientHello fragmentation is enabled, wrap the underlying plainSocket in a Socket delegating to FragmentingOutputStream
            Socket baseSocket = plainSocket;
            if (settings.fragmentEnabled) {
                baseSocket = new FragmentingSocketWrapper(plainSocket, settings);
            }

            String effectiveSni = (sniHost != null && !sniHost.isEmpty()) ? sniHost : host;
            SSLSocket sslSocket = (SSLSocket) factory.createSocket(baseSocket, effectiveSni, port, true);
            sslSocket.setSoTimeout(HANDSHAKE_READ_TIMEOUT_MS);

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
            try {
                if (!isIpLiteral(effectiveSni)) {
                    sslParams.setServerNames(Collections.singletonList(new SNIHostName(effectiveSni)));
                }
            } catch (IllegalArgumentException ignored) {
            }
            if ("ws".equalsIgnoreCase(transportNetwork)
                    || "ws-framed".equalsIgnoreCase(transportNetwork)
                    || "httpupgrade".equalsIgnoreCase(transportNetwork)
                    || settings.usePayload) {
                try {
                    sslParams.setApplicationProtocols(new String[]{"http/1.1"});
                } catch (Exception ignored) {
                }
            } else if ("grpc".equalsIgnoreCase(transportNetwork)
                    || "xhttp".equalsIgnoreCase(transportNetwork)) {
                try {
                    sslParams.setApplicationProtocols(new String[]{"h2", "http/1.1"});
                } catch (Exception ignored) {
                }
            }
            sslSocket.setSSLParameters(sslParams);

            if (shouldLogVerbose) {
                VortexLogManager.log("TLS", "Starting TLS handshake (SNI: " + effectiveSni + ", Version: " + (tlsVersion != null ? tlsVersion : "Default") + ")");
            }
            sslSocket.startHandshake();
            SSLSession session = sslSocket.getSession();

            // Verify certificate pinning if configured
            if (settings.pinnedCertSha256 != null && !settings.pinnedCertSha256.trim().isEmpty()) {
                verifyPinnedCertificate(session, settings.pinnedCertSha256.trim());
            }

            // Verify hostname when allowInsecure is false (and not bypassed in local loopback unit tests)
            if (!allowInsecure && !skipHostnameVerificationForTesting) {
                String verifyHost = (settings.verifyPeerCertByName != null && !settings.verifyPeerCertByName.trim().isEmpty())
                        ? settings.verifyPeerCertByName.trim()
                        : effectiveSni;
                if (!isIpLiteral(verifyHost)) {
                    HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();
                    if (!verifier.verify(verifyHost, session)) {
                        sslSocket.close();
                        throw new TunnelException(ErrorCode.HOSTNAME_MISMATCH,
                                "TLS certificate hostname verification failed for SNI/Host: " + verifyHost);
                    }
                }
            }

            if (shouldLogVerbose) {
                VortexLogManager.log("TLS", "TLS handshake succeeded (" + session.getProtocol() + " / " + session.getCipherSuite() + ")");
            }
            return sslSocket;
        } catch (TunnelException te) {
            throw te;
        } catch (SSLException ssle) {
            ErrorCode code = classifySslError(ssle);
            throw new TunnelException(code, "TLS handshake failed: " + ssle.getMessage(), ssle);
        } catch (Exception e) {
            throw new TunnelException(ErrorCode.TLS_HANDSHAKE_FAILED, "TLS setup error: " + e.getMessage(), e);
        }
    }

    private void verifyPinnedCertificate(SSLSession session, String expectedPinSpec) throws TunnelException {
        try {
            Certificate[] certs = session.getPeerCertificates();
            if (certs == null || certs.length == 0) {
                throw new TunnelException(ErrorCode.CERTIFICATE_VERIFY_FAILED, "No peer certificates presented for pinning check");
            }
            Set<String> allowedPins = new HashSet<>();
            for (String p : expectedPinSpec.split(",")) {
                String clean = p.trim().replace(":", "").toLowerCase(Locale.ROOT);
                if (!clean.isEmpty()) allowedPins.add(clean);
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Certificate cert : certs) {
                byte[] digest = md.digest(cert.getEncoded());
                String hex = bytesToHex(digest);
                String b64 = Base64.encodeToString(digest, Base64.NO_WRAP).toLowerCase(Locale.ROOT);
                if (allowedPins.contains(hex) || allowedPins.contains(b64)) {
                    return;
                }
                if (cert instanceof X509Certificate) {
                    byte[] spkiDigest = md.digest(cert.getPublicKey().getEncoded());
                    String spkiHex = bytesToHex(spkiDigest);
                    String spkiB64 = Base64.encodeToString(spkiDigest, Base64.NO_WRAP).toLowerCase(Locale.ROOT);
                    if (allowedPins.contains(spkiHex) || allowedPins.contains(spkiB64)) {
                        return;
                    }
                }
            }
            throw new TunnelException(ErrorCode.CERTIFICATE_VERIFY_FAILED, "Peer certificate SHA-256 does not match pinned certificate");
        } catch (TunnelException te) {
            throw te;
        } catch (Exception e) {
            throw new TunnelException(ErrorCode.CERTIFICATE_VERIFY_FAILED, "Pinning verification failed: " + e.getMessage(), e);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.contains(":")) return true; // IPv6
        return host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
    }

    public static class FormattedPayloadResult {
        public final String payload;
        public final int expectedResponses;
        public final PayloadFinalKind finalKind;
        public final String expectedWsAccept;

        public FormattedPayloadResult(String payload, int expectedResponses, PayloadFinalKind finalKind, String expectedWsAccept) {
            this.payload = payload;
            this.expectedResponses = expectedResponses;
            this.finalKind = finalKind;
            this.expectedWsAccept = expectedWsAccept;
        }
    }

    public String formatPayload(String rawPayload, String sHost, int sPort, String sniHost, String proxyAuthHeader) {
        PayloadFinalKind kind = classifyFinalPayloadRequest(rawPayload, transportNetwork);
        return buildFormattedPayload(rawPayload, sHost, sPort, sniHost, proxyAuthHeader, kind).payload;
    }

    public FormattedPayloadResult buildFormattedPayload(
            String rawPayload,
            String sHost,
            int sPort,
            String sniHost,
            String proxyAuthHeader,
            PayloadFinalKind finalKind) {
        String effectiveSni = resolveEffectiveSni(sniHost);
        String effectiveHost = (wsHost != null && !wsHost.trim().isEmpty()) ? wsHost.trim() : sHost;
        String hostTarget = (sHost != null && !sHost.trim().isEmpty()) ? sHost.trim() : effectiveHost;
        String effectivePath = (wsPath != null && !wsPath.trim().isEmpty()) ? wsPath.trim() : "/";
        if (!effectivePath.startsWith("/")) {
            effectivePath = "/" + effectivePath;
        }

        boolean wasEmptyPayload = (rawPayload == null || rawPayload.trim().isEmpty());
        if (wasEmptyPayload) {
            if (finalKind == PayloadFinalKind.HTTP_CONNECT) {
                String hp = formatHostPort(sHost, sPort);
                rawPayload = "CONNECT " + hp + " HTTP/1.1\r\nHost: " + hp + "\r\nUser-Agent: [ua]\r\n\r\n";
            } else {
                rawPayload = "GET " + effectivePath + " HTTP/1.1\r\n"
                        + "Host: " + effectiveHost + "\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "User-Agent: [ua]\r\n\r\n";
            }
        }

        String p = rawPayload;

        String hostPortFormatted = formatHostPort(sHost, sPort);
        p = replaceIgnoreCase(p, "[host_port]", hostPortFormatted);
        p = replaceIgnoreCase(p, "[server_host]", hostTarget);
        p = replaceIgnoreCase(p, "[host]", hostTarget);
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

        if (p.toLowerCase(Locale.ROOT).contains("[ws_key]")) {
            byte[] wsKeyBytes = new byte[16];
            secureRandom.nextBytes(wsKeyBytes);
            String generatedKey = Base64.encodeToString(wsKeyBytes, Base64.NO_WRAP);
            p = replaceIgnoreCase(p, "[ws_key]", generatedKey);
        }

        // Normalize bare LF/CR into standard HTTP CRLF without altering [split] positions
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

        // Strip trailing CRLFs and trailing split tags at the very end of the payload
        Pattern trailingSplitOrCrlf = Pattern.compile("(?i)(\\r\\n|\\[split\\]|\\[delay_split\\]|\\[instant_split\\]|\\s)+$");
        p = trailingSplitOrCrlf.matcher(p).replaceFirst("");

        // Locate the start of the final HTTP request block (after the last \r\n\r\n or \r\n[split]\r\n)
        // WITHOUT moving [split] tags so segment timing on the wire is preserved.
        Pattern reqBoundary = Pattern.compile("(?i)\\r\\n(?:\\s*\\[(?:split|delay_split|instant_split)\\]\\s*)*\\r\\n");
        Matcher boundaryMatcher = reqBoundary.matcher(p);
        int lastBoundaryEnd = -1;
        while (boundaryMatcher.find()) {
            lastBoundaryEnd = boundaryMatcher.end();
        }
        String prefix = (lastBoundaryEnd >= 0) ? p.substring(0, lastBoundaryEnd) : "";
        String finalBlock = (lastBoundaryEnd >= 0) ? p.substring(lastBoundaryEnd) : p;

        // Rewrite "/" to effectivePath in the final request block when wsPath is non-root
        if (finalKind != PayloadFinalKind.HTTP_CONNECT && !"/".equals(effectivePath) && !finalBlock.contains(effectivePath)) {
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

        String expectedWsAccept = null;
        String finalBlockLower = finalBlock.toLowerCase(Locale.ROOT);
        boolean isWsTransport = "ws".equalsIgnoreCase(transportNetwork) || "ws-framed".equalsIgnoreCase(transportNetwork);
        if (finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE) {
            if (!finalBlockLower.contains("upgrade:")) {
                finalBlock += "\r\nUpgrade: websocket";
            }
            if (!finalBlockLower.contains("connection:")) {
                finalBlock += "\r\nConnection: Upgrade";
            }
            String wsKey = extractHeaderValue(finalBlock, "Sec-WebSocket-Key");
            if ((wsKey == null || wsKey.isEmpty()) && (wasEmptyPayload || isWsTransport)) {
                byte[] wsKeyBytes = new byte[16];
                secureRandom.nextBytes(wsKeyBytes);
                wsKey = Base64.encodeToString(wsKeyBytes, Base64.NO_WRAP);
                finalBlock += "\r\nSec-WebSocket-Key: " + wsKey;
            }
            if (wsKey != null && !wsKey.isEmpty()) {
                expectedWsAccept = computeWebSocketAccept(wsKey);
                if (!finalBlockLower.contains("sec-websocket-version:") && (wasEmptyPayload || isWsTransport)) {
                    finalBlock += "\r\nSec-WebSocket-Version: 13";
                }
            }
        } else if (finalKind == PayloadFinalKind.HTTP_UPGRADE) {
            if (!finalBlockLower.contains("upgrade:")) {
                finalBlock += "\r\nUpgrade: websocket";
            }
            if (!finalBlockLower.contains("connection:")) {
                finalBlock += "\r\nConnection: Upgrade";
            }
        }

        p = prefix + finalBlock + "\r\n\r\n";
        int reqCount = countHttpRequests(p);
        return new FormattedPayloadResult(p, reqCount, finalKind, expectedWsAccept);
    }

    public static String computeWebSocketAccept(String secWebSocketKey) {
        if (secWebSocketKey == null || secWebSocketKey.trim().isEmpty()) return null;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((secWebSocketKey.trim() + WS_GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.encodeToString(digest, Base64.NO_WRAP);
        } catch (Exception e) {
            return null;
        }
    }

    private static String extractHeaderValue(String headers, String headerName) {
        Pattern p = Pattern.compile("(?im)^" + Pattern.quote(headerName) + "\\s*:\\s*([^\\r\\n]+)");
        Matcher m = p.matcher(headers);
        if (m.find()) {
            return m.group(1).trim();
        }
        return null;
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
            sendFragmented(out, data, settings);
        } else {
            out.write(data);
            out.flush();
        }
    }

    public static void sendFragmented(OutputStream out, byte[] data, VortexTunnelSettings settings) throws IOException, InterruptedException {
        int offset = 0;
        Random rnd = new Random();
        int minLen = Math.max(1, parseRangeMin(settings.fragmentLength, 100));
        int maxLen = Math.max(minLen, parseRangeMax(settings.fragmentLength, 200));
        int minInterval = Math.max(0, parseRangeMin(settings.fragmentInterval, 10));
        int maxInterval = Math.max(minInterval, parseRangeMax(settings.fragmentInterval, 20));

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

    private OutputStream wrapFragmentingOutputStreamIfNeeded(OutputStream rawOut, boolean allowPacketFragmentation) {
        if (settings.fragmentEnabled && allowPacketFragmentation) {
            return new FragmentingOutputStream(rawOut, settings);
        }
        return rawOut;
    }

    /**
     * OutputStream wrapper that fragments either TLS ClientHello records ("tlshello")
     * or specific initial outbound write packets (e.g. "1", "1-3") while preserving exact byte order.
     */
    public static class FragmentingOutputStream extends FilterOutputStream {
        private final VortexTunnelSettings settings;
        private final boolean tlsHelloMode;
        private final int startPacket;
        private final int endPacket;
        private int packetCount = 0;
        private boolean tlsHelloFragmented = false;

        public FragmentingOutputStream(OutputStream out, VortexTunnelSettings settings) {
            super(out);
            this.settings = settings;
            String spec = settings.fragmentPackets != null ? settings.fragmentPackets.trim().toLowerCase(Locale.ROOT) : "tlshello";
            if ("tlshello".equals(spec) || spec.isEmpty()) {
                this.tlsHelloMode = true;
                this.startPacket = 1;
                this.endPacket = 1;
            } else {
                this.tlsHelloMode = false;
                this.startPacket = Math.max(1, parseRangeMin(spec, 1));
                this.endPacket = Math.max(this.startPacket, parseRangeMax(spec, this.startPacket));
            }
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) throws IOException {
            if (len <= 0) return;
            packetCount++;
            boolean shouldFragment = false;
            if (tlsHelloMode) {
                if (!tlsHelloFragmented && isTlsClientHelloRecord(b, off, len)) {
                    shouldFragment = true;
                    tlsHelloFragmented = true;
                }
            } else if (packetCount >= startPacket && packetCount <= endPacket) {
                shouldFragment = true;
            }

            if (shouldFragment && len > 1) {
                byte[] slice = new byte[len];
                System.arraycopy(b, off, slice, 0, len);
                try {
                    sendFragmented(out, slice, settings);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted during packet fragmentation", ie);
                }
            } else {
                out.write(b, off, len);
            }
        }

        @Override
        public synchronized void write(int b) throws IOException {
            out.write(b);
        }

        public static boolean isTlsClientHelloRecord(byte[] b, int off, int len) {
            if (len < 6) return false;
            int contentType = b[off] & 0xFF;
            int majorVersion = b[off + 1] & 0xFF;
            int handshakeType = b[off + 5] & 0xFF;
            return contentType == 0x16 && majorVersion == 0x03 && handshakeType == 0x01;
        }
    }

    private static class FragmentingSocketWrapper extends Socket {
        private final Socket delegate;
        private final OutputStream fragmentingOut;

        FragmentingSocketWrapper(Socket delegate, VortexTunnelSettings settings) throws IOException {
            this.delegate = delegate;
            this.fragmentingOut = new FragmentingOutputStream(delegate.getOutputStream(), settings);
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return delegate.getInputStream();
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return fragmentingOut;
        }

        @Override
        public synchronized void close() throws IOException {
            delegate.close();
        }

        @Override
        public boolean isClosed() {
            return delegate.isClosed();
        }

        @Override
        public boolean isConnected() {
            return delegate.isConnected();
        }

        @Override
        public InetAddress getInetAddress() {
            return delegate.getInetAddress();
        }

        @Override
        public int getPort() {
            return delegate.getPort();
        }

        @Override
        public int getLocalPort() {
            return delegate.getLocalPort();
        }

        @Override
        public synchronized void setSoTimeout(int timeout) throws java.net.SocketException {
            delegate.setSoTimeout(timeout);
        }

        @Override
        public synchronized int getSoTimeout() throws java.net.SocketException {
            return delegate.getSoTimeout();
        }
    }

    public static int countHttpRequests(String formattedPayload) {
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

    /**
     * Reads and validates HTTP handshake responses for single or multi-request payloads.
     * Tolerates intermediate CDN/proxy responses (e.g. 409 Conflict, 400, 403, 404, 301, 302, 200)
     * in multi-request split payloads by discarding their bodies and reading until the final 101/200 response.
     * Stops at the exact end of the final "\r\n\r\n" header terminator so any trailing payload/WS frame
     * bytes sent by the server remain untouched in the PushbackInputStream.
     */
    public HandshakeResult consumeHttpHandshakeResponses(
            PushbackInputStream in,
            FormattedPayloadResult fp,
            boolean shouldLogVerbose) throws IOException {
        return consumeHttpHandshakeResponses(null, in, fp, shouldLogVerbose);
    }

    public HandshakeResult consumeHttpHandshakeResponses(
            Socket remoteSocket,
            PushbackInputStream in,
            FormattedPayloadResult fp,
            boolean shouldLogVerbose) throws IOException {
        int expectedRequests = Math.max(1, fp.expectedResponses);
        boolean hasWsAccept = false;
        int lastStatusCode = -1;
        boolean useRfc6455Framing = ("ws".equalsIgnoreCase(transportNetwork) || "ws-framed".equalsIgnoreCase(transportNetwork))
                && fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE;

        for (int r = 0; r < expectedRequests; r++) {
            if (r > 0) {
                skipUntilNextHttpHeader(in);
            }
            String headerStr = readSingleHttpHeader(in);
            String firstLine = headerStr.contains("\r\n") ? headerStr.substring(0, headerStr.indexOf("\r\n")).trim() : headerStr.trim();
            if (shouldLogVerbose) {
                VortexLogManager.log("HTTP", "Server response [" + (r + 1) + "/" + expectedRequests + "]: " + firstLine);
            }

            int statusCode = parseHttpStatusCode(firstLine);
            lastStatusCode = statusCode;

            // Handle 100 Continue transparently within the same request cycle
            if (statusCode == 100) {
                r--;
                continue;
            }

            // 407 Proxy Authentication Required is always fatal and non-retryable
            if (statusCode == 407) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "Proxy authentication required (407): " + firstLine);
            }

            String lowerHeader = headerStr.toLowerCase(Locale.ROOT);
            String receivedWsAccept = extractHeaderValue(headerStr, "Sec-WebSocket-Accept");
            if (receivedWsAccept != null && !receivedWsAccept.isEmpty()) {
                String trimmedAccept = receivedWsAccept.trim();
                if (trimmedAccept.length() != 28 || !trimmedAccept.endsWith("=")) {
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                            "Malformed Sec-WebSocket-Accept header in 101 response: " + trimmedAccept);
                }
                hasWsAccept = true;
            }

            // If the server returned 101 Switching Protocols at any stage, the protocol switch is complete!
            // Enable RFC 6455 framing only when the server actually completed an RFC 6455 handshake (Sec-WebSocket-Accept)
            // or when ws-framed test mode is explicitly requested; raw TCP payload tunnels returning bare 101 stay unframed.
            if (statusCode == 101) {
                boolean framed = (useRfc6455Framing && hasWsAccept) || "ws-framed".equalsIgnoreCase(transportNetwork);
                return new HandshakeResult(framed, 101);
            }

            // Consume any body attached to a non-101 response (e.g. 409 Conflict, 200 OK with body, 301/302/400/403/404)
            // unless it is a bodyless "200 Connection established" response to HTTP CONNECT.
            long contentLength = 0;
            boolean isChunked = lowerHeader.contains("transfer-encoding: chunked");
            if (!lowerHeader.contains("connection established")) {
                contentLength = parseContentLength(headerStr);
                if (contentLength > 0 && contentLength < 262144) {
                    discardBytes(in, contentLength);
                } else if (isChunked) {
                    consumeChunkedBody(in);
                }
            }

            boolean isLastRequest = (r == expectedRequests - 1);
            if (!isLastRequest) {
                // If an intermediate response in a multi-block payload is a bodyless 200 OK, check within 350ms
                // whether a second HTTP response is actually coming. If not, the proxy established the tunnel on the first 200 OK!
                if (statusCode == 200 && contentLength == 0 && !isChunked) {
                    if (!waitForNextHttpHeader(remoteSocket, in, 350)) {
                        return new HandshakeResult(false, 200);
                    }
                }
                continue;
            }

            // Even if r == expectedRequests - 1, check if another HTTP/1.x response is queued in the stream
            if (hasBufferedNextHttpHeader(in)) {
                expectedRequests++;
                continue;
            }

            // HTTP 200 OK / 200 Connection established:
            // Accepted for all TCP/CONNECT/tunnel modes and bodyless 200 responses (like HTTP Custom / DarkTunnel).
            // Only rejected when transportNetwork is explicitly "ws" AND server returned a static webpage with Content-Length > 0.
            if (statusCode == 200) {
                if ("ws".equalsIgnoreCase(transportNetwork)
                        && fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE
                        && contentLength > 0) {
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                            "Expected HTTP 101 Switching Protocols for WebSocket, but received static 200 response (" + firstLine + ")");
                }
                return new HandshakeResult(false, 200);
            }

            // Final response validation when statusCode is neither 101 nor 200
            if (statusCode == 401 || statusCode == 403) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "HTTP access denied (" + statusCode + "): " + firstLine);
            }
            if (statusCode >= 400 && statusCode < 600) {
                if (fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE || fp.finalKind == PayloadFinalKind.HTTP_UPGRADE) {
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "WebSocket/HTTP upgrade rejected (" + statusCode + "): " + firstLine);
                }
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "HTTP handshake rejected (" + statusCode + "): " + firstLine);
            }
            if (fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE || fp.finalKind == PayloadFinalKind.HTTP_UPGRADE) {
                throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                        "Expected HTTP 101 Switching Protocols or 200 OK, but received " + statusCode + " (" + firstLine + ")");
            }
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Unexpected final HTTP status: " + firstLine);
        }

        return new HandshakeResult(useRfc6455Framing && hasWsAccept, lastStatusCode);
    }

    /**
     * Waits up to waitTimeoutMs to see if another "HTTP/1." response header starts arriving on the stream.
     * Any non-HTTP bytes read are pushed back into the PushbackInputStream so tunnel traffic is never lost.
     */
    private boolean waitForNextHttpHeader(Socket socket, PushbackInputStream in, int waitTimeoutMs) throws IOException {
        if (hasBufferedNextHttpHeader(in)) {
            return true;
        }
        if (socket == null) {
            return false;
        }
        int prevTimeout = HANDSHAKE_READ_TIMEOUT_MS;
        try {
            prevTimeout = socket.getSoTimeout();
        } catch (Exception ignored) {
        }
        byte[] peek = new byte[7];
        int readCount = 0;
        try {
            socket.setSoTimeout(waitTimeoutMs);
            while (readCount < 7) {
                int b = in.read();
                if (b == -1) {
                    break;
                }
                peek[readCount++] = (byte) b;
            }
        } catch (SocketTimeoutException ignored) {
            // Timed out waiting for a second HTTP header
        } finally {
            try {
                socket.setSoTimeout(prevTimeout);
            } catch (Exception ignored) {
            }
        }
        if (readCount > 0) {
            in.unread(peek, 0, readCount);
        }
        if (readCount < 7) {
            return false;
        }
        String prefix = new String(peek, 0, 7, StandardCharsets.US_ASCII);
        return "HTTP/1.".equalsIgnoreCase(prefix);
    }

    /**
     * Scans forward in the PushbackInputStream until "HTTP/1." is encountered, then pushes "HTTP/1." back
     * so readSingleHttpHeader can read the next HTTP response cleanly even if an intermediate response
     * had uncounted body bytes.
     */
    private void skipUntilNextHttpHeader(PushbackInputStream in) throws IOException {
        final byte[] target = new byte[]{'H', 'T', 'T', 'P', '/', '1', '.'};
        int matched = 0;
        int scanned = 0;
        while (scanned < MAX_HTTP_HEADER_BYTES) {
            int b = in.read();
            if (b == -1) {
                return;
            }
            scanned++;
            if (b == target[matched]) {
                matched++;
                if (matched == target.length) {
                    in.unread(target);
                    return;
                }
            } else if (b == target[0]) {
                matched = 1;
            } else {
                matched = 0;
            }
        }
    }

    /**
     * Checks without blocking if another "HTTP/1." response is already buffered in the stream.
     */
    private boolean hasBufferedNextHttpHeader(PushbackInputStream in) throws IOException {
        if (in.available() < 7) {
            return false;
        }
        byte[] peek = new byte[7];
        int n = in.read(peek, 0, 7);
        if (n <= 0) {
            return false;
        }
        in.unread(peek, 0, n);
        if (n < 7) {
            return false;
        }
        String prefix = new String(peek, StandardCharsets.US_ASCII);
        return "HTTP/1.".equalsIgnoreCase(prefix);
    }

    public static int parseHttpStatusCode(String statusLine) throws TunnelException {
        if (statusLine == null || !statusLine.toUpperCase(Locale.ROOT).startsWith("HTTP/1.")) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Malformed HTTP status line: " + statusLine);
        }
        String[] parts = statusLine.trim().split("\\s+", 3);
        if (parts.length < 2) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Missing status code in HTTP response: " + statusLine);
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException nfe) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Invalid status code in HTTP response: " + statusLine, nfe);
        }
    }

    private String readSingleHttpHeader(InputStream in) throws IOException {
        ByteArrayOutputStream headerBuf = new ByteArrayOutputStream(512);
        int matched = 0;
        int b;
        while ((b = in.read()) != -1) {
            headerBuf.write(b);
            if (headerBuf.size() > MAX_HTTP_HEADER_BYTES) {
                throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "HTTP response header exceeded maximum allowed size (64KB)");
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
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Remote server closed connection (EOF) before HTTP handshake response");
        }
        if (matched < 4) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Truncated HTTP response header (EOF before CRLFCRLF)");
        }
        return headerBuf.toString(StandardCharsets.ISO_8859_1.name());
    }

    private void discardBytes(InputStream in, long count) throws IOException {
        long remaining = count;
        byte[] buf = acquireRelayBuffer();
        try {
            while (remaining > 0) {
                int toRead = (int) Math.min(buf.length, remaining);
                int n = in.read(buf, 0, toRead);
                if (n == -1) {
                    throw new EOFException("Unexpected EOF while discarding HTTP response body");
                }
                remaining -= n;
            }
        } finally {
            releaseRelayBuffer(buf);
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
                readAsciiLineCrlf(in);
                break;
            }
            discardBytes(in, chunkSize);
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

    private void pipeTraffic(
            Socket clientSocket,
            Socket remoteSocket,
            PushbackInputStream remoteIn,
            OutputStream remoteOut,
            boolean isWebSocketFramed) throws InterruptedException {
        int currentActive = activeRelayStreams.incrementAndGet();
        peakConcurrentStreams.accumulateAndGet(currentActive, Math::max);
        long now = System.currentTimeMillis();
        lastRelayActivityTimeMs.set(now);
        int effectiveIdleMs = getEffectiveRelayIdleTimeoutMs(isWebSocketFramed);
        try {
            try {
                clientSocket.setSoTimeout(effectiveIdleMs);
            } catch (Exception ignored) {
            }
            if (isWebSocketFramed) {
                pipeWebSocketFramed(clientSocket, remoteSocket, remoteIn, remoteOut, effectiveIdleMs);
            } else {
                pipeBidirectional(clientSocket, remoteSocket, remoteIn, remoteOut, effectiveIdleMs);
            }
        } finally {
            activeRelayStreams.decrementAndGet();
        }
    }

    private void pipeBidirectional(
            Socket clientSocket,
            Socket remoteSocket,
            PushbackInputStream remoteIn,
            OutputStream remoteOut,
            int effectiveIdleMs) throws InterruptedException {
        final AtomicLong streamLastActivityMs = new AtomicLong(System.currentTimeMillis());
        final AtomicBoolean clientEofReached = new AtomicBoolean(false);
        final AtomicBoolean remoteEofReached = new AtomicBoolean(false);
        final int allowedRenewals = this.maxIdleRenewals;

        Thread t1 = new Thread(() -> {
            byte[] buffer = acquireRelayBuffer();
            int idleRenewals = 0;
            try {
                InputStream in = clientSocket.getInputStream();
                while (isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteSocket.isClosed()) {
                    int n;
                    try {
                        n = in.read(buffer);
                    } catch (SocketTimeoutException ste) {
                        if (remoteEofReached.get() || !isRunning || reconnectingPaused.get()) {
                            break;
                        }
                        long sinceAnyActivity = System.currentTimeMillis() - streamLastActivityMs.get();
                        if (sinceAnyActivity < effectiveIdleMs) {
                            // RemoteToClient is actively transferring data (e.g. large download/video stream); do not time out ClientToRemote!
                            idleRenewals = 0;
                            continue;
                        }
                        if (idleRenewals < allowedRenewals && !clientSocket.isInputShutdown() && !remoteSocket.isOutputShutdown()) {
                            idleRenewals++;
                            continue;
                        }
                        break;
                    }
                    if (n == -1) {
                        break;
                    }
                    idleRenewals = 0;
                    long now = System.currentTimeMillis();
                    streamLastActivityMs.set(now);
                    lastRelayActivityTimeMs.set(now);
                    totalBytesUplink.addAndGet(n);
                    remoteOut.write(buffer, 0, n);
                    remoteOut.flush();
                }
                clientEofReached.set(true);
                shutdownOutputQuietly(remoteSocket);
                // Give remoteSocket up to 5s to finish sending any remaining response bytes after client EOF,
                // preventing half-open CDN sockets from hanging indefinitely.
                try {
                    remoteSocket.setSoTimeout(5_000);
                } catch (Exception ignored) {
                }
            } catch (IOException ignored) {
                clientEofReached.set(true);
                closeQuietly(remoteSocket);
            } finally {
                releaseRelayBuffer(buffer);
            }
        }, "Pipe-ClientToRemote");
        t1.setDaemon(true);
        t1.start();

        // Run RemoteToClient directly on the current worker thread to halve thread count per stream
        byte[] buffer = acquireRelayBuffer();
        int idleRenewals = 0;
        try {
            OutputStream out = clientSocket.getOutputStream();
            while (isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteSocket.isClosed()) {
                int n;
                try {
                    n = remoteIn.read(buffer);
                } catch (SocketTimeoutException ste) {
                    if (clientEofReached.get() || !isRunning || reconnectingPaused.get()) {
                        break;
                    }
                    long sinceAnyActivity = System.currentTimeMillis() - streamLastActivityMs.get();
                    if (sinceAnyActivity < effectiveIdleMs) {
                        // ClientToRemote was active during this window; reset idle renewal counter and keep reading
                        idleRenewals = 0;
                        continue;
                    }
                    if (idleRenewals < allowedRenewals && !remoteSocket.isInputShutdown() && !clientSocket.isOutputShutdown()) {
                        idleRenewals++;
                        continue;
                    }
                    break;
                }
                if (n == -1) {
                    break;
                }
                idleRenewals = 0;
                long now = System.currentTimeMillis();
                streamLastActivityMs.set(now);
                lastRelayActivityTimeMs.set(now);
                lastDownlinkActivityTimeMs.set(now);
                totalBytesDownlink.addAndGet(n);
                consecutiveFailures.set(0);
                out.write(buffer, 0, n);
                out.flush();
            }
            remoteEofReached.set(true);
            shutdownOutputQuietly(clientSocket);
            try {
                clientSocket.setSoTimeout(2_000);
            } catch (Exception ignored) {
            }
        } catch (IOException ignored) {
            remoteEofReached.set(true);
            closeQuietly(clientSocket);
        } finally {
            releaseRelayBuffer(buffer);
        }

        t1.join(2_500);
        closeQuietly(clientSocket);
        closeQuietly(remoteSocket);
    }

    /**
     * Bridges raw TCP stream from local Xray/SSH/OpenVPN client <-> RFC 6455 WebSocket frames on remoteSocket,
     * with demand-driven RFC 6455 Ping (0x89) / Pong (0x8A) keep-alive frames so idle WebSocket tunnels stay alive indefinitely.
     */
    private void pipeWebSocketFramed(
            Socket clientSocket,
            Socket remoteSocket,
            PushbackInputStream in,
            OutputStream remoteOut,
            int effectiveIdleMs) throws InterruptedException {
        final Object remoteWriteLock = new Object();
        final AtomicBoolean streamAlive = new AtomicBoolean(true);
        final AtomicBoolean clientEofReached = new AtomicBoolean(false);
        final AtomicLong streamLastActivityMs = new AtomicLong(System.currentTimeMillis());
        final int allowedRenewals = Math.max(DEFAULT_MAX_IDLE_RENEWALS, this.maxIdleRenewals);

        Thread wsKeepAlive = new Thread(() -> {
            byte[] maskKey = new byte[4];
            byte[] pingPayload = new byte[]{'k', 'a'};
            while (streamAlive.get() && isRunning && !remoteSocket.isClosed()) {
                try {
                    Thread.sleep(WS_KEEPALIVE_INTERVAL_MS);
                    if (!streamAlive.get() || !isRunning || remoteSocket.isClosed()) {
                        break;
                    }
                    long idleForMs = System.currentTimeMillis() - streamLastActivityMs.get();
                    if (idleForMs < WS_KEEPALIVE_INTERVAL_MS - 1_000L) {
                        // Data was exchanged recently; skip redundant Ping frame to save CPU/battery
                        continue;
                    }
                    secureRandom.nextBytes(maskKey);
                    byte[] pingFrame = buildMaskedWebSocketFrame((byte) 0x89, pingPayload, 0, pingPayload.length, maskKey);
                    synchronized (remoteWriteLock) {
                        remoteOut.write(pingFrame);
                        remoteOut.flush();
                    }
                } catch (InterruptedException ie) {
                    break;
                } catch (IOException ioe) {
                    break;
                }
            }
        }, "WS-KeepAlive");
        wsKeepAlive.setDaemon(true);
        wsKeepAlive.start();

        Thread clientToRemote = new Thread(() -> {
            byte[] buffer = acquireRelayBuffer();
            byte[] maskKey = new byte[4];
            int idleRenewals = 0;
            try {
                InputStream clientIn = clientSocket.getInputStream();
                while (streamAlive.get() && isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteSocket.isClosed()) {
                    int n;
                    try {
                        n = clientIn.read(buffer);
                    } catch (SocketTimeoutException ste) {
                        if (!streamAlive.get() || !isRunning || reconnectingPaused.get()) {
                            break;
                        }
                        if ((System.currentTimeMillis() - streamLastActivityMs.get()) < effectiveIdleMs || idleRenewals < allowedRenewals) {
                            idleRenewals++;
                            continue;
                        }
                        break;
                    }
                    if (n == -1) {
                        break;
                    }
                    idleRenewals = 0;
                    long now = System.currentTimeMillis();
                    streamLastActivityMs.set(now);
                    lastRelayActivityTimeMs.set(now);
                    totalBytesUplink.addAndGet(n);
                    secureRandom.nextBytes(maskKey);
                    byte[] frame = buildMaskedWebSocketFrame((byte) 0x82, buffer, 0, n, maskKey);
                    synchronized (remoteWriteLock) {
                        remoteOut.write(frame);
                        remoteOut.flush();
                    }
                }
                clientEofReached.set(true);
                // Send masked WebSocket Close frame (0x88) on clean local EOF
                secureRandom.nextBytes(maskKey);
                byte[] closeFrame = buildMaskedWebSocketFrame((byte) 0x88, new byte[]{0x03, (byte) 0xE8}, 0, 2, maskKey);
                synchronized (remoteWriteLock) {
                    remoteOut.write(closeFrame);
                    remoteOut.flush();
                }
                shutdownOutputQuietly(remoteSocket);
                try {
                    remoteSocket.setSoTimeout(5_000);
                } catch (Exception ignored) {
                }
            } catch (IOException ignored) {
                clientEofReached.set(true);
                closeQuietly(remoteSocket);
            } finally {
                releaseRelayBuffer(buffer);
                streamAlive.set(false);
                wsKeepAlive.interrupt();
            }
        }, "WS-ClientToRemote");
        clientToRemote.setDaemon(true);
        clientToRemote.start();

        // Run WS-RemoteToClient directly on the current worker thread
        byte[] chunkBuf = acquireRelayBuffer();
        try {
            OutputStream clientOut = clientSocket.getOutputStream();

            byte[] header2 = new byte[2];
            byte[] maskKey = new byte[4];
            int idleRenewals = 0;

            while (isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteSocket.isClosed()) {
                boolean hasHeader;
                try {
                    hasHeader = readFullyOrEof(in, header2, 2);
                } catch (SocketTimeoutException ste) {
                    if (clientEofReached.get() || !isRunning || reconnectingPaused.get()) {
                        break;
                    }
                    if ((System.currentTimeMillis() - streamLastActivityMs.get()) < effectiveIdleMs || idleRenewals < allowedRenewals) {
                        idleRenewals++;
                        // Send on-demand RFC 6455 Ping (0x89) to verify WebSocket peer liveness
                        byte[] pingMask = new byte[4];
                        secureRandom.nextBytes(pingMask);
                        byte[] pingFrame = buildMaskedWebSocketFrame((byte) 0x89, new byte[]{'k', 'a'}, 0, 2, pingMask);
                        synchronized (remoteWriteLock) {
                            remoteOut.write(pingFrame);
                            remoteOut.flush();
                        }
                        continue;
                    }
                    break;
                }
                if (!hasHeader) {
                    break;
                }
                idleRenewals = 0;
                long now = System.currentTimeMillis();
                streamLastActivityMs.set(now);
                lastRelayActivityTimeMs.set(now);
                consecutiveFailures.set(0);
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

                if (payloadLen < 0 || payloadLen > MAX_WS_FRAME_PAYLOAD_BYTES) {
                    throw new IOException("WebSocket frame payload length out of bounds: " + payloadLen);
                }

                if (masked) {
                    readFully(in, maskKey, 4);
                }

                if (opcode == 0x0 || opcode == 0x1 || opcode == 0x2) {
                    // Continuation (0x0), Text (0x1), or Binary (0x2) frame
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
                        totalBytesDownlink.addAndGet(r);
                        remaining -= r;
                    }
                    lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                    clientOut.flush();
                } else if (opcode == 0x8) {
                    // Close frame -> reply with masked Close frame and exit loop
                    int closeLen = (int) Math.min(payloadLen, 125);
                    byte[] closeData = new byte[closeLen];
                    if (closeLen > 0) {
                        readFully(in, closeData, closeLen);
                        if (masked) {
                            for (int i = 0; i < closeLen; i++) {
                                closeData[i] ^= maskKey[i & 3];
                            }
                        }
                    }
                    if (payloadLen > closeLen) {
                        discardBytes(in, payloadLen - closeLen);
                    }
                    byte[] closeReplyMask = new byte[4];
                    secureRandom.nextBytes(closeReplyMask);
                    byte[] replyFrame = buildMaskedWebSocketFrame((byte) 0x88, closeData, 0, closeLen, closeReplyMask);
                    synchronized (remoteWriteLock) {
                        try {
                            remoteOut.write(replyFrame);
                            remoteOut.flush();
                        } catch (IOException ignored) {
                        }
                    }
                    break;
                } else if (opcode == 0x9) {
                    // Ping frame -> reply with masked Pong (0x8A)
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
                    if (opcode == 0xA) {
                        lastPongReceivedTimeMs.set(now);
                        lastDownlinkActivityTimeMs.set(now);
                    }
                    if (payloadLen > 0) {
                        discardBytes(in, payloadLen);
                    }
                }
            }
            shutdownOutputQuietly(clientSocket);
            try {
                clientSocket.setSoTimeout(2_000);
            } catch (Exception ignored) {
            }
        } catch (IOException ignored) {
            closeQuietly(clientSocket);
        } finally {
            releaseRelayBuffer(chunkBuf);
            streamAlive.set(false);
            wsKeepAlive.interrupt();
        }

        clientToRemote.join(2_500);
        closeQuietly(clientSocket);
        closeQuietly(remoteSocket);
    }

    public static byte[] buildMaskedWebSocketFrame(byte firstByte, byte[] data, int offset, int length, byte[] maskKey) {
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

    public static RemoteProxyInfo parseRemoteProxy(String proxyStr) {
        if (proxyStr == null || proxyStr.trim().isEmpty()) {
            return null;
        }
        String raw = proxyStr.trim();
        RemoteProxyInfo info = new RemoteProxyInfo();

        String lower = raw.toLowerCase(Locale.ROOT);
        if (lower.startsWith("socks5://") || lower.startsWith("socks://")) {
            info.isSocks5 = true;
            raw = raw.substring(raw.indexOf("://") + 3);
        } else if (lower.startsWith("http://") || lower.startsWith("https://")) {
            raw = raw.substring(raw.indexOf("://") + 3);
        }

        String hostPortStr;
        if (raw.contains("@")) {
            int atIndex = raw.lastIndexOf('@');
            String userPass = raw.substring(0, atIndex);
            hostPortStr = raw.substring(atIndex + 1);
            int colon = userPass.indexOf(':');
            if (colon >= 0) {
                info.username = userPass.substring(0, colon);
                info.password = userPass.substring(colon + 1);
            } else {
                info.username = userPass;
                info.password = "";
            }
            info.authHeader = "Basic " + Base64.encodeToString(userPass.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
        } else {
            hostPortStr = raw;
        }

        try {
            if (hostPortStr.startsWith("[")) {
                int endBracket = hostPortStr.indexOf(']');
                if (endBracket < 0) return null;
                info.host = hostPortStr.substring(1, endBracket);
                int colonIndex = hostPortStr.lastIndexOf(':');
                if (colonIndex > endBracket) {
                    info.port = Integer.parseInt(hostPortStr.substring(colonIndex + 1).trim());
                } else {
                    info.port = info.isSocks5 ? 1080 : 80;
                }
            } else {
                String[] parts = hostPortStr.split(":", 2);
                info.host = parts[0].trim();
                info.port = (parts.length > 1) ? Integer.parseInt(parts[1].trim()) : (info.isSocks5 ? 1080 : 80);
            }
        } catch (NumberFormatException e) {
            return null;
        }

        return info;
    }

    public static String formatHostPort(String host, int port) {
        if (host != null && host.contains(":") && !host.startsWith("[")) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }

    private String replaceIgnoreCase(String source, String target, String replacement) {
        return Pattern.compile(Pattern.quote(target), Pattern.CASE_INSENSITIVE)
                .matcher(source)
                .replaceAll(Matcher.quoteReplacement(replacement));
    }

    public static int parseRangeMin(String rangeStr, int defaultVal) {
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

    public static int parseRangeMax(String rangeStr, int defaultVal) {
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

    private void shutdownOutputQuietly(Socket socket) {
        if (socket != null && !socket.isClosed() && !(socket instanceof SSLSocket)) {
            try {
                socket.shutdownOutput();
            } catch (IOException ignored) {
            }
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
