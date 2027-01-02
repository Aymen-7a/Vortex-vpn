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
import java.net.URI;
import java.net.URISyntaxException;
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
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.ThreadLocalRandom;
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
    private static final Set<String> DIAGNOSTIC_TRANSPORTS = Set.of(
            "tcp", "raw", "ws", "ws-framed", "grpc", "xhttp", "splithttp",
            "httpupgrade", "ssh", "openvpn", "kcp", "quic", "h2", "http");
    static final String DEFAULT_USER_AGENT = "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final long DNS_CACHE_TTL_MS = 300_000L;
    private static final long ERROR_LOG_COOLDOWN_MS = 2_500L;
    private static final int CONNECT_TIMEOUT_MS = 12_000;
    private static final int HANDSHAKE_READ_TIMEOUT_MS = 12_000;
    public static final int DEFAULT_RELAY_IDLE_TIMEOUT_MS = 180_000;
    public static final int LONG_LIVED_RELAY_IDLE_TIMEOUT_MS = 300_000;
    public static final int DEFAULT_MAX_IDLE_RENEWALS = 480; // At least 24 h at the shortest default relay timeout.
    public static final long WS_KEEPALIVE_INTERVAL_MS = 10_000L;
    public static final long WS_ADAPTIVE_MIN_KEEPALIVE_MS = 6_000L;
    public static final long MAX_WARM_CONNECTION_AGE_MS = 10_000L;
    public static final int MAX_WARM_POOL_SIZE = 4;
    public static final int HIGH_SPEED_SOCKET_BUFFER_BYTES = 524_288; // 512 KB per socket direction (V8 Turbo Buffer)
    public static final int MAX_TURBO_SOCKET_BUFFER_BYTES = HIGH_SPEED_SOCKET_BUFFER_BYTES * 2; // 1 MB per socket direction in Max Turbo Mode
    public static final int KERNEL_TCP_KEEPIDLE_SECONDS = 8;
    public static final int KERNEL_TCP_KEEPINTVL_SECONDS = 4;
    public static final int KERNEL_TCP_KEEPCNT = 3;
    public static final int KERNEL_TCP_USER_TIMEOUT_MS = 20_000;
    private static final Pattern CONNECTION_HEADER = Pattern.compile("(?im)^Connection:[ \\t]*([^\\r\\n]*)");
    private static final String SPLIT_TOKEN =
            "\\[(?:split|splitnodelay|instant_split|delay|delay_split|split_delay)\\]";
    static final Pattern SPLITS = Pattern.compile("(?i)" + SPLIT_TOKEN);
    private static final Pattern RANGE = Pattern.compile("([0-9]{1,10})(?:\\s*-\\s*([0-9]{1,10}))?");
    private static final Pattern PROXY_CREDENTIAL = Pattern.compile("(?im)^[ \\t]*Proxy-Authorization[ \\t]*:");
    private static final int MAX_HTTP_HEADER_BYTES = 65_536;
    private static final long MAX_WS_FRAME_PAYLOAD_BYTES = 16L * 1024L * 1024L;
    public static final int RELAY_BUFFER_SIZE = 65_536; // 64 KB zero-allocation pooled relay buffers for maximum throughput
    private static final int MAX_POOLED_BUFFERS = 96;
    private static final int BACKPRESSURE_QUEUE_CAPACITY = 256;
    private static final long BACKPRESSURE_OFFER_TIMEOUT_MS = 5_000L;
    public static final long RAPID_KEY_EXCHANGE_WINDOW_MS = 3_500L;
    public static final int MIN_KEY_EXCHANGE_UPLINK_BYTES = 16;
    public static final int MIN_KEY_EXCHANGE_DOWNLINK_BYTES = 16;
    public static final int MAX_ZERO_DROP_REPLAY_BYTES = 32_768;
    private static final AtomicLong GLOBAL_CONNECTION_SEQ = new AtomicLong(1L);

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
        private final AtomicInteger outstanding = new AtomicInteger();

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
                // getActiveCount() misses work between submission and worker start.
                // A burst of long-lived relays could otherwise remain queued behind
                // the first few connections forever, even with unused capacity.
                if (outstanding.get() > poolSize && poolSize < exec.getMaximumPoolSize()) {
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
        ) {
            @Override
            public void execute(Runnable task) {
                queue.outstanding.incrementAndGet();
                try {
                    super.execute(task);
                } catch (RuntimeException | Error rejected) {
                    queue.outstanding.decrementAndGet();
                    throw rejected;
                }
            }

            @Override
            protected void afterExecute(Runnable task, Throwable failure) {
                queue.outstanding.decrementAndGet();
                super.afterExecute(task, failure);
            }
        };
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
        OPAQUE_PREFACE,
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

    public enum TunnelState {
        DISCONNECTED,
        TCP_CONNECTING,
        TCP_CONNECTED,
        OUTER_TLS_HANDSHAKE,
        OUTER_TLS_VERIFIED,
        PROXY_AUTHENTICATION,
        PROXY_TUNNEL_ESTABLISHED,
        INNER_TLS_HANDSHAKE,
        INNER_TLS_VERIFIED,
        HTTP_HANDSHAKE,
        WEBSOCKET_ESTABLISHED,
        PROTOCOL_AUTHENTICATION,
        KEY_EXCHANGE,
        DATA_PLANE_VERIFICATION,
        TUNNEL_READY,
        DEGRADED,
        RECONNECTING,
        FAILED,
        CLOSING
    }

    public static class TunnelException extends IOException {
        public final ErrorCode errorCode;
        public final int httpStatusCode;
        public final long retryAfterMs;

        public TunnelException(ErrorCode errorCode, String message) {
            this(errorCode, message, -1, 0L, null);
        }

        public TunnelException(ErrorCode errorCode, String message, Throwable cause) {
            this(errorCode, message, -1, 0L, cause);
        }

        public TunnelException(ErrorCode errorCode, String message, int httpStatusCode, long retryAfterMs) {
            this(errorCode, message, httpStatusCode, retryAfterMs, null);
        }

        public TunnelException(ErrorCode errorCode, String message, int httpStatusCode, long retryAfterMs, Throwable cause) {
            super(message, cause);
            this.errorCode = errorCode;
            this.httpStatusCode = httpStatusCode;
            this.retryAfterMs = Math.max(0L, retryAfterMs);
        }
    }

    public interface TunnelEventListener {
        default void onPhaseChanged(String phase) {}
        default void onStateChanged(TunnelState state) {}
        default void onHandshakeSuccess(ConnectionMode mode, boolean isWebSocketFramed) {}
        default void onHandshakeFailure(ErrorCode errorCode, String message) {}
    }

    private static class CachedDnsEntry {
        final InetAddress[] candidates;
        final AtomicInteger preferredIndex = new AtomicInteger(0);
        final long timestamp;
        volatile boolean pinnedWorking;

        CachedDnsEntry(InetAddress[] candidates, long timestamp, boolean pinnedWorking) {
            this.candidates = (candidates != null && candidates.length > 0) ? candidates : new InetAddress[0];
            this.timestamp = timestamp;
            this.pinnedWorking = pinnedWorking;
        }

        InetAddress currentAddress() {
            if (candidates.length == 0) return null;
            int idx = Math.floorMod(preferredIndex.get(), candidates.length);
            return candidates[idx];
        }

        void rotateNextCandidate() {
            if (candidates.length > 1) {
                preferredIndex.incrementAndGet();
            }
        }
    }

    private static final class WarmUpstreamConnection {
        final Socket remoteSocket;
        final Socket tlsOrPlainSocket;
        final Socket relaySocket;
        final PushbackInputStream relayIn;
        final OutputStream relayOut;
        final boolean isWsFramed;
        final HandshakeResult hsResult;
        final ConnectionMode mode;
        final String connectHost;
        final long createdAtMs;

        WarmUpstreamConnection(
                Socket remoteSocket,
                Socket tlsOrPlainSocket,
                Socket relaySocket,
                PushbackInputStream relayIn,
                OutputStream relayOut,
                boolean isWsFramed,
                HandshakeResult hsResult,
                ConnectionMode mode,
                String connectHost,
                long createdAtMs) {
            this.remoteSocket = remoteSocket;
            this.tlsOrPlainSocket = tlsOrPlainSocket;
            this.relaySocket = relaySocket;
            this.relayIn = relayIn;
            this.relayOut = relayOut;
            this.isWsFramed = isWsFramed;
            this.hsResult = hsResult;
            this.mode = mode;
            this.connectHost = connectHost;
            this.createdAtMs = createdAtMs;
        }

        boolean isHealthy(long nowMs) {
            return relaySocket != null
                    && !relaySocket.isClosed()
                    && relaySocket.isConnected()
                    && !relaySocket.isInputShutdown()
                    && !relaySocket.isOutputShutdown()
                    && (nowMs - createdAtMs) <= MAX_WARM_CONNECTION_AGE_MS;
        }
    }

    private static final ConcurrentHashMap<String, CachedDnsEntry> dnsCache = new ConcurrentHashMap<>();

    private final SocketProtect socketProtect;
    private final V2RayPayload customV2Ray;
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
    // High-water mark only. Concurrent XHTTP sockets and repeated attempts
    // must not continually extend the verifier's deadline.
    private final AtomicInteger payloadMilestone = new AtomicInteger();
    private final AtomicLong payloadRetryAfterMs = new AtomicLong();
    private final AtomicBoolean payloadForbidden = new AtomicBoolean();
    private final AtomicBoolean tunnelVerified = new AtomicBoolean(false);
    private volatile CharSequence proxyNotice = "";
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
    private volatile String openVpnUnexpectedReply;
    private final AtomicReference<OpenVpnHandoff.Failure> openVpnHandoffFailure = new AtomicReference<>();
    private volatile String pendingOpenVpnHost;
    private final AtomicLong lastRelayActivityTimeMs = new AtomicLong(0L);
    private final AtomicLong lastDownlinkActivityTimeMs = new AtomicLong(0L);
    private final AtomicLong lastPongReceivedTimeMs = new AtomicLong(0L);
    private final AtomicLong lastPingSentTimeMs = new AtomicLong(0L);
    private final AtomicLong lastErrorLogTime = new AtomicLong(0L);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);
    private final AtomicInteger unansweredWsPings = new AtomicInteger(0);
    private final ConcurrentLinkedQueue<WarmUpstreamConnection> warmConnectionPool = new ConcurrentLinkedQueue<>();
    private final AtomicInteger warmPoolCount = new AtomicInteger(0);
    private final AtomicBoolean warmReplenishInProgress = new AtomicBoolean(false);
    private final AtomicLong warmPoolHits = new AtomicLong(0L);
    private final AtomicLong antiIdlePulseCount = new AtomicLong(0L);
    private final AtomicLong zeroDropReplayCount = new AtomicLong(0L);
    private volatile boolean preWarmEnabled = false;
    private volatile boolean primaryLoggingEngine = true;
    private volatile int customRelayIdleTimeoutMs = 0;
    private volatile int maxIdleRenewals = DEFAULT_MAX_IDLE_RENEWALS;
    private volatile int connectTimeoutMs = CONNECT_TIMEOUT_MS;
    private volatile int proxyHandshakeTimeoutMs = HANDSHAKE_READ_TIMEOUT_MS;
    private volatile int tlsHandshakeTimeoutMs = HANDSHAKE_READ_TIMEOUT_MS;
    private volatile int httpHandshakeTimeoutMs = HANDSHAKE_READ_TIMEOUT_MS;
    private volatile long wsKeepAliveIntervalMs = WS_KEEPALIVE_INTERVAL_MS;
    private volatile boolean strictWebSocketHandshake = false;
    private volatile TunnelState tunnelState = TunnelState.DISCONNECTED;
    private volatile String lastNegotiatedAlpn = "-";
    private volatile String lastTlsVerifyStatus = "-";
    private volatile String lastWsVerifyStatus = "-";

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
        private boolean explicitHttp;
        private boolean https;
    }

    public static class HandshakeResult {
        public final boolean isWebSocketFramed;
        public final int finalStatusCode;
        public final String httpVersion;
        public final String responseLayer;
        public final String wsVerificationResult;
        public final int requestNumber;
        private final CharSequence notice;

        public HandshakeResult(boolean isWebSocketFramed, int finalStatusCode) {
            this(isWebSocketFramed, finalStatusCode, "HTTP/1.1", "ORIGIN", isWebSocketFramed ? "RFC6455_VERIFIED" : "RAW_STREAM");
        }

        public HandshakeResult(boolean isWebSocketFramed, int finalStatusCode, String httpVersion, String responseLayer, String wsVerificationResult) {
            this(isWebSocketFramed, finalStatusCode, httpVersion, responseLayer, wsVerificationResult, 1);
        }

        HandshakeResult(boolean isWebSocketFramed, int finalStatusCode, String httpVersion,
                        String responseLayer, String wsVerificationResult, int requestNumber) {
            this(isWebSocketFramed, finalStatusCode, httpVersion, responseLayer, wsVerificationResult,
                    requestNumber, null);
        }

        HandshakeResult(boolean isWebSocketFramed, int finalStatusCode, String httpVersion,
                        String responseLayer, String wsVerificationResult, int requestNumber, String validatedHeader) {
            this.notice = isWebSocketFramed ? "" : TunnelNotice.proxyDisplay(validatedHeader);
            this.requestNumber = requestNumber;
            this.isWebSocketFramed = isWebSocketFramed;
            this.finalStatusCode = finalStatusCode;
            this.httpVersion = httpVersion != null ? httpVersion : "HTTP/1.1";
            this.responseLayer = responseLayer != null ? responseLayer : "ORIGIN";
            this.wsVerificationResult = wsVerificationResult != null ? wsVerificationResult : "-";
        }
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort) {
        this(socketProtect, settings, serverHost, serverPort, "tcp", "", "/");
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost, int serverPort, String transportNetwork, String wsHost, String wsPath) {
        this(socketProtect, settings, serverHost, serverPort, transportNetwork, wsHost, wsPath, null);
    }

    public LocalTunnelEngine(SocketProtect socketProtect, VortexTunnelSettings settings, String serverHost,
                             int serverPort, String transportNetwork, String wsHost, String wsPath,
                             V2RayPayload customV2Ray) {
        this.customV2Ray = customV2Ray;
        this.socketProtect = socketProtect;
        this.settings = settings != null ? settings : new VortexTunnelSettings();
        this.settings.normalizeAndMigrate();
        this.serverHost = customV2Ray != null ? customV2Ray.host : (serverHost != null ? serverHost.trim() : "");
        this.serverPort = customV2Ray != null ? customV2Ray.port : serverPort;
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

    public boolean isAdaptivePayload() {
        return customV2Ray != null && VortexTunnelSettings.hasNativeHttpTransport(transportNetwork);
    }

    private boolean payloadStartupBlocked() {
        return !tunnelVerified.get() && (openVpnHandoffFailure.get() != null
                || (isAdaptivePayload() && (payloadForbidden.get() || payloadRetryAfterMs.get() > 0)));
    }

    public int getPayloadMilestone() {
        return payloadMilestone.get();
    }

    public boolean hasPayloadHandoff() {
        return customV2Ray != null && firstHandshakeCompleted.get();
    }

    public long getPayloadRetryAfterMs() {
        OpenVpnHandoff.Failure rejected = openVpnHandoffFailure.get();
        return rejected == null ? payloadRetryAfterMs.get() : rejected.retryAfterMs;
    }

    public long getTotalBytesUplink() {
        return totalBytesUplink.get();
    }

    public long getTotalBytesDownlink() {
        return totalBytesDownlink.get();
    }

    public ErrorCode getOpenVpnHandoffFailure() {
        OpenVpnHandoff.Failure rejected = openVpnHandoffFailure.get();
        return rejected == null ? null : rejected.errorCode;
    }

    // A definitive reply on the dedicated stream is not a secondary socket
    // failure. Report it before closing the stream or waking the native client.
    private void rejectOpenVpnHandoff(OpenVpnHandoff.Failure failure) {
        if (!isRunning || reconnectingPaused.get() || tunnelVerified.get()
                || !openVpnHandoffFailure.compareAndSet(null, failure)) return;
        onOpenVpnStartupFailure();
        VortexLogManager.logError("OpenVPN", failure.errorCode, failure.getMessage());
        TunnelEventListener listener = eventListener;
        if (listener != null) listener.onHandshakeFailure(failure.errorCode, failure.getMessage());
    }

    /** Fixed diagnostic categories only. No addresses, banners or packet data. */
    public String onOpenVpnStartupFailure() {
        if (!"openvpn".equalsIgnoreCase(transportNetwork) || tunnelVerified.get()) return null;
        String failed = pendingOpenVpnHost;
        pendingOpenVpnHost = null;
        if (failed != null) rotateOrInvalidateHostCache(failed);
        if (!firstHandshakeCompleted.get()) return "Transport handshake incomplete";
        OpenVpnHandoff.Failure rejected = openVpnHandoffFailure.get();
        if (rejected != null) return rejected.getMessage();
        String unexpected = openVpnUnexpectedReply;
        if (unexpected != null) return unexpected;
        if (totalBytesUplink.get() == 0) return "Transport open, no OpenVPN client data";
        if (totalBytesDownlink.get() == 0) return "OpenVPN client data sent, no reply from relay";
        return "Relay traffic in both directions, OpenVPN session incomplete";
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

    private final AtomicLong lastKeyExchangeLatencyMs = new AtomicLong(-1L);
    private final AtomicBoolean keyExchangeVerified = new AtomicBoolean(false);
    private final AtomicInteger stalledKeyExchangeCount = new AtomicInteger(0);

    public static final class KeyExchangeAssessment {
        public final boolean keysExchanged;
        public final boolean rapidKeyExchange;
        public final boolean reconnectionNecessary;
        public final long keyExchangeLatencyMs;
        public final long uplinkBytes;
        public final long downlinkBytes;
        public final String reason;

        public KeyExchangeAssessment(
                boolean keysExchanged,
                boolean rapidKeyExchange,
                boolean reconnectionNecessary,
                long keyExchangeLatencyMs,
                long uplinkBytes,
                long downlinkBytes,
                String reason) {
            this.keysExchanged = keysExchanged;
            this.rapidKeyExchange = rapidKeyExchange;
            this.reconnectionNecessary = reconnectionNecessary;
            this.keyExchangeLatencyMs = keyExchangeLatencyMs;
            this.uplinkBytes = uplinkBytes;
            this.downlinkBytes = downlinkBytes;
            this.reason = reason;
        }
    }

    /**
     * Legacy byte-count heuristic for stall diagnostics only. It cannot prove
     * authentication, and is never used to set the verified state.
     */
    public static KeyExchangeAssessment evaluateKeyExchange(
            long uplinkBytes,
            long downlinkBytes,
            long elapsedMs,
            boolean streamClosedOrTimedOut) {
        long safeElapsed = Math.max(0L, elapsedMs);
        if (uplinkBytes >= MIN_KEY_EXCHANGE_UPLINK_BYTES && downlinkBytes >= MIN_KEY_EXCHANGE_DOWNLINK_BYTES) {
            boolean isRapid = safeElapsed <= RAPID_KEY_EXCHANGE_WINDOW_MS;
            return new KeyExchangeAssessment(
                    true,
                    isRapid,
                    false,
                    safeElapsed,
                    uplinkBytes,
                    downlinkBytes,
                    isRapid ? "GENUINE_RAPID_KEY_EXCHANGE" : "GENUINE_KEY_EXCHANGE"
            );
        }
        if (uplinkBytes > 0L && downlinkBytes < MIN_KEY_EXCHANGE_DOWNLINK_BYTES
                && (streamClosedOrTimedOut || safeElapsed >= RAPID_KEY_EXCHANGE_WINDOW_MS)) {
            return new KeyExchangeAssessment(
                    false,
                    false,
                    true,
                    safeElapsed,
                    uplinkBytes,
                    downlinkBytes,
                    "KEYS_NOT_EXCHANGED_ZERO_DOWNLINK_RECONNECT_REQUIRED"
            );
        }
        if (uplinkBytes < MIN_KEY_EXCHANGE_UPLINK_BYTES && downlinkBytes < MIN_KEY_EXCHANGE_DOWNLINK_BYTES
                && (streamClosedOrTimedOut || safeElapsed >= RAPID_KEY_EXCHANGE_WINDOW_MS)) {
            return new KeyExchangeAssessment(
                    false,
                    false,
                    true,
                    safeElapsed,
                    uplinkBytes,
                    downlinkBytes,
                    "KEYS_NOT_EXCHANGED_IDLE_HANDSHAKE_RECONNECT_REQUIRED"
            );
        }
        return new KeyExchangeAssessment(
                false,
                false,
                false,
                safeElapsed,
                uplinkBytes,
                downlinkBytes,
                "KEY_EXCHANGE_IN_PROGRESS"
        );
    }

    public KeyExchangeAssessment assessCurrentKeyExchange(long elapsedMs, boolean streamClosedOrTimedOut) {
        return evaluateKeyExchange(
                totalBytesUplink.get(),
                totalBytesDownlink.get(),
                elapsedMs,
                streamClosedOrTimedOut
        );
    }

    public boolean isKeyExchangeVerified() {
        return keyExchangeVerified.get();
    }

    public long getLastKeyExchangeLatencyMs() {
        return lastKeyExchangeLatencyMs.get();
    }

    public int getStalledKeyExchangeCount() {
        return stalledKeyExchangeCount.get();
    }

    public void markProtocolAuthenticated() {
        transitionState(TunnelState.PROTOCOL_AUTHENTICATION);
    }

    public void markKeyExchangeCompleted() {
        keyExchangeVerified.set(true);
        stalledKeyExchangeCount.set(0);
        transitionState(TunnelState.KEY_EXCHANGE);
    }

    public void markTunnelVerified() {
        transitionState(TunnelState.PROTOCOL_AUTHENTICATION);
        keyExchangeVerified.set(true);
        stalledKeyExchangeCount.set(0);
        transitionState(TunnelState.KEY_EXCHANGE);
        transitionState(TunnelState.DATA_PLANE_VERIFICATION);
        tunnelVerified.set(true);
        if (pendingOpenVpnHost != null) {
            pinVerifiedHostAddress(pendingOpenVpnHost);
            pendingOpenVpnHost = null;
        }
        firstHandshakeCompleted.set(true);
        long now = System.currentTimeMillis();
        lastRelayActivityTimeMs.set(now);
        lastDownlinkActivityTimeMs.set(now);
        consecutiveFailures.set(0);
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
        transitionState(TunnelState.TUNNEL_READY);
    }

    public boolean isTunnelVerified() {
        return tunnelVerified.get();
    }

    public String getVerifiedProxyNotice() {
        return getVerifiedProxyDisplayNotice().toString();
    }

    public CharSequence getVerifiedProxyDisplayNotice() {
        return getVerifiedProxyDisplayNotice(null);
    }

    public CharSequence getVerifiedProxyDisplayNotice(SshTunnelEngine selectedSsh) {
        if (!isRunning || !tunnelVerified.get()) return "";
        return selectedSsh == null ? TunnelNotice.bounded(proxyNotice) : selectedSsh.filterNotice(proxyNotice);
    }

    /** A verified response from this relay only. Never display arbitrary headers or the HTTP body. */
    public CharSequence getVerifiedRelayGreeting(RelayNoticeFilter filter) {
        if (!isRunning || !tunnelVerified.get() || filter == null || proxyNotice.length() == 0) return "";
        try {
            CharSequence greeting = proxyNotice;
            if (customV2Ray != null && customV2Ray.proxy != null) {
                greeting = customV2Ray.proxy.filterNotice(greeting);
            }
            RemoteProxyInfo proxy = settings.useProxy ? parseRemoteProxy(settings.remoteProxy) : null;
            return filter.display(greeting, serverHost, wsHost, settings.sni, settings.verifyPeerCertByName,
                    customV2Ray == null ? null : customV2Ray.sni, proxy == null ? null : proxy.host,
                    proxy == null ? null : proxy.username, proxy == null ? null : proxy.password,
                    proxy == null ? null : TunnelNotice.basicToken(proxy.authHeader));
        } catch (RuntimeException invalidNotice) {
            return "";
        }
    }

    public TunnelState getTunnelState() {
        return tunnelState;
    }

    public void transitionState(TunnelState nextState) {
        if (nextState == null) return;
        this.tunnelState = nextState;
        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            try {
                listener.onStateChanged(nextState);
            } catch (Throwable ignored) {
            }
        }
    }

    public void setStageTimeouts(int connectMs, int proxyMs, int tlsMs, int httpMs) {
        this.connectTimeoutMs = Math.max(1_000, connectMs);
        this.proxyHandshakeTimeoutMs = Math.max(1_000, proxyMs);
        this.tlsHandshakeTimeoutMs = Math.max(1_000, tlsMs);
        this.httpHandshakeTimeoutMs = Math.max(1_000, httpMs);
    }

    public void setStrictWebSocketHandshake(boolean strict) {
        this.strictWebSocketHandshake = strict;
    }

    public void setWsKeepAliveIntervalMs(long intervalMs) {
        this.wsKeepAliveIntervalMs = Math.max(3_000L, intervalMs);
    }

    public long getWsKeepAliveIntervalMs() {
        return this.wsKeepAliveIntervalMs;
    }

    public void setPreWarmEnabled(boolean enabled) {
        this.preWarmEnabled = enabled && !dedicatedStream();
        if (preWarmEnabled && isRunning && !reconnectingPaused.get() && tunnelVerified.get()) {
            replenishWarmPoolAsync();
        } else if (!preWarmEnabled) {
            drainWarmPool();
        }
    }

    // The inner transport owns all bytes after handoff. Its authentication
    // state cannot be reattached to a fresh server-side connection.
    private boolean dedicatedStream() {
        return customV2Ray != null || settings.isAcceptPayloads() || "openvpn".equalsIgnoreCase(transportNetwork);
    }

    public boolean isPreWarmEnabled() {
        return this.preWarmEnabled;
    }

    public long getWarmPoolHits() {
        return warmPoolHits.get();
    }

    public int getWarmPoolSize() {
        return Math.max(0, warmPoolCount.get());
    }

    public long getAntiIdlePulseCount() {
        return antiIdlePulseCount.get();
    }

    public long getZeroDropReplayCount() {
        return zeroDropReplayCount.get();
    }

    public void setPrimaryLoggingEngine(boolean primary) {
        this.primaryLoggingEngine = primary;
    }

    public boolean isPrimaryLoggingEngine() {
        return this.primaryLoggingEngine;
    }

    public boolean isMuxTurboEnabled() {
        return this.settings != null && this.settings.mux;
    }

    /**
     * Proactively prevents upstream carrier proxies and CGNAT tables from entering an idle state:
     * 1. Evicts any warm standby connections older than MAX_WARM_CONNECTION_AGE_MS.
     * 2. Re-applies kernel TCP keep-alive options on all currently active sockets.
     * 3. Avoids background pre-warm connection churn on HTTP Payload / 101 tunnels where origin
     *    servers enforce a strict post-upgrade authentication timer.
     */
    public void triggerAntiIdlePulse() {
        if (!isRunning || reconnectingPaused.get()) {
            return;
        }
        antiIdlePulseCount.incrementAndGet();
        long now = System.currentTimeMillis();
        evictExpiredWarmConnections(now);
        synchronized (activeSockets) {
            activeSockets.removeIf(s -> s == null || s.isClosed());
        }
        if (preWarmEnabled && tunnelVerified.get() && !settings.usePayload) {
            replenishWarmPoolAsync();
        }
    }

    private void evictExpiredWarmConnections(long nowMs) {
        int checked = warmConnectionPool.size();
        for (int i = 0; i < checked; i++) {
            WarmUpstreamConnection conn = warmConnectionPool.poll();
            if (conn == null) break;
            if (conn.isHealthy(nowMs)) {
                warmConnectionPool.offer(conn);
            } else {
                warmPoolCount.updateAndGet(v -> Math.max(0, v - 1));
                closeWarmConnection(conn);
            }
        }
    }

    private WarmUpstreamConnection pollValidWarmConnection() {
        long now = System.currentTimeMillis();
        WarmUpstreamConnection conn;
        while ((conn = warmConnectionPool.poll()) != null) {
            warmPoolCount.updateAndGet(v -> Math.max(0, v - 1));
            if (conn.isHealthy(now)) {
                return conn;
            }
            closeWarmConnection(conn);
        }
        return null;
    }

    private void closeWarmConnection(WarmUpstreamConnection conn) {
        if (conn == null) return;
        if (conn.tlsOrPlainSocket != null) activeSockets.remove(conn.tlsOrPlainSocket);
        if (conn.remoteSocket != null) activeSockets.remove(conn.remoteSocket);
        SocketCleanup.retire(conn.remoteSocket, conn.tlsOrPlainSocket);
    }

    private void drainWarmPool() {
        WarmUpstreamConnection conn;
        while ((conn = warmConnectionPool.poll()) != null) {
            closeWarmConnection(conn);
        }
        warmPoolCount.set(0);
    }

    /**
     * Performs a zero-downtime in-place soft heal of the upstream connection pool without
     * interrupting active verified streams or stopping {@code libvortexcore.so}:
     * 1. Rotates/invalidates the cached DNS entry for {@code serverHost}.
     * 2. Drains stale standby sockets from the warm pool.
     * 3. Re-applies aggressive kernel TCP keep-alive parameters on all active sockets.
     * 4. Immediately pre-warms fresh upstream connections on the active physical network.
     */
    public void softHealUpstreamConnections() {
        if (!isRunning) {
            return;
        }
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
        if (consecutiveFailures.getAndSet(0) > 0) {
            rotateOrInvalidateHostCache(serverHost);
        }
        drainWarmPool();
        synchronized (activeSockets) {
            for (Socket s : activeSockets) {
                if (s != null && !s.isClosed() && s.isConnected()) {
                    configureTcpKeepAlive(s);
                }
            }
        }
        if (preWarmEnabled && tunnelVerified.get() && !settings.usePayload) {
            replenishWarmPoolAsync();
        }
    }

    public void replenishWarmPoolAsync() {
        if (!preWarmEnabled || !isRunning || reconnectingPaused.get()) {
            return;
        }
        if (warmPoolCount.get() >= MAX_WARM_POOL_SIZE) {
            return;
        }
        if (!warmReplenishInProgress.compareAndSet(false, true)) {
            return;
        }
        ThreadPoolExecutor pool = this.threadPool;
        if (pool == null || pool.isShutdown()) {
            warmReplenishInProgress.set(false);
            return;
        }
        try {
            pool.execute(() -> {
                try {
                    evictExpiredWarmConnections(System.currentTimeMillis());
                    while (preWarmEnabled && isRunning && !reconnectingPaused.get() && warmPoolCount.get() < MAX_WARM_POOL_SIZE) {
                        WarmUpstreamConnection warm = dialSingleUpstreamConnection(false);
                        if (warm == null) {
                            break;
                        }
                        if (isRunning && !reconnectingPaused.get() && preWarmEnabled && warmPoolCount.get() < MAX_WARM_POOL_SIZE) {
                            warmConnectionPool.offer(warm);
                            warmPoolCount.incrementAndGet();
                            lastRelayActivityTimeMs.set(System.currentTimeMillis());
                        } else {
                            closeWarmConnection(warm);
                            break;
                        }
                    }
                } catch (Exception ignored) {
                } finally {
                    warmReplenishInProgress.set(false);
                }
            });
        } catch (RejectedExecutionException ignored) {
            warmReplenishInProgress.set(false);
        }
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
        return buildLayerPlan(protocol, transportNetwork, streamSecurity, vt, "");
    }

    public static TunnelLayerPlan buildLayerPlan(
            String protocol, String transportNetwork, String streamSecurity,
            VortexTunnelSettings vt, String server) throws TunnelException {
        String proto = protocol != null ? protocol.trim().toLowerCase(Locale.ROOT) : "vless";
        String net = (transportNetwork != null && !transportNetwork.trim().isEmpty())
                ? transportNetwork.trim().toLowerCase(Locale.ROOT) : "tcp";
        String sec = (streamSecurity != null && !streamSecurity.trim().isEmpty())
                ? streamSecurity.trim().toLowerCase(Locale.ROOT) : "none";

        // Native HTTP/2 & SplitHTTP (gRPC and XHTTP):
        // When transport is "grpc" or "xhttp" and no custom Payload, Proxy, TLS wrapper, or Fragment is enabled,
        // let Xray-core (libvortexcore.so) own the connection directly so native HTTP/2 (h2) multiplexing,
        // uTLS fingerprint (fp=chrome), and SplitHTTP multi-mode work natively without HTTP/1.1 vs h2 ALPN conflicts.
        boolean isNativeH2OrSplitHttp = "grpc".equals(net) || "xhttp".equals(net);

        if (vt == null) {
            if ("tls".equals(sec) && !"udp".equals(net) && !isNativeH2OrSplitHttp
                    && !"wireguard".equals(proto)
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

        if (isNativeH2OrSplitHttp && !usePayload && !useProxy && !useTls && !useFragment) {
            return new TunnelLayerPlan(
                    ConnectionMode.DIRECT,
                    false, false, false, false,
                    PayloadFinalKind.NONE,
                    false, false, false,
                    net, sec
            );
        }

        // 1. Validate unsupported protocol/transport combinations
        if ("udp".equals(net) && (usePayload || useProxy || useTls || useFragment)) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "UDP transport cannot use TCP tunnel layers");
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
        boolean automatic = V2RayPayload.supports(proto) && V2RayPayload.usesNativeTransport(net, vt, server);
        boolean preface = automatic || vt.isAcceptPayloads();
        if (preface) {
            if ("websocket".equals(net)) net = "ws";
            if ("splithttp".equals(net)) net = "xhttp";
            switch (net) {
                case "tcp": case "raw": case "ws": case "httpupgrade":
                case "grpc": case "xhttp": case "splithttp": case "ssh": case "openvpn":
                    break;
                default:
                    throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                            "The custom payload requires a supported TCP transport");
            }
            if (automatic) validatePayloadTemplate(vt.customPayload);
            else validateAcceptPayload(vt.customPayload);
        } else if (usePayload) {
            if (!VortexTunnelSettings.PAYLOAD_MODE_LEGACY.equals(vt.payloadMode)) {
                throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Unsupported Payload mode");
            }
            validatePayloadTemplate(vt.customPayload);
        }
        if (automatic && useProxy) {
            // Templates and default ports are resolved together before opening a listener.
            if (vt.remoteProxy.trim().isEmpty()) throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                    "Missing remote proxy");
        } else if (useProxy) {
            if (preface) validateAcceptProxy(vt.remoteProxy);
            RemoteProxyInfo pInfo = parseRemoteProxy(vt.remoteProxy);
            if (pInfo == null || pInfo.host == null || pInfo.host.isEmpty() || pInfo.port <= 0 || pInfo.port > 65535) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                        "Proxy mode is enabled but remote proxy address is invalid");
            }
        }
        if (useFragment) validateFragmentSettings(vt);

        boolean localProtocol = "ssh".equals(proto) || "openvpn".equals(proto)
                || "ssh".equals(net) || "openvpn".equals(net);
        boolean listenerTls = automatic && V2RayPayload.usesListenerTls(net, vt);
        boolean effectiveUseTls = preface ? (listenerTls || (localProtocol && useTls))
                : ((usePayload || useProxy || useFragment) ? useTls : (useTls || "tls".equals(sec)));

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

        if (preface) {
            // Only explicit server security belongs to Xray when the TLS
            // chip is already protecting the payload on the proxy connection.
            String security = localProtocol ? "none" : (useTls && !listenerTls ? "tls" : sec);
            return new TunnelLayerPlan(mode, true, useProxy, effectiveUseTls, useFragment,
                    PayloadFinalKind.OPAQUE_PREFACE, effectiveUseTls, false, false, net, security);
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

    public static void validateAcceptProxy(String remoteProxy) throws TunnelException {
        String spec = remoteProxy == null ? "" : remoteProxy.trim();
        boolean standalone = !spec.contains("://");
        try {
            URI uri = new URI(standalone ? "tcp://" + spec : spec);
            String scheme = uri.getScheme();
            boolean socks = "socks5".equalsIgnoreCase(scheme) || "socks".equalsIgnoreCase(scheme);
            if (!standalone && !socks && !"http".equalsIgnoreCase(scheme)) {
                throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION, "Unsupported proxy scheme");
            }
            RemoteProxyInfo proxy = parseRemoteProxy(spec);
            if (uri.getHost() == null || uri.getRawQuery() != null || uri.getRawFragment() != null
                    || !uri.getRawPath().isEmpty() || proxy == null || proxy.port <= 0 || proxy.port > 65535
                    || (standalone && (uri.getPort() < 1 || uri.getRawUserInfo() != null))) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid proxy endpoint");
            }
            if (proxy.username != null && (proxy.username.isEmpty()
                    || (socks && (proxy.username.getBytes(StandardCharsets.UTF_8).length > 255
                    || proxy.password.getBytes(StandardCharsets.UTF_8).length > 255)))) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "Invalid proxy credentials");
            }
        } catch (URISyntaxException e) {
            // URI exceptions include the possibly credential-bearing input.
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid proxy endpoint");
        }
    }

    public static void validateAcceptPayload(String template) throws TunnelException {
        validatePayloadTemplate(template);
        String expanded = template.replaceAll("(?i)\\[crlf\\]", "\r\n")
                .replaceAll("(?i)\\[lf\\]", "\n").replaceAll("(?i)\\[cr\\]", "\r");
        validatePrefaceWire(terminatePreface(normalizeLineEndings(expanded)));
    }

    private static String normalizeLineEndings(String payload) {
        return payload.replace("\r\n", "\n").replace('\r', '\n').replace("\n", "\r\n");
    }

    private static String terminatePreface(String payload) {
        String wire = SPLITS.matcher(payload).replaceAll("");
        if (wire.endsWith("\r\n\r\n")) return payload;
        return payload + (wire.endsWith("\r\n") ? "\r\n" : "\r\n\r\n");
    }

    // Validate the actual expanded UTF-8 bytes before sending anything. A second
    // header would be passed verbatim to the backend as application traffic.
    private static void validatePrefaceWire(String payload) throws TunnelException {
        String wire = SPLITS.matcher(payload).replaceAll("");
        int end = wire.indexOf("\r\n\r\n");
        if (end <= 0 || end != wire.length() - 4 || wire.substring(0, end).trim().isEmpty()
                || wire.getBytes(StandardCharsets.UTF_8).length > MAX_HTTP_HEADER_BYTES
                || wire.toLowerCase(Locale.ROOT).contains("[ssl_split]")) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID,
                    "This saved profile requires one header of at most 64 KiB");
        }
        if (PROXY_CREDENTIAL.matcher(wire).find()) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID,
                    "Proxy credentials must be configured on the proxy");
        }
    }

    public static boolean isHttpRequestBlock(String block) {
        if (block == null) return false;
        String clean = SPLITS.matcher(block).replaceAll("").trim();
        if (clean.isEmpty()) return false;
        String firstLine = clean.contains("\r\n") ? clean.substring(0, clean.indexOf("\r\n")).trim()
                : (clean.contains("\n") ? clean.substring(0, clean.indexOf("\n")).trim() : clean);
        // Must have <METHOD> <REQUEST-TARGET> (e.g. "GET / HTTP/1.1", "CONNECT [host_port] HTTP/1.1", "CF-RAY / HTTP/1.1", "ACL / HTTP/1.1")
        // Bare "HTTP/1.1" (like trailing "[split]HTTP/1.1[crlf][crlf]") is a trailing split suffix, NOT a separate HTTP request.
        if (firstLine.toUpperCase(Locale.ROOT).startsWith("HTTP/1.")) {
            return false;
        }
        return firstLine.matches("(?i)^[A-Z0-9_-]+\\s+\\S+.*");
    }

    public static String extractRequestMethod(String block) {
        if (block == null) return "GET";
        String clean = SPLITS.matcher(block).replaceAll("").trim();
        if (clean.isEmpty()) return "GET";
        String firstLine = clean.contains("\r\n") ? clean.substring(0, clean.indexOf("\r\n")).trim()
                : (clean.contains("\n") ? clean.substring(0, clean.indexOf("\n")).trim() : clean);
        String[] parts = firstLine.split("\\s+", 2);
        return parts.length > 0 && !parts[0].isEmpty() ? parts[0].toUpperCase(Locale.ROOT) : "GET";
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

        // Normalize line endings and whitespace-only blank lines (such as "[lf] [lf]")
        String normalized = targetStage
                .replaceAll("(?i)\\[crlf\\]", "\r\n")
                .replaceAll("(?i)\\[lf\\]", "\n")
                .replaceAll("(?i)\\[cr\\]", "\r")
                .replace("\r\n", "\n")
                .replace("\r", "\n")
                .replace("\n", "\r\n")
                .replaceAll("\\r\\n[ \\t]+\\r\\n", "\r\n\r\n");

        String withoutSplits = SPLITS.matcher(normalized).replaceAll("").trim();
        String[] blocks = withoutSplits.split("\\r\\n\\r\\n");
        String cleanFinal = withoutSplits.trim();
        for (int i = blocks.length - 1; i >= 0; i--) {
            String candidate = blocks[i].trim();
            if (isHttpRequestBlock(candidate)) {
                cleanFinal = candidate;
                break;
            }
        }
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
        proxyNotice = "";
        firstHandshakeCompleted.set(false);
        payloadMilestone.set(0);
        payloadRetryAfterMs.set(0L);
        payloadForbidden.set(false);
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
        openVpnUnexpectedReply = null;
        openVpnHandoffFailure.set(null);
        pendingOpenVpnHost = null;
        lastRelayActivityTimeMs.set(0L);
        lastDownlinkActivityTimeMs.set(0L);
        lastPongReceivedTimeMs.set(0L);
        lastPingSentTimeMs.set(0L);
        consecutiveFailures.set(0);
        unansweredWsPings.set(0);
        transitionState(TunnelState.TCP_CONNECTING);

        acceptThread = new Thread(this::acceptLoop, "LocalTunnelEngine-Accept");
        acceptThread.start();

        Log.i(TAG, "Local tunnel listener started");
        return localPort;
    }

    public void pauseForReconnect() {
        reconnectingPaused.set(true);
        transitionState(TunnelState.RECONNECTING);
        drainWarmPool();
        retireActiveSockets();
    }

    private void retireActiveSockets() {
        synchronized (activeSockets) {
            // Both the raw socket and its TLS wrapper can be registered.
            // Wake relay reads first and never run TLS shutdown on a receiver.
            for (Socket s : activeSockets) {
                if (!(s instanceof javax.net.ssl.SSLSocket)) SocketCleanup.retire(s, null);
            }
            for (Socket s : activeSockets) {
                if (s instanceof javax.net.ssl.SSLSocket) SocketCleanup.retire(null, s);
            }
            activeSockets.clear();
        }
    }

    public void stop() {
        transitionState(TunnelState.CLOSING);
        isRunning = false;
        proxyNotice = "";
        reconnectingPaused.set(true);
        drainWarmPool();
        ServerSocket srv = serverSocket;
        serverSocket = null;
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

        retireActiveSockets();

        ThreadPoolExecutor pool = threadPool;
        threadPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        transitionState(TunnelState.DISCONNECTED);
        Log.i(TAG, "Stopped LocalTunnelEngine");
    }

    private void acceptLoop() {
        while (isRunning && serverSocket != null && !serverSocket.isClosed()) {
            try {
                Socket clientSocket = serverSocket.accept();
                if (!isRunning || reconnectingPaused.get() || payloadStartupBlocked()) {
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

                configureHighSpeedSocket(clientSocket, isMuxTurboEnabled());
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
                Log.e(TAG, "Error accepting client connection");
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

            if (!isRunning || reconnectingPaused.get() || payloadStartupBlocked()) {
                return;
            }

            boolean listenerTls = customV2Ray != null && V2RayPayload.usesListenerTls(transportNetwork, settings);
            TunnelLayerPlan plan = customV2Ray == null
                    ? buildLayerPlan("tunnel", transportNetwork, settings.useTls ? "tls" : "none", settings)
                    : new TunnelLayerPlan(listenerTls ? ConnectionMode.PROXY_TLS_PAYLOAD
                            : settings.useProxy ? ConnectionMode.PROXY_PAYLOAD : ConnectionMode.PAYLOAD_ONLY,
                            true, settings.useProxy, listenerTls, settings.fragmentEnabled, PayloadFinalKind.OPAQUE_PREFACE,
                            listenerTls, false, false, transportNetwork, "none");
            RemoteProxyInfo proxyInfo = customV2Ray == null && plan.useProxy ? parseRemoteProxy(settings.remoteProxy) : null;
            V2RayProxy hop = customV2Ray == null ? null : customV2Ray.proxy;
            boolean hasProxy = useProxyHop(plan, proxyInfo);

            connectHost = hop != null ? hop.host : (hasProxy ? proxyInfo.host : serverHost);
            int connectPort = hop != null ? hop.port : (hasProxy ? proxyInfo.port : serverPort);

            boolean shouldLogVerbose = primaryLoggingEngine && firstConnectLogged.compareAndSet(false, true);

            notifyPhase(hasProxy || hop != null ? "CONNECTING_PROXY" : "RESOLVING_DNS");
            if (shouldLogVerbose) {
                VortexLogManager.log("Tunnel", hasProxy || hop != null ? "Connecting through proxy" : "Connecting directly");
            }

            // Transparent upstream handshake retry:
            // Because no bytes have been consumed from clientSocket yet, if a CDN/Proxy edge node drops or resets
            // the outer TCP/TLS/Payload handshake, we can transparently dial a fresh upstream socket on the spot
            // without failing Xray's stream.
            String connId = "c" + GLOBAL_CONNECTION_SEQ.getAndIncrement();
            long handshakeStartMs = System.currentTimeMillis();
            boolean isLoopbackFirstStream = ("127.0.0.1".equals(connectHost) || "localhost".equalsIgnoreCase(connectHost))
                    && !tunnelVerified.get() && !firstHandshakeCompleted.get();
            int maxHandshakeAttempts = isLoopbackFirstStream ? 1 : 3;
            List<String> candidates = customV2Ray == null ? Collections.emptyList() : customV2Ray.candidates();
            if (isAdaptivePayload() && !tunnelVerified.get()) maxHandshakeAttempts = Math.min(maxHandshakeAttempts, 2);
            if (candidates.size() > 1) maxHandshakeAttempts = candidates.size();
            PushbackInputStream relayIn = null;
            OutputStream relayOut = null;
            Socket relaySocket = null;
            boolean isWsFramed = false;
            HandshakeResult finalHsResult = null;
            int usedAttempt = 1;

            // Fast-path: check if a pre-warmed, already-handshaked upstream connection is ready in the pool (0-RTT attachment)
            if (preWarmEnabled) {
                WarmUpstreamConnection warm = pollValidWarmConnection();
                if (warm != null) {
                    warmPoolHits.incrementAndGet();
                    remoteSocket = warm.remoteSocket;
                    tlsOrPlainSocket = warm.tlsOrPlainSocket;
                    relaySocket = warm.relaySocket;
                    relayIn = warm.relayIn;
                    relayOut = warm.relayOut;
                    isWsFramed = warm.isWsFramed;
                    finalHsResult = warm.hsResult;
                    connectHost = warm.connectHost;
                    replenishWarmPoolAsync();
                }
            }

            if (relaySocket == null) {
                for (int attempt = 0; attempt < maxHandshakeAttempts; attempt++) {
                    if (payloadStartupBlocked()) return;
                    usedAttempt = attempt + 1;
                    try {
                        V2RayPayload.Requests requests = customV2Ray == null ? null :
                                customV2Ray.requests(candidates.get(attempt % candidates.size()),
                                        customV2Ray.nextTurn(), wsHost, wsPath);
                        transitionState(TunnelState.TCP_CONNECTING);
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);
                        transitionState(TunnelState.TCP_CONNECTED);
                        if (hasProxy && proxyInfo.https) remoteSocket = secureProxy(remoteSocket, plan);
                        remoteSocket.setSoTimeout(httpHandshakeTimeoutMs);

                    // Step 1: If SOCKS5 Proxy is enabled, complete SOCKS5 handshake to serverHost:serverPort first
                    if (hasProxy && proxyInfo.isSocks5) {
                        notifyPhase("PROXY_HANDSHAKE");
                        transitionState(TunnelState.PROXY_AUTHENTICATION);
                        remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                        performSocks5Handshake(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                        transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                    }

                    // Step 2: Execute layered TLS and/or HTTP Payload handshakes according to mode
                    if (customV2Ray != null) {
                        payloadMilestone.accumulateAndGet(1, Math::max);
                        relaySocket = remoteSocket;
                        if (listenerTls || (hop != null && hop.type == V2RayProxy.Type.HTTPS)) {
                            if (hop == null || (listenerTls && hop.type != V2RayProxy.Type.LISTENER)) {
                                throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Inconsistent proxy TLS endpoint");
                            }
                            notifyPhase("TLS_HANDSHAKE");
                            transitionState(TunnelState.OUTER_TLS_HANDSHAKE);
                            // Never send a payload or proxy credentials in clear text when
                            // TLS was requested. A failed handshake terminates this socket.
                            if (listenerTls) {
                                tlsOrPlainSocket = wrapInTls(remoteSocket, hop.host, hop.port,
                                        customV2Ray.sni, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            } else {
                                tlsOrPlainSocket = hop.secure(remoteSocket, customSslSocketFactory, tlsHandshakeTimeoutMs);
                                lastTlsVerifyStatus = "PROXY_TLS_VERIFIED";
                            }
                            activeSockets.add(tlsOrPlainSocket);
                            relaySocket = tlsOrPlainSocket;
                            payloadMilestone.accumulateAndGet(2, Math::max);
                            transitionState(TunnelState.OUTER_TLS_VERIFIED);
                        }
                        if (hop != null && hop.isSocks()) {
                            notifyPhase("PROXY_HANDSHAKE");
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            relaySocket.setSoTimeout(proxyHandshakeTimeoutMs);
                            hop.openSocks(relaySocket, serverHost, serverPort, socketProtect);
                            payloadMilestone.accumulateAndGet(2, Math::max);
                            transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                        }
                        if (payloadStartupBlocked()) return;
                        notifyPhase("TRANSPORT_HANDSHAKE");
                        transitionState(TunnelState.HTTP_HANDSHAKE);
                        relaySocket.setSoTimeout(httpHandshakeTimeoutMs);
                        relayIn = new PayloadInput(relaySocket, MAX_HTTP_HEADER_BYTES, System::nanoTime);
                        OutputStream payloadOut = relaySocket.getOutputStream();
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Payload", "Custom payload attempt " + usedAttempt
                                    + " before native " + transportNetwork);
                        }
                        // A deliberate [delay] is not a stalled proxy. Count it once per
                        // position, like a completed stage, even when Xray dials in parallel.
                        AtomicInteger completed = new AtomicInteger(2);
                        Runnable progress = () -> payloadMilestone.accumulateAndGet(completed.incrementAndGet(), Math::max);
                        finalHsResult = V2RayHandshake.exchange(requests, relayIn,
                                part -> writeSegment(payloadOut, part), () -> {
                                    Thread.sleep(1000L);
                                    progress.run();
                                }, shouldLogVerbose, isAdaptivePayload(), index -> progress.run());
                        PayloadInput.finish(relayIn);
                        relayOut = wrapFragmentingOutputStreamIfNeeded(payloadOut, true);
                        transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                    } else if (plan.payloadKind == PayloadFinalKind.OPAQUE_PREFACE) {
                        if (hasProxy && settings.remoteProxy.trim().regionMatches(true, 0, "http://", 0, 7)) {
                            notifyPhase("PROXY_HANDSHAKE");
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                            performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                            transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                        }
                        notifyPhase("TRANSPORT_HANDSHAKE");
                        transitionState(TunnelState.HTTP_HANDSHAKE);
                        remoteSocket.setSoTimeout(httpHandshakeTimeoutMs);
                        FormattedPayloadResult preface = buildFormattedPayload(settings.customPayload,
                                serverHost, serverPort, settings.sni, null, plan.payloadKind);
                        validatePrefaceWire(preface.payload);
                        sendPayload(wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), false),
                                preface.payload);
                        // Do not prefetch any bytes before wrapping the same socket in TLS.
                        // For a raw handoff the relay owns this exact pushback stream.
                        relayIn = new PushbackInputStream(remoteSocket.getInputStream(), MAX_HTTP_HEADER_BYTES);
                        finalHsResult = readPrefaceResponse(plan.engineOwnsTls
                                ? remoteSocket.getInputStream() : relayIn, shouldLogVerbose);
                        transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                        relaySocket = remoteSocket;
                        if (plan.engineOwnsTls) {
                            notifyPhase("TLS_HANDSHAKE");
                            transitionState(TunnelState.INNER_TLS_HANDSHAKE);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort,
                                    resolveEffectiveSni(settings.sni), settings.tlsVersion,
                                    settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);
                            transitionState(TunnelState.INNER_TLS_VERIFIED);
                            relaySocket = tlsOrPlainSocket;
                            relayIn = new PushbackInputStream(relaySocket.getInputStream(), MAX_HTTP_HEADER_BYTES);
                            relayOut = relaySocket.getOutputStream();
                        } else {
                            relayOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), true);
                        }
                    } else if (plan.usePayload && !plan.useTls) {
                        // PAYLOAD_ONLY or PROXY_PAYLOAD
                        notifyPhase(hasProxy && !proxyInfo.isSocks5 ? "PROXY_HANDSHAKE" : "TRANSPORT_HANDSHAKE");
                        transitionState(hasProxy && !proxyInfo.isSocks5 ? TunnelState.PROXY_AUTHENTICATION : TunnelState.HTTP_HANDSHAKE);
                        remoteSocket.setSoTimeout(httpHandshakeTimeoutMs);
                        String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                        FormattedPayloadResult fp = buildFormattedPayload(
                                settings.customPayload, serverHost, serverPort, settings.sni, authHeader, plan.payloadKind);
                        if (shouldLogVerbose) {
                            VortexLogManager.log("Payload", "Injecting HTTP payload (" + fp.payload.length() + " bytes, kind=" + plan.payloadKind + ")");
                        }
                        OutputStream payloadOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), false);
                        PushbackInputStream remoteIn = payloadInput(remoteSocket);
                        HandshakeResult hs = exchangePayload(remoteSocket, remoteIn,
                                payloadOut, fp, shouldLogVerbose);
                        finalHsResult = hs;

                        relaySocket = remoteSocket;
                        relayIn = remoteIn;
                        relayOut = payloadOut;
                        isWsFramed = hs.isWebSocketFramed;
                        transitionState(hs.isWebSocketFramed ? TunnelState.WEBSOCKET_ESTABLISHED : TunnelState.PROXY_TUNNEL_ESTABLISHED);

                    } else if (!plan.usePayload && plan.useTls) {
                        // TLS_ONLY or PROXY_TLS
                        if (hasProxy && !proxyInfo.isSocks5) {
                            notifyPhase("PROXY_HANDSHAKE");
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            int probeProxyTimeoutMs = (proxyInfo.authHeader == null && !proxyInfo.explicitHttp && !dedicatedStream())
                                    ? Math.min(proxyHandshakeTimeoutMs, 2500)
                                    : proxyHandshakeTimeoutMs;
                            remoteSocket.setSoTimeout(probeProxyTimeoutMs);
                            try {
                                finalHsResult = performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                                transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
                            } catch (Exception proxyConnectErr) {
                                if (dedicatedStream() || proxyInfo.explicitHttp) throw proxyConnectErr;
                                // Clean-IP / Bug-Host fallback: if the user entered a direct TLS front-end IP/domain
                                // in Remote Proxy with TLS/SNI enabled (and no Payload), the endpoint expects a direct
                                // TLS ClientHello rather than a plaintext HTTP CONNECT. Reconnect and perform direct TLS.
                                closeQuietly(remoteSocket);
                                activeSockets.remove(remoteSocket);
                                remoteSocket = connectRemoteSocket(connectHost, connectPort);
                                activeSockets.add(remoteSocket);
                                remoteSocket.setSoTimeout(tlsHandshakeTimeoutMs);
                            }
                        }
                        notifyPhase("TLS_HANDSHAKE");
                        transitionState(hasProxy ? TunnelState.INNER_TLS_HANDSHAKE : TunnelState.OUTER_TLS_HANDSHAKE);
                        String sniHost = resolveEffectiveSni(settings.sni);
                        tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                        activeSockets.add(tlsOrPlainSocket);
                        transitionState(hasProxy ? TunnelState.INNER_TLS_VERIFIED : TunnelState.OUTER_TLS_VERIFIED);

                        relaySocket = tlsOrPlainSocket;
                        relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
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
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                            String stage1 = rawPayload.substring(0, sslSplitIdx);
                            String stage2 = rawPayload.substring(sslSplitIdx + "[ssl_split]".length());

                            FormattedPayloadResult fp1 = buildFormattedPayload(
                                    stage1, serverHost, serverPort, settings.sni, proxyInfo.authHeader, PayloadFinalKind.HTTP_CONNECT);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting Stage-1 Proxy payload (" + fp1.payload.length() + " bytes)");
                            }
                            exchangeBeforeTls(remoteSocket, fp1, shouldLogVerbose);
                            transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);

                            notifyPhase("TLS_HANDSHAKE");
                            transitionState(TunnelState.INNER_TLS_HANDSHAKE);
                            String sniHost = resolveEffectiveSni(settings.sni);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);
                            transitionState(TunnelState.INNER_TLS_VERIFIED);

                            notifyPhase("TRANSPORT_HANDSHAKE");
                            transitionState(TunnelState.HTTP_HANDSHAKE);
                            tlsOrPlainSocket.setSoTimeout(httpHandshakeTimeoutMs);
                            PayloadFinalKind stage2Kind = classifyFinalPayloadRequest(stage2, transportNetwork);
                            FormattedPayloadResult fp2 = buildFormattedPayload(
                                    stage2, serverHost, serverPort, settings.sni, null, stage2Kind);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting Stage-2 TLS payload (" + fp2.payload.length() + " bytes)");
                            }
                            PushbackInputStream sslIn = payloadInput(tlsOrPlainSocket);
                            HandshakeResult hs = exchangePayload(tlsOrPlainSocket, sslIn,
                                    tlsOrPlainSocket.getOutputStream(), fp2, shouldLogVerbose);
                            finalHsResult = hs;

                            relaySocket = tlsOrPlainSocket;
                            relayIn = sslIn;
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = hs.isWebSocketFramed;
                            transitionState(hs.isWebSocketFramed ? TunnelState.WEBSOCKET_ESTABLISHED : TunnelState.PROXY_TUNNEL_ESTABLISHED);

                        } else if (isPureConnectBeforeTls) {
                            notifyPhase("PROXY_HANDSHAKE");
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                            String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                            FormattedPayloadResult fp1 = buildFormattedPayload(
                                    rawPayload, serverHost, serverPort, settings.sni, authHeader, PayloadFinalKind.HTTP_CONNECT);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting CONNECT payload (" + fp1.payload.length() + " bytes)");
                            }
                            HandshakeResult hs = exchangeBeforeTls(remoteSocket, fp1, shouldLogVerbose);
                            finalHsResult = hs;
                            transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);

                            notifyPhase("TLS_HANDSHAKE");
                            transitionState(TunnelState.INNER_TLS_HANDSHAKE);
                            String sniHost = resolveEffectiveSni(settings.sni);
                            tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);
                            transitionState(TunnelState.INNER_TLS_VERIFIED);

                            relaySocket = tlsOrPlainSocket;
                            relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = false;

                        } else {
                            notifyPhase("TLS_HANDSHAKE");
                            transitionState( TunnelState.OUTER_TLS_HANDSHAKE);
                            String sniHost = resolveEffectiveSni(settings.sni);
                            if ("openvpn".equalsIgnoreCase(transportNetwork) && hasProxy && !proxyInfo.isSocks5
                                    && (settings.sni == null || settings.sni.trim().isEmpty())) {
                                // This TLS hop ends at the payload listener, not at the VPN backend.
                                sniHost = connectHost;
                            }
                            tlsOrPlainSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                            activeSockets.add(tlsOrPlainSocket);
                            transitionState(TunnelState.OUTER_TLS_VERIFIED);

                            notifyPhase("TRANSPORT_HANDSHAKE");
                            transitionState(TunnelState.HTTP_HANDSHAKE);
                            tlsOrPlainSocket.setSoTimeout(httpHandshakeTimeoutMs);
                            String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                            FormattedPayloadResult fp = buildFormattedPayload(
                                    rawPayload, serverHost, serverPort, sniHost, authHeader, plan.payloadKind);
                            if (shouldLogVerbose) {
                                VortexLogManager.log("Payload", "Injecting HTTP payload over TLS (" + fp.payload.length() + " bytes, kind=" + plan.payloadKind + ")");
                            }
                            PushbackInputStream sslIn = payloadInput(tlsOrPlainSocket);
                            HandshakeResult hs = exchangePayload(tlsOrPlainSocket, sslIn,
                                    tlsOrPlainSocket.getOutputStream(), fp, shouldLogVerbose);
                            finalHsResult = hs;

                            relaySocket = tlsOrPlainSocket;
                            relayIn = sslIn;
                            relayOut = tlsOrPlainSocket.getOutputStream();
                            isWsFramed = hs.isWebSocketFramed;
                            transitionState(hs.isWebSocketFramed ? TunnelState.WEBSOCKET_ESTABLISHED : TunnelState.PROXY_TUNNEL_ESTABLISHED);
                        }

                    } else {
                        // PROXY_ONLY or DIRECT (with Fragmentation)
                        PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 65536);
                        if (hasProxy && !proxyInfo.isSocks5) {
                            notifyPhase("PROXY_HANDSHAKE");
                            transitionState(TunnelState.PROXY_AUTHENTICATION);
                            remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                            finalHsResult = performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                            transitionState(TunnelState.PROXY_TUNNEL_ESTABLISHED);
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

                    rotateOrInvalidateHostCache(connectHost);
                    if (customV2Ray != null && handshakeErr instanceof TunnelException failure) {
                        int status = failure.httpStatusCode;
                        if (isAdaptivePayload() && !tunnelVerified.get()) {
                            long cooldown = status == 429 && failure.retryAfterMs == 0 ? 5000 : failure.retryAfterMs;
                            if (cooldown > 0) payloadRetryAfterMs.accumulateAndGet(cooldown, Math::max);
                            if (cooldown > 0 || (status >= 400 && status < 500 && candidates.size() == 1)) {
                                throw failure;
                            }
                        }
                        if (status == 403 || status == 429) throw failure;
                    }
                    if (isAdaptivePayload() && handshakeErr instanceof SSLException ssl
                            && !classifySslError(ssl).isRetryable()) {
                        throw ssl;
                    }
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
            }

            long handshakeDurMs = Math.max(0L, System.currentTimeMillis() - handshakeStartMs);
            onUpstreamHandshakeSucceeded(plan.mode, isWsFramed, connectHost, shouldLogVerbose, connId, usedAttempt, handshakeDurMs, finalHsResult);
            handshakeSemaphore.release();
            permitAcquired = false;
            if (handshakeCounted) {
                inFlightHandshakes.decrementAndGet();
                handshakeCounted = false;
            }
            if (preWarmEnabled && tunnelVerified.get()) {
                replenishWarmPoolAsync();
            }

            if (relaySocket != null) {
                int effectiveIdleMs = getEffectiveRelayIdleTimeoutMs(isWsFramed);
                relaySocket.setSoTimeout(effectiveIdleMs);
                int openVpnStatus = "openvpn".equalsIgnoreCase(transportNetwork) && !isWsFramed
                        && plan.usePayload && finalHsResult != null ? finalHsResult.finalStatusCode : 0;
                pipeTraffic(clientSocket, relaySocket, relayIn, relayOut, isWsFramed, openVpnStatus);
            }

        } catch (TunnelException te) {
            invalidateHostCache(connectHost);
            // Only the staged parser emits a closed set of reasons. Other
            // exception messages can contain endpoint or profile details.
            String detail = "";
            if (te instanceof PayloadHttp.StageFailure) {
                detail = te.getMessage();
            } else if ("openvpn".equalsIgnoreCase(transportNetwork) && te.httpStatusCode >= 100) {
                detail = "HTTP " + te.httpStatusCode;
            }
            handleTunnelFailure(te.errorCode, detail);
        } catch (SocketTimeoutException ste) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.REMOTE_TIMEOUT);
        } catch (UnknownHostException uhe) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.DNS_RESOLUTION_FAILED);
        } catch (SSLException ssle) {
            invalidateHostCache(connectHost);
            ErrorCode code = classifySslError(ssle);
            handleTunnelFailure(code);
        } catch (Exception e) {
            invalidateHostCache(connectHost);
            handleTunnelFailure(ErrorCode.PROXY_CONNECT_REJECTED);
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

    private void onUpstreamHandshakeSucceeded(
            ConnectionMode mode,
            boolean isWsFramed,
            String connectedHost,
            boolean shouldLogVerbose,
            String connId,
            int attemptId,
            long handshakeDurationMs,
            HandshakeResult hsResult) {
        if ("openvpn".equalsIgnoreCase(transportNetwork) && !tunnelVerified.get()) {
            // Until the control channel and data proof succeed, a silent
            // 101 listener must not become the permanent DNS preference.
            pendingOpenVpnHost = connectedHost;
        } else {
            pinVerifiedHostAddress(connectedHost);
            pinVerifiedHostAddress(serverHost);
        }
        lastRelayActivityTimeMs.set(System.currentTimeMillis());
        consecutiveFailures.set(0);
        reconnectingPaused.set(false);
        reconnectNotified.set(false);
        boolean wasFirst = firstHandshakeCompleted.compareAndSet(false, true);
        if (wasFirst && isRunning && hsResult != null) proxyNotice = hsResult.notice;
        if (wasFirst || shouldLogVerbose) {
            VortexLogManager.DiagnosticRecord rec = new VortexLogManager.DiagnosticRecord();
            rec.connectionId = connId;
            rec.attemptId = attemptId;
            String network = transportNetwork.toLowerCase(Locale.ROOT);
            rec.protocol = DIAGNOSTIC_TRANSPORTS.contains(network) ? network : "other";
            rec.httpVersion = hsResult != null ? hsResult.httpVersion : "HTTP/1.1";
            rec.alpn = ("http/1.1".equals(lastNegotiatedAlpn) || "h2".equals(lastNegotiatedAlpn))
                    ? lastNegotiatedAlpn : "-";
            rec.requestNumber = hsResult == null ? 1 : hsResult.requestNumber;
            rec.responseStatus = hsResult != null ? hsResult.finalStatusCode : 0;
            rec.responseLayer = hsResult != null ? hsResult.responseLayer : mode.name();
            rec.currentState = tunnelState.name();
            rec.handshakeDurationMs = handshakeDurationMs;
            rec.tlsVerificationResult = lastTlsVerifyStatus;
            rec.wsVerificationResult = hsResult != null ? hsResult.wsVerificationResult : lastWsVerifyStatus;
            rec.keyExchangeResult = tunnelVerified.get() ? "VERIFIED" : "PENDING_CORE_AUTH";
            rec.lastReceivedDataTimeMs = lastDownlinkActivityTimeMs.get();
            rec.reconnectReason = "NONE";
            VortexLogManager.logDiagnostics(rec);
        }
        if (wasFirst) {
            VortexLogManager.log("Tunnel", "Tunnel transport ready (" + mode.name() + ")");
        }
        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            listener.onHandshakeSuccess(mode, isWsFramed);
        }
    }

    private void handleTunnelFailure(ErrorCode code) {
        handleTunnelFailure(code, "");
    }

    private void handleTunnelFailure(ErrorCode code, String safeStage) {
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
            Log.d(TAG, "Self-healing stream failure on verified tunnel [" + code + "]");
            return;
        }

        long now = System.currentTimeMillis();
        if (firstHandshakeCompleted.get()) {
            int activeStreams = activeRelayStreams.get();
            long sinceLastActivity = now - lastRelayActivityTimeMs.get();
            if (activeStreams > 0 || sinceLastActivity < 25_000L) {
                Log.d(TAG, "Ignoring secondary stream failure while tunnel is active (activeStreams=" + activeStreams + ")");
                return;
            }
            int fails = consecutiveFailures.incrementAndGet();
            if (fails < 4) {
                return;
            }
        } else {
            consecutiveFailures.incrementAndGet();
        }

        // A terminal refusal must supersede any earlier transient notification.
        // Close new local dials until the user starts a new session. This does
        // not touch a verified session or another transport's retry policy.
        if (code == ErrorCode.PAYLOAD_HTTP_FORBIDDEN) {
            if (!payloadForbidden.compareAndSet(false, true)) return;
            reconnectNotified.set(true);
        } else if (!reconnectNotified.compareAndSet(false, true)) {
            return;
        }

        Log.e(TAG, "Tunnel session failed [" + code + "]");
        long prevLog = lastErrorLogTime.get();
        if ((code == ErrorCode.PAYLOAD_HTTP_FORBIDDEN || now - prevLog > ERROR_LOG_COOLDOWN_MS)
                && lastErrorLogTime.compareAndSet(prevLog, now)) {
            VortexLogManager.logError("Tunnel", code, safeStage);
        }

        TunnelEventListener listener = this.eventListener;
        if (listener != null) {
            listener.onHandshakeFailure(code, code.name());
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

    private boolean useProxyHop(TunnelLayerPlan plan, RemoteProxyInfo proxy) {
        if (!plan.useProxy || proxy == null || proxy.host == null || proxy.host.isEmpty()) return false;
        // A bare address identical to the TLS server can be a direct endpoint.
        // Explicit proxies still need their negotiation, even at the same address.
        return settings.openVpnHttpProxy != null || proxy.explicitHttp || proxy.isSocks5 || proxy.authHeader != null
                || plan.usePayload || !plan.useTls || proxy.port != serverPort
                || !proxy.host.equalsIgnoreCase(serverHost);
    }

    private Socket secureProxy(Socket socket, TunnelLayerPlan plan) throws IOException {
        // A custom request inside outer TLS is already protected by wrapInTls.
        // A CONNECT sent *before* server TLS still needs an independent TLS hop.
        if (plan.usePayload && plan.useTls && plan.payloadKind != PayloadFinalKind.HTTP_CONNECT
                && !settings.customPayload.toLowerCase(Locale.ROOT).contains("[ssl_split]")) {
            return socket;
        }
        V2RayProxy proxy = V2RayProxy.parse(settings.remoteProxy, true);
        Socket tls = proxy.secure(socket, customSslSocketFactory, tlsHandshakeTimeoutMs);
        activeSockets.add(tls);
        activeSockets.remove(socket);
        lastTlsVerifyStatus = "PROXY_TLS_VERIFIED";
        return tls;
    }

    private WarmUpstreamConnection dialSingleUpstreamConnection(boolean shouldLogVerbose) throws IOException {
        if (dedicatedStream()) throw new IOException("Transport requires a fresh client connection");
        TunnelLayerPlan plan = buildLayerPlan("tunnel", transportNetwork, settings.useTls ? "tls" : "none", settings);
        RemoteProxyInfo proxyInfo = plan.useProxy ? parseRemoteProxy(settings.remoteProxy) : null;
        boolean hasProxy = useProxyHop(plan, proxyInfo);
        String connectHost = hasProxy ? proxyInfo.host : serverHost;
        int connectPort = hasProxy ? proxyInfo.port : serverPort;

        Socket remoteSocket = null;
        Socket tlsOrPlainSocket = null;
        try {
            remoteSocket = connectRemoteSocket(connectHost, connectPort);
            activeSockets.add(remoteSocket);
            if (hasProxy && proxyInfo.https) remoteSocket = secureProxy(remoteSocket, plan);
            remoteSocket.setSoTimeout(httpHandshakeTimeoutMs);

            if (hasProxy && proxyInfo.isSocks5) {
                remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                performSocks5Handshake(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
            }

            Socket relaySocket;
            PushbackInputStream relayIn;
            OutputStream relayOut;
            boolean isWsFramed = false;
            HandshakeResult finalHsResult = null;

            if (plan.usePayload && !plan.useTls) {
                remoteSocket.setSoTimeout(httpHandshakeTimeoutMs);
                String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                FormattedPayloadResult fp = buildFormattedPayload(
                        settings.customPayload, serverHost, serverPort, settings.sni, authHeader, plan.payloadKind);
                OutputStream payloadOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), false);
                sendPayload(payloadOut, fp.payload);
                PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 65536);
                HandshakeResult hs = consumeHttpHandshakeResponses(remoteSocket, remoteIn, fp, shouldLogVerbose);
                finalHsResult = hs;
                relaySocket = remoteSocket;
                relayIn = remoteIn;
                relayOut = payloadOut;
                isWsFramed = hs.isWebSocketFramed;
            } else if (!plan.usePayload && plan.useTls) {
                if (hasProxy && !proxyInfo.isSocks5) {
                    int probeProxyTimeoutMs = (proxyInfo.authHeader == null && !proxyInfo.explicitHttp)
                            ? Math.min(proxyHandshakeTimeoutMs, 2500)
                            : proxyHandshakeTimeoutMs;
                    remoteSocket.setSoTimeout(probeProxyTimeoutMs);
                    try {
                        finalHsResult = performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                    } catch (Exception proxyConnectErr) {
                        if (proxyInfo.explicitHttp) throw proxyConnectErr;
                        closeQuietly(remoteSocket);
                        activeSockets.remove(remoteSocket);
                        remoteSocket = connectRemoteSocket(connectHost, connectPort);
                        activeSockets.add(remoteSocket);
                        remoteSocket.setSoTimeout(tlsHandshakeTimeoutMs);
                    }
                }
                String sniHost = resolveEffectiveSni(settings.sni);
                tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                activeSockets.add(tlsOrPlainSocket);
                relaySocket = tlsOrPlainSocket;
                relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
                relayOut = tlsOrPlainSocket.getOutputStream();
            } else if (plan.usePayload && plan.useTls) {
                String rawPayload = settings.customPayload != null ? settings.customPayload : "";
                int sslSplitIdx = rawPayload.toLowerCase(Locale.ROOT).indexOf("[ssl_split]");
                boolean isConnectThenTls = hasProxy && !proxyInfo.isSocks5 && sslSplitIdx >= 0;
                boolean isPureConnectBeforeTls = plan.payloadKind == PayloadFinalKind.HTTP_CONNECT && sslSplitIdx < 0;

                if (isConnectThenTls) {
                    remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                    String stage1 = rawPayload.substring(0, sslSplitIdx);
                    String stage2 = rawPayload.substring(sslSplitIdx + "[ssl_split]".length());
                    FormattedPayloadResult fp1 = buildFormattedPayload(
                            stage1, serverHost, serverPort, settings.sni, proxyInfo.authHeader, PayloadFinalKind.HTTP_CONNECT);
                    sendPayload(remoteSocket.getOutputStream(), fp1.payload);
                    PushbackInputStream stage1In = new PushbackInputStream(remoteSocket.getInputStream(), 65536);
                    consumeHttpHandshakeResponses(remoteSocket, stage1In, fp1, shouldLogVerbose);

                    String sniHost = resolveEffectiveSni(settings.sni);
                    tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                    activeSockets.add(tlsOrPlainSocket);
                    tlsOrPlainSocket.setSoTimeout(httpHandshakeTimeoutMs);
                    PayloadFinalKind stage2Kind = classifyFinalPayloadRequest(stage2, transportNetwork);
                    FormattedPayloadResult fp2 = buildFormattedPayload(
                            stage2, serverHost, serverPort, settings.sni, null, stage2Kind);
                    sendPayload(tlsOrPlainSocket.getOutputStream(), fp2.payload);
                    PushbackInputStream sslIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
                    HandshakeResult hs = consumeHttpHandshakeResponses(tlsOrPlainSocket, sslIn, fp2, shouldLogVerbose);
                    finalHsResult = hs;
                    relaySocket = tlsOrPlainSocket;
                    relayIn = sslIn;
                    relayOut = tlsOrPlainSocket.getOutputStream();
                    isWsFramed = hs.isWebSocketFramed;
                } else if (isPureConnectBeforeTls) {
                    remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                    String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                    FormattedPayloadResult fp1 = buildFormattedPayload(
                            rawPayload, serverHost, serverPort, settings.sni, authHeader, PayloadFinalKind.HTTP_CONNECT);
                    sendPayload(remoteSocket.getOutputStream(), fp1.payload);
                    PushbackInputStream plainIn = new PushbackInputStream(remoteSocket.getInputStream(), 65536);
                    finalHsResult = consumeHttpHandshakeResponses(remoteSocket, plainIn, fp1, shouldLogVerbose);

                    String sniHost = resolveEffectiveSni(settings.sni);
                    tlsOrPlainSocket = wrapInTls(remoteSocket, serverHost, serverPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                    activeSockets.add(tlsOrPlainSocket);
                    relaySocket = tlsOrPlainSocket;
                    relayIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
                    relayOut = tlsOrPlainSocket.getOutputStream();
                } else {
                    String sniHost = resolveEffectiveSni(settings.sni);
                    tlsOrPlainSocket = wrapInTls(remoteSocket, connectHost, connectPort, sniHost, settings.tlsVersion, settings.allowInsecure, shouldLogVerbose);
                    activeSockets.add(tlsOrPlainSocket);
                    tlsOrPlainSocket.setSoTimeout(httpHandshakeTimeoutMs);
                    String authHeader = (hasProxy && !proxyInfo.isSocks5) ? proxyInfo.authHeader : null;
                    FormattedPayloadResult fp = buildFormattedPayload(
                            rawPayload, serverHost, serverPort, settings.sni, authHeader, plan.payloadKind);
                    sendPayload(tlsOrPlainSocket.getOutputStream(), fp.payload);
                    PushbackInputStream sslIn = new PushbackInputStream(tlsOrPlainSocket.getInputStream(), 65536);
                    HandshakeResult hs = consumeHttpHandshakeResponses(tlsOrPlainSocket, sslIn, fp, shouldLogVerbose);
                    finalHsResult = hs;
                    relaySocket = tlsOrPlainSocket;
                    relayIn = sslIn;
                    relayOut = tlsOrPlainSocket.getOutputStream();
                    isWsFramed = hs.isWebSocketFramed;
                }
            } else {
                PushbackInputStream remoteIn = new PushbackInputStream(remoteSocket.getInputStream(), 65536);
                if (hasProxy && !proxyInfo.isSocks5) {
                    remoteSocket.setSoTimeout(proxyHandshakeTimeoutMs);
                    finalHsResult = performHttpProxyConnect(remoteSocket, proxyInfo, serverHost, serverPort, shouldLogVerbose);
                }
                OutputStream remoteOut = wrapFragmentingOutputStreamIfNeeded(remoteSocket.getOutputStream(), true);
                relaySocket = remoteSocket;
                relayIn = remoteIn;
                relayOut = remoteOut;
            }

            return new WarmUpstreamConnection(
                    remoteSocket,
                    tlsOrPlainSocket,
                    relaySocket,
                    relayIn,
                    relayOut,
                    isWsFramed,
                    finalHsResult,
                    plan.mode,
                    connectHost,
                    System.currentTimeMillis()
            );
        } catch (Exception e) {
            closeQuietly(tlsOrPlainSocket);
            closeQuietly(remoteSocket);
            if (tlsOrPlainSocket != null) activeSockets.remove(tlsOrPlainSocket);
            if (remoteSocket != null) activeSockets.remove(remoteSocket);
            rotateOrInvalidateHostCache(connectHost);
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException(e);
        }
    }

    private Socket connectRemoteSocket(String host, int port) throws IOException {
        if (!isRunning || reconnectingPaused.get()) {
            throw new IOException("Tunnel engine stopped or paused");
        }
        InetAddress targetAddress;
        try {
            targetAddress = resolveHostAddress(host, socketProtect);
        } catch (IOException e) {
            throw new TunnelException(ErrorCode.DNS_RESOLUTION_FAILED, "Failed to resolve " + host + ": " + e.getMessage(), e);
        }
        if (!isRunning || reconnectingPaused.get()) {
            throw new IOException("Tunnel engine stopped or paused");
        }
        Socket socket = new Socket();
        activeSockets.add(socket);
        configureHighSpeedSocket(socket, isMuxTurboEnabled());
        // Bind explicitly to IPv4 0.0.0.0:0 when connecting to an IPv4 target so Android never binds to IPv6 wildcard /::
        if (targetAddress instanceof Inet4Address) {
            socket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{0, 0, 0, 0}), 0));
        } else {
            socket.bind(new InetSocketAddress(0));
        }
        try {
            if (socketProtect != null) socketProtect.protectSocket(socket);
            socket.connect(new InetSocketAddress(targetAddress, port), connectTimeoutMs);
        } catch (IllegalStateException e) {
            activeSockets.remove(socket);
            closeQuietly(socket);
            throw new TunnelException(ErrorCode.SOCKET_PROTECTION_FAILED, "Could not protect transport socket", e);
        } catch (SocketTimeoutException ste) {
            activeSockets.remove(socket);
            closeQuietly(socket);
            rotateOrInvalidateHostCache(host);
            throw new TunnelException(ErrorCode.REMOTE_TIMEOUT, "Connection timed out to " + host + ":" + port, ste);
        } catch (IOException ioe) {
            activeSockets.remove(socket);
            closeQuietly(socket);
            rotateOrInvalidateHostCache(host);
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Failed to connect to " + host + ":" + port + " (" + ioe.getMessage() + ")", ioe);
        }
        configureTcpKeepAlive(socket);
        return socket;
    }

    public static void configureHighSpeedSocket(Socket socket) {
        configureHighSpeedSocket(socket, false);
    }

    public static void configureHighSpeedSocket(Socket socket, boolean muxTurbo) {
        if (socket == null) return;
        int targetBufSize = muxTurbo ? MAX_TURBO_SOCKET_BUFFER_BYTES : HIGH_SPEED_SOCKET_BUFFER_BYTES;
        try {
            socket.setPerformancePreferences(0, 2, 1);
        } catch (Exception ignored) {
        }
        try {
            socket.setTcpNoDelay(true);
            socket.setKeepAlive(true);
        } catch (Exception ignored) {
        }
        // Explicit SO_RCVBUF/SO_SNDBUF disable Linux's TCP window
        // autotuning. Keep the fixed sizes on short local hops and when the
        // user selected turbo, not on normal high-latency cellular links.
        if (muxTurbo || (socket.getInetAddress() != null && socket.getInetAddress().isLoopbackAddress())) {
            try {
                socket.setReceiveBufferSize(targetBufSize);
                socket.setSendBufferSize(targetBufSize);
            } catch (Exception ignored) {
            }
        }
        try {
            // IPTOS_LOWDELAY (0x10) | IPTOS_THROUGHPUT (0x08) = 0x18 for Wi-Fi WMM & cellular low-latency queuing
            socket.setTrafficClass(0x18);
        } catch (Exception ignored) {
        }
        configureTcpKeepAlive(socket);
    }

    public static void configureTcpKeepAlive(Socket socket) {
        if (socket == null) return;
        try {
            socket.setTcpNoDelay(true);
            socket.setKeepAlive(true);
        } catch (Exception ignored) {
        }
        // Since Q fromSocket owns a duplicate. Closing the wrapper on older
        // Android would close the live connection, so keep SO_KEEPALIVE there.
        if (android.os.Build.VERSION.SDK_INT < 29 || !socket.isConnected() || socket.isClosed()) return;
        try (android.os.ParcelFileDescriptor handle = android.os.ParcelFileDescriptor.fromSocket(socket)) {
            if (handle == null) return;
            java.io.FileDescriptor fd = handle.getFileDescriptor();
            // Linux <netinet/tcp.h>. Apply independently on kernels without TCP_USER_TIMEOUT.
            setTcpOption(fd, 4, KERNEL_TCP_KEEPIDLE_SECONDS);
            setTcpOption(fd, 5, KERNEL_TCP_KEEPINTVL_SECONDS);
            setTcpOption(fd, 6, KERNEL_TCP_KEEPCNT);
            setTcpOption(fd, 18, KERNEL_TCP_USER_TIMEOUT_MS);
        } catch (IOException | RuntimeException | LinkageError ignored) {
            // The portable socket options above remain in effect on unsupported runtimes.
        }
    }

    private static void setTcpOption(java.io.FileDescriptor fd, int option, int value) {
        try {
            android.system.Os.setsockoptInt(fd, android.system.OsConstants.IPPROTO_TCP, option, value);
        } catch (android.system.ErrnoException ignored) {
            // Unsupported option on this device.
        }
    }

    public static InetAddress extractEmbeddedWildcardIp(String host) {
        if (host == null || host.trim().isEmpty()) {
            return null;
        }
        String clean = normalizeCacheHost(host).toLowerCase(Locale.ROOT);
        while (clean.endsWith(".")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        String[] wildcardSuffixes = new String[]{
                ".sslip.io",
                ".nip.io",
                ".xip.io",
                ".traefik.me"
        };
        String prefix = null;
        for (String suffix : wildcardSuffixes) {
            if (clean.endsWith(suffix) && clean.length() > suffix.length()) {
                prefix = clean.substring(0, clean.length() - suffix.length());
                break;
            }
        }
        if (prefix == null || prefix.isEmpty()) {
            return null;
        }
        // Case 1: dotted IPv4 at end of prefix, e.g. "eapi.stc.com.sa.172.239.124.4" or "172.239.124.4"
        String[] dotParts = prefix.split("\\.");
        if (dotParts.length >= 4) {
            byte[] ipBytes = parseFourOctets(
                    dotParts[dotParts.length - 4],
                    dotParts[dotParts.length - 3],
                    dotParts[dotParts.length - 2],
                    dotParts[dotParts.length - 1]
            );
            if (ipBytes != null) {
                try {
                    return InetAddress.getByAddress(normalizeCacheHost(host), ipBytes);
                } catch (UnknownHostException ignored) {
                }
            }
        }
        // Case 2: dashed IPv4 in last label, e.g. "eapi.stc.com.sa.172-239-124-4" or "app-172-239-124-4"
        String lastLabel = dotParts[dotParts.length - 1];
        String[] dashParts = lastLabel.split("-");
        if (dashParts.length >= 4) {
            byte[] ipBytes = parseFourOctets(
                    dashParts[dashParts.length - 4],
                    dashParts[dashParts.length - 3],
                    dashParts[dashParts.length - 2],
                    dashParts[dashParts.length - 1]
            );
            if (ipBytes != null) {
                try {
                    return InetAddress.getByAddress(normalizeCacheHost(host), ipBytes);
                } catch (UnknownHostException ignored) {
                }
            }
        }
        return null;
    }

    private static byte[] parseFourOctets(String s0, String s1, String s2, String s3) {
        try {
            int o0 = Integer.parseInt(s0);
            int o1 = Integer.parseInt(s1);
            int o2 = Integer.parseInt(s2);
            int o3 = Integer.parseInt(s3);
            if ((o0 | o1 | o2 | o3) < 0 || o0 > 255 || o1 > 255 || o2 > 255 || o3 > 255) {
                return null;
            }
            return new byte[]{(byte) o0, (byte) o1, (byte) o2, (byte) o3};
        } catch (NumberFormatException e) {
            return null;
        }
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
            InetAddress candidate = cached.currentAddress();
            if (candidate != null) {
                return candidate;
            }
        }

        // Instant 0ms zero-DNS extraction for embedded-IP wildcard domains (*.sslip.io, *.nip.io, *.xip.io, *.traefik.me)
        InetAddress embeddedWildcard = extractEmbeddedWildcardIp(cleanHost);
        if (embeddedWildcard != null) {
            CachedDnsEntry entry = new CachedDnsEntry(new InetAddress[]{embeddedWildcard}, now, true);
            dnsCache.put(cleanHost, entry);
            return embeddedWildcard;
        }

        InetAddress[] addresses = null;
        if (protect != null) {
            try {
                addresses = protect.resolveOnUnderlyingNetwork(cleanHost);
            } catch (Exception ignored) {
            }
        }
        if (addresses == null || addresses.length == 0) {
            try {
                addresses = InetAddress.getAllByName(cleanHost);
            } catch (UnknownHostException uhe) {
                InetAddress tcpFallback = resolveIpv4ViaTcpDns(cleanHost, protect);
                if (tcpFallback != null) {
                    addresses = new InetAddress[]{tcpFallback};
                } else {
                    throw uhe;
                }
            }
        }
        if (addresses == null || addresses.length == 0) {
            throw new UnknownHostException("No addresses for " + cleanHost);
        }
        // Order IPv4 addresses ahead of IPv6 for maximum carrier proxy compatibility while keeping all candidates for Happy-Eyeballs failover
        List<InetAddress> ordered = new ArrayList<>(addresses.length);
        for (InetAddress addr : addresses) {
            if (addr instanceof Inet4Address) {
                ordered.add(addr);
            }
        }
        for (InetAddress addr : addresses) {
            if (!(addr instanceof Inet4Address)) {
                ordered.add(addr);
            }
        }
        InetAddress[] orderedArr = ordered.toArray(new InetAddress[0]);
        CachedDnsEntry entry = new CachedDnsEntry(orderedArr, now, false);
        dnsCache.put(cleanHost, entry);
        return entry.currentAddress();
    }

    private static InetAddress resolveIpv4ViaTcpDns(String domain, SocketProtect protect) {
        if (domain == null || domain.isEmpty() || isIpLiteral(domain)) {
            return null;
        }
        String[] resolvers = new String[]{"1.1.1.1", "8.8.8.8"};
        for (String dnsIp : resolvers) {
            try (Socket sock = new Socket()) {
                sock.setTcpNoDelay(true);
                sock.setSoTimeout(2500);
                if (protect != null) {
                    protect.protectSocket(sock);
                }
                sock.connect(new InetSocketAddress(dnsIp, 53), 2000);
                ByteArrayOutputStream q = new ByteArrayOutputStream(64);
                q.write(0x12);
                q.write(0x34); // ID
                q.write(0x01);
                q.write(0x00); // RD=1
                q.write(0x00);
                q.write(0x01); // QDCOUNT=1
                q.write(new byte[]{0, 0, 0, 0, 0, 0});
                for (String label : domain.split("\\.")) {
                    byte[] lb = label.getBytes(StandardCharsets.US_ASCII);
                    if (lb.length == 0 || lb.length > 63) return null;
                    q.write(lb.length);
                    q.write(lb);
                }
                q.write(0); // root
                q.write(0);
                q.write(1); // QTYPE A
                q.write(0);
                q.write(1); // QCLASS IN
                byte[] payload = q.toByteArray();
                OutputStream out = sock.getOutputStream();
                out.write((payload.length >> 8) & 0xFF);
                out.write(payload.length & 0xFF);
                out.write(payload);
                out.flush();

                InputStream in = sock.getInputStream();
                int lenHi = in.read();
                int lenLo = in.read();
                if (lenHi < 0 || lenLo < 0) continue;
                int respLen = (lenHi << 8) | lenLo;
                if (respLen < 12 || respLen > 4096) continue;
                byte[] resp = new byte[respLen];
                int off = 0;
                while (off < respLen) {
                    int r = in.read(resp, off, respLen - off);
                    if (r < 0) break;
                    off += r;
                }
                if (off < respLen) continue;
                int anCount = ((resp[6] & 0xFF) << 8) | (resp[7] & 0xFF);
                if (anCount <= 0) continue;
                int pos = 12;
                while (pos < respLen && (resp[pos] & 0xFF) != 0) {
                    int l = resp[pos] & 0xFF;
                    if ((l & 0xC0) == 0xC0) {
                        pos += 2;
                        break;
                    }
                    pos += 1 + l;
                }
                if (pos < respLen && (resp[pos] & 0xFF) == 0) pos++;
                pos += 4; // skip QTYPE + QCLASS
                for (int i = 0; i < anCount && pos + 10 <= respLen; i++) {
                    if ((resp[pos] & 0xC0) == 0xC0) {
                        pos += 2;
                    } else {
                        while (pos < respLen && (resp[pos] & 0xFF) != 0) {
                            pos += 1 + (resp[pos] & 0xFF);
                        }
                        pos++;
                    }
                    if (pos + 10 > respLen) break;
                    int rtype = ((resp[pos] & 0xFF) << 8) | (resp[pos + 1] & 0xFF);
                    int rdlen = ((resp[pos + 8] & 0xFF) << 8) | (resp[pos + 9] & 0xFF);
                    pos += 10;
                    if (rtype == 1 && rdlen == 4 && pos + 4 <= respLen) {
                        byte[] ip = new byte[]{resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]};
                        return InetAddress.getByAddress(domain, ip);
                    }
                    pos += rdlen;
                }
            } catch (Exception ignored) {
            }
        }
        return null;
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

    public static void rotateOrInvalidateHostCache(String host) {
        String cleanHost = normalizeCacheHost(host);
        if (cleanHost.isEmpty()) return;
        CachedDnsEntry entry = dnsCache.get(cleanHost);
        if (entry != null && entry.candidates.length > 1 && !entry.pinnedWorking) {
            entry.rotateNextCandidate();
        } else {
            dnsCache.remove(cleanHost);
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

    private HandshakeResult performHttpProxyConnect(Socket socket, RemoteProxyInfo proxyInfo, String targetHost, int targetPort, boolean shouldLogVerbose) throws IOException {
        if (targetHost.indexOf('\r') >= 0 || targetHost.indexOf('\n') >= 0) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid CONNECT destination");
        }
        StringBuilder req = new StringBuilder();
        String hostPort = formatHostPort(targetHost, targetPort);
        req.append("CONNECT ").append(hostPort).append(" HTTP/1.1\r\n");
        req.append("Host: ").append(hostPort).append("\r\n");
        req.append("User-Agent: ").append(DEFAULT_USER_AGENT).append("\r\n");
        if (proxyInfo.authHeader != null && !proxyInfo.authHeader.isEmpty()) {
            req.append("Proxy-Authorization: ").append(proxyInfo.authHeader).append("\r\n");
        }
        req.append("\r\n");

        String connectStr = settings.openVpnHttpProxy == null ? req.toString()
                : settings.openVpnHttpProxy.connectRequest(hostPort, DEFAULT_USER_AGENT);
        socket.getOutputStream().write(connectStr.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();

        if ("openvpn".equalsIgnoreCase(transportNetwork)) {
            return OpenVpnPayload.readConnectResponse(socket.getInputStream());
        }
        if (dedicatedStream()) {
            // This negotiation is independent of the opaque application preface.
            // Read only through CRLFCRLF, as a second parser or TLS will take over.
            String header = readSingleHttpHeader(socket.getInputStream());
            int status = responseStatus(header);
            if (status / 100 != 2 || closesConnection(header)) {
                throw rejectedStage(status, header);
            }
            return new HandshakeResult(false, status, header.substring(0, 8), "PROXY", "PENDING_CORE_AUTH", 1, header);
        }

        PushbackInputStream proxyIn = new PushbackInputStream(socket.getInputStream(), 65536);
        FormattedPayloadResult fp = new FormattedPayloadResult(connectStr, 1, PayloadFinalKind.HTTP_CONNECT, null);
        return consumeHttpHandshakeResponses(proxyIn, fp, shouldLogVerbose);
    }

    private void performSocks5Handshake(Socket socket, RemoteProxyInfo proxyInfo, String targetHost, int targetPort, boolean shouldLogVerbose) throws IOException {
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        boolean hasAuth = proxyInfo.username != null && !proxyInfo.username.isEmpty();

        if (shouldLogVerbose) {
            VortexLogManager.log("Proxy", "Performing SOCKS5 handshake");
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
            if (authResp[0] != 0x01 || authResp[1] != 0x00) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "SOCKS5 authentication failed (status=" + authResp[1] + ")");
            }
        } else if (method != 0x00) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Unsupported SOCKS5 auth method: " + method);
        }

        // Send SOCKS5 CONNECT request using domain ATYP (0x03)
        byte[] hostBytes = targetHost.getBytes(StandardCharsets.US_ASCII);
        if (hostBytes.length == 0 || hostBytes.length > 255) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid SOCKS5 destination");
        }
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
        if (connHdr[0] != 0x05 || connHdr[1] != 0x00 || connHdr[2] != 0x00) {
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
        } else {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Invalid SOCKS5 address type");
        }
    }

    private final AtomicBoolean autoFragmentOnTlsReset = new AtomicBoolean(false);

    private SSLSocket wrapInTls(Socket plainSocket, String host, int port, String sniHost, String tlsVersion, boolean allowInsecure, boolean shouldLogVerbose) throws IOException {
        boolean isRemoteHost = host != null && !"127.0.0.1".equals(host) && !"localhost".equalsIgnoreCase(host);
        try {
            SSLSocketFactory factory = this.customSslSocketFactory;
            if (factory == null) {
                SSLContext sslContext = SSLContext.getInstance("TLS");
                // Strict OpenVPN and saved preface profiles use the platform CA store.
                TrustManager[] trustManagers = dedicatedStream() && !allowInsecure ? null : Utils.trustAllCerts;
                sslContext.init(null, trustManagers, secureRandom);
                factory = sslContext.getSocketFactory();
            }

            // If TLS ClientHello fragmentation is enabled (or auto-triggered after a carrier DPI reset on attempt #1),
            // wrap the underlying plainSocket in a Socket delegating to FragmentingOutputStream
            Socket baseSocket = plainSocket;
            if (settings.fragmentEnabled) {
                baseSocket = new FragmentingSocketWrapper(plainSocket, settings);
            } else if (isRemoteHost && autoFragmentOnTlsReset.get()) {
                VortexTunnelSettings autoFrag = new VortexTunnelSettings();
                autoFrag.fragmentEnabled = true;
                autoFrag.fragmentPackets = "tlshello";
                autoFrag.fragmentLength = "25-50";
                autoFrag.fragmentInterval = "5-10";
                baseSocket = new FragmentingSocketWrapper(plainSocket, autoFrag);
            }

            String effectiveSni = (sniHost != null && !sniHost.isEmpty()) ? sniHost : host;
            boolean verifyIdentity = dedicatedStream() && !allowInsecure && !skipHostnameVerificationForTesting;
            String explicitVerifyName = (settings.verifyPeerCertByName != null) ? settings.verifyPeerCertByName.trim() : "";
            String peer = verifyIdentity && !explicitVerifyName.isEmpty() ? explicitVerifyName : effectiveSni;
            SSLSocket sslSocket = (SSLSocket) factory.createSocket(baseSocket, peer, port, true);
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
            if (verifyIdentity) sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                if (!isIpLiteral(effectiveSni)) {
                    sslParams.setServerNames(Collections.singletonList(new SNIHostName(effectiveSni)));
                }
            } catch (IllegalArgumentException ignored) {
            }
            boolean offerHttpAlpn = "ws".equalsIgnoreCase(transportNetwork)
                    || "ws-framed".equalsIgnoreCase(transportNetwork)
                    || "httpupgrade".equalsIgnoreCase(transportNetwork)
                    || "xhttp".equalsIgnoreCase(transportNetwork)
                    || (settings.usePayload && !settings.isAcceptPayloads());
            // Android 9 has no public SSLParameters ALPN API.
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                try {
                    if (offerHttpAlpn) {
                        sslParams.setApplicationProtocols(new String[]{"http/1.1"});
                    } else if ("grpc".equalsIgnoreCase(transportNetwork)) {
                        sslParams.setApplicationProtocols(new String[]{"h2"});
                    } else if (!settings.usePayload && settings.streamAlpn != null) {
                        sslParams.setApplicationProtocols(settings.streamAlpn);
                    }
                } catch (UnsupportedOperationException ignored) {
                    // Some platform TLS providers lack ALPN.
                }
            }
            sslSocket.setSSLParameters(sslParams);

            if (shouldLogVerbose) {
                VortexLogManager.log("TLS", "Starting TLS handshake");
            }
            sslSocket.setSoTimeout(tlsHandshakeTimeoutMs);
            sslSocket.startHandshake();
            SSLSession session = sslSocket.getSession();
            String defaultAlpnFallback = isAdaptivePayload() ? "-"
                    : offerHttpAlpn ? "http/1.1" : ("grpc".equalsIgnoreCase(transportNetwork) ? "h2" : "-");
            try {
                String alpn = android.os.Build.VERSION.SDK_INT >= 29 ? sslSocket.getApplicationProtocol() : null;
                lastNegotiatedAlpn = (alpn != null && !alpn.isEmpty()) ? alpn : defaultAlpnFallback;
            } catch (Throwable ignored) {
                lastNegotiatedAlpn = defaultAlpnFallback;
            }

            // Verify certificate pinning if configured
            if (settings.pinnedCertSha256 != null && !settings.pinnedCertSha256.trim().isEmpty()) {
                verifyPinnedCertificate(session, settings.pinnedCertSha256.trim());
                lastTlsVerifyStatus = "PIN_VERIFIED";
            }

            boolean hasExplicitDistinctVcn = !explicitVerifyName.isEmpty()
                    && !explicitVerifyName.equalsIgnoreCase(effectiveSni)
                    && !isIpLiteral(explicitVerifyName);
            if (verifyIdentity) {
                if (!"PIN_VERIFIED".equals(lastTlsVerifyStatus)) lastTlsVerifyStatus = "STRICT_CA_VERIFIED";
            } else if (!allowInsecure && !skipHostnameVerificationForTesting && hasExplicitDistinctVcn) {
                HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();
                if (!verifier.verify(explicitVerifyName, session)) {
                    lastTlsVerifyStatus = "HOSTNAME_MISMATCH";
                    sslSocket.close();
                    throw new TunnelException(ErrorCode.HOSTNAME_MISMATCH,
                            "TLS certificate hostname verification failed for vcn: " + explicitVerifyName);
                }
                if (!"PIN_VERIFIED".equals(lastTlsVerifyStatus)) {
                    lastTlsVerifyStatus = "STRICT_CA_VERIFIED";
                }
            } else if (!"PIN_VERIFIED".equals(lastTlsVerifyStatus)) {
                lastTlsVerifyStatus = allowInsecure ? "ALLOW_INSECURE" : "SNI_BUGHOST_VERIFIED";
            }

            if (shouldLogVerbose) {
                VortexLogManager.log("TLS", "Established " + session.getProtocol() + " connection using " + session.getCipherSuite());
            }
            return sslSocket;
        } catch (TunnelException te) {
            lastTlsVerifyStatus = te.errorCode.name();
            throw te;
        } catch (SSLException ssle) {
            ErrorCode code = classifySslError(ssle);
            if (isRemoteHost && code == ErrorCode.TLS_HANDSHAKE_FAILED) {
                autoFragmentOnTlsReset.set(true);
            }
            lastTlsVerifyStatus = code.name();
            throw new TunnelException(code, "TLS handshake failed: " + ssle.getMessage(), ssle);
        } catch (Exception e) {
            if (isRemoteHost) {
                autoFragmentOnTlsReset.set(true);
            }
            lastTlsVerifyStatus = ErrorCode.TLS_HANDSHAKE_FAILED.name();
            throw new TunnelException(ErrorCode.TLS_HANDSHAKE_FAILED, "TLS setup error: " + e.getMessage(), e);
        }
    }

    public static String extractPeerCertificateCn(SSLSession session) {
        if (session == null) return null;
        try {
            Certificate[] certs = session.getPeerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate x509 = (X509Certificate) certs[0];
                if (x509.getSubjectX500Principal() != null) {
                    String dn = x509.getSubjectX500Principal().getName();
                    if (dn != null && !dn.trim().isEmpty()) {
                        return dn.trim();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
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
        public final List<String> requestMethods;

        public FormattedPayloadResult(String payload, int expectedResponses, PayloadFinalKind finalKind, String expectedWsAccept) {
            this(payload, expectedResponses, finalKind, expectedWsAccept, extractRequestMethods(payload));
        }

        public FormattedPayloadResult(
                String payload,
                int expectedResponses,
                PayloadFinalKind finalKind,
                String expectedWsAccept,
                List<String> requestMethods) {
            this.payload = payload;
            this.expectedResponses = expectedResponses;
            this.finalKind = finalKind;
            this.expectedWsAccept = expectedWsAccept;
            this.requestMethods = requestMethods != null ? requestMethods : Collections.singletonList("GET");
        }

        public String getMethodForRequest(int index) {
            if (requestMethods == null || requestMethods.isEmpty()) {
                return finalKind == PayloadFinalKind.HTTP_CONNECT ? "CONNECT" : "GET";
            }
            if (index >= 0 && index < requestMethods.size()) {
                return requestMethods.get(index);
            }
            return requestMethods.get(requestMethods.size() - 1);
        }
    }

    public static List<String> extractRequestMethods(String formattedPayload) {
        List<String> methods = new ArrayList<>();
        if (formattedPayload == null || formattedPayload.isEmpty()) {
            methods.add("GET");
            return methods;
        }
        String clean = SPLITS.matcher(formattedPayload).replaceAll("")
                .replaceAll("\\r\\n[ \\t]+\\r\\n", "\r\n\r\n");
        String[] blocks = clean.split("\\r\\n\\r\\n");
        for (String block : blocks) {
            String trimmed = block.trim();
            if (isHttpRequestBlock(trimmed)) {
                methods.add(extractRequestMethod(trimmed));
            }
        }
        if (methods.isEmpty()) {
            methods.add("GET");
        }
        return methods;
    }

    public String formatPayload(String rawPayload, String sHost, int sPort, String sniHost, String proxyAuthHeader) {
        PayloadFinalKind kind = settings.isAcceptPayloads() ? PayloadFinalKind.OPAQUE_PREFACE
                : classifyFinalPayloadRequest(rawPayload, transportNetwork);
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
        String effectiveBug = (sniHost != null && !sniHost.trim().isEmpty()) ? sniHost.trim() : effectiveHost;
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
        if ("openvpn".equalsIgnoreCase(transportNetwork) && finalKind != PayloadFinalKind.OPAQUE_PREFACE) {
            p = p.replace("\\r", "\r").replace("\\n", "\n");
            p = replaceIgnoreCase(p, "[crlf*2]", "\r\n\r\n");
            p = replaceIgnoreCase(p, "[ws-key]", "[ws_key]");
            p = replaceIgnoreCase(p, "[server]", hostTarget);
            for (String name : new String[]{"openvpn", "vpn"}) {
                p = replaceIgnoreCase(p, "[" + name + "]", hostPortFormatted);
                p = replaceIgnoreCase(p, "[" + name + "_host]", hostTarget);
                p = replaceIgnoreCase(p, "[" + name + "_port]", String.valueOf(sPort));
            }
        }
        p = replaceIgnoreCase(p, "[host_port]", hostPortFormatted);
        p = replaceIgnoreCase(p, "[server_host]", hostTarget);
        p = replaceIgnoreCase(p, "[host]", hostTarget);
        p = replaceIgnoreCase(p, "[port]", String.valueOf(sPort));
        p = replaceIgnoreCase(p, "[sni]", effectiveSni);
        p = replaceIgnoreCase(p, "[bug]", effectiveBug);
        p = replaceIgnoreCase(p, "[ws_host]", effectiveHost);
        p = replaceIgnoreCase(p, "[ws_path]", effectivePath);
        p = replaceIgnoreCase(p, "[path]", effectivePath);
        p = replaceIgnoreCase(p, "[outlet]", "/outlet/");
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

        p = normalizeLineEndings(p);
        if (finalKind == PayloadFinalKind.OPAQUE_PREFACE) {
            // The listener strips exactly one user-supplied header, independent
            // of any GET, CONNECT or Upgrade text it contains.
            return new FormattedPayloadResult(terminatePreface(p), 1, finalKind, null,
                    Collections.singletonList("PREFACE"));
        }
        // Legacy templates normalize whitespace-only blank lines ("[lf] [lf]").
        p = p.replaceAll("\\r\\n[ \\t]+\\r\\n", "\r\n\r\n");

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

        // Check if the payload ends with a split marker inside the final CRLFCRLF (e.g. "Upgrade: Websocket\r\n[split]\r\n")
        String endTerminatorSplitTag = "";
        Matcher endSplitMatcher = Pattern.compile("(?i)(?<!\\r\\n)\\r\\n(" + SPLIT_TOKEN + ")\\r\\n\\s*$").matcher(p);
        if (endSplitMatcher.find()) {
            endTerminatorSplitTag = endSplitMatcher.group(1);
        }

        // Strip trailing CRLFs and trailing split tags at the very end of the payload
        p = trimTrailingSplits(p);

        // Locate the start of the final HTTP request block (after the last \r\n\r\n or \r\n[split]\r\n).
        // If a trailing block is NOT a full HTTP request (e.g., "[split]HTTP/1.1" at the end of Payload ENHANCED),
        // preserve it in trailingNonRequestSuffix and target the real preceding HTTP request block as finalBlock!
        Pattern reqBoundary = Pattern.compile("(?i)\\r\\n(?:[ \\t]*" + SPLIT_TOKEN + "[ \\t]*)*+\\r\\n");
        List< int[] > boundaries = new ArrayList<>();
        Matcher boundaryMatcher = reqBoundary.matcher(p);
        while (boundaryMatcher.find()) {
            boundaries.add(new int[]{boundaryMatcher.start(), boundaryMatcher.end()});
        }

        String prefix = "";
        String finalBlock = p;
        String trailingNonRequestSuffix = "";

        if (!boundaries.isEmpty()) {
            int chosenIdx = boundaries.size() - 1;
            String candidateAfterLast = p.substring(boundaries.get(chosenIdx)[1]);
            if (!isHttpRequestBlock(candidateAfterLast)) {
                // The block after the last boundary is a raw suffix like "[split]HTTP/1.1"
                int lastStart = boundaries.get(chosenIdx)[0];
                trailingNonRequestSuffix = p.substring(lastStart);
                String beforeSuffix = p.substring(0, lastStart);
                if (boundaries.size() >= 2) {
                    int prevEnd = boundaries.get(chosenIdx - 1)[1];
                    prefix = beforeSuffix.substring(0, prevEnd);
                    finalBlock = beforeSuffix.substring(prevEnd);
                } else {
                    prefix = "";
                    finalBlock = beforeSuffix;
                }
            } else {
                int lastEnd = boundaries.get(chosenIdx)[1];
                prefix = p.substring(0, lastEnd);
                finalBlock = p.substring(lastEnd);
            }
        }

        String finalBlockMethod = extractRequestMethod(finalBlock);

        // Rewrite "/" (or "wss://host/" / "http://host/") to effectivePath in the final request block when wsPath is non-root
        if (finalKind != PayloadFinalKind.HTTP_CONNECT
                && !"CONNECT".equalsIgnoreCase(finalBlockMethod)
                && !"/".equals(effectivePath)
                && !finalBlock.contains(effectivePath)) {
            Pattern rootReqLine = Pattern.compile("(?m)^((?:\\s*\\[[a-zA-Z_]+\\]\\s*)*)([A-Z0-9_-]+)\\s+((?:[a-zA-Z]+://[^/\\s]+)?)/\\s+(HTTP/1\\.[01])");
            Matcher m = rootReqLine.matcher(finalBlock);
            int lastStart = -1;
            int lastEnd = -1;
            String lastReplacement = null;
            while (m.find()) {
                lastStart = m.start();
                lastEnd = m.end();
                String splitTag = m.group(1) != null ? m.group(1) : "";
                String uriPrefix = m.group(3) != null ? m.group(3) : "";
                lastReplacement = splitTag + m.group(2) + " " + uriPrefix + effectivePath + " " + m.group(4);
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
            if (isWsTransport && prefix.isEmpty() && trailingNonRequestSuffix.isEmpty()
                    && "GET".equals(finalBlockMethod)) {
                Matcher connection = CONNECTION_HEADER.matcher(finalBlock);
                if (!connection.find()) {
                    finalBlock += "\r\nConnection: Upgrade";
                } else if (!containsHeaderToken(connection.group(1), "upgrade")) {
                    String tokens = connection.group(1).trim();
                    finalBlock = finalBlock.substring(0, connection.start(1))
                            + (tokens.isEmpty() ? "Upgrade" : tokens + ", Upgrade")
                            + finalBlock.substring(connection.end(1));
                }
            } else if (!finalBlockLower.contains("connection:")) {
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

        String terminator = endTerminatorSplitTag.isEmpty() ? "\r\n\r\n" : ("\r\n" + endTerminatorSplitTag + "\r\n");
        if (!trailingNonRequestSuffix.isEmpty()) {
            p = prefix + finalBlock + trailingNonRequestSuffix + "\r\n\r\n";
        } else {
            p = prefix + finalBlock + terminator;
        }
        List<String> reqMethods = extractRequestMethods(p);
        int reqCount = Math.max(1, reqMethods.size());
        return new FormattedPayloadResult(p, reqCount, finalKind, expectedWsAccept, reqMethods);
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

    static boolean containsHeaderToken(String values, String token) {
        if (values == null) return false;
        for (String value : values.split(",")) {
            if (token.equalsIgnoreCase(value.trim())) return true;
        }
        return false;
    }

    static void validateWebSocketUpgrade(String headers, String expectedAccept) throws TunnelException {
        boolean upgrade = false;
        boolean connection = false;
        String accept = null;
        for (String line : headers.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String value = line.substring(colon + 1).trim();
            switch (line.substring(0, colon).toLowerCase(Locale.ROOT)) {
                case "upgrade":
                    upgrade |= containsHeaderToken(value, "websocket");
                    break;
                case "connection":
                    connection |= containsHeaderToken(value, "upgrade");
                    break;
                case "sec-websocket-accept":
                    if (accept != null) {
                        throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Duplicate WebSocket accept header", 101, 0L);
                    }
                    accept = value;
                    break;
                case "sec-websocket-extensions":
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Unsupported WebSocket extension", 101, 0L);
            }
        }
        if (!upgrade || !connection || expectedAccept == null || !expectedAccept.equals(accept)) {
            throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Incomplete or invalid WebSocket handshake", 101, 0L);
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

    // Strip only the suffix, without a recursive regex on a long sequence of markers.
    private static String trimTrailingSplits(String payload) {
        int end = payload.length();
        Matcher matcher = SPLITS.matcher(payload);
        while (end > 0) {
            if (Character.isWhitespace(payload.charAt(end - 1))) {
                end--;
            } else if (payload.charAt(end - 1) == ']') {
                int start = payload.lastIndexOf('[', end - 1);
                if (start < 0 || !matcher.region(start, end).matches()) break;
                end = start;
            } else break;
        }
        return payload.substring(0, end);
    }

    private PushbackInputStream payloadInput(Socket socket) throws IOException {
        return "openvpn".equalsIgnoreCase(transportNetwork)
                ? new PayloadInput(socket, MAX_HTTP_HEADER_BYTES, System::nanoTime)
                : new PushbackInputStream(socket.getInputStream(), MAX_HTTP_HEADER_BYTES);
    }

    private HandshakeResult exchangeBeforeTls(Socket socket, FormattedPayloadResult fp, boolean verbose)
            throws IOException, InterruptedException {
        PushbackInputStream in = payloadInput(socket);
        HandshakeResult reply = exchangePayload(socket, in, socket.getOutputStream(), fp, verbose);
        if ("openvpn".equalsIgnoreCase(transportNetwork) && reply.isWebSocketFramed) {
            throw new TunnelException(ErrorCode.UNSUPPORTED_COMBINATION, "Cannot start raw TLS inside WebSocket frames");
        }
        // The TLS wrapper reads the socket directly. Never discard an unsolicited
        // reply from this temporary pushback stream before sending ClientHello.
        if ("openvpn".equalsIgnoreCase(transportNetwork) && in.available() > 0) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Unexpected bytes before TLS");
        }
        return reply;
    }

    private HandshakeResult exchangePayload(Socket socket, PushbackInputStream in, OutputStream out,
            FormattedPayloadResult fp, boolean verbose) throws IOException, InterruptedException {
        if (!"openvpn".equalsIgnoreCase(transportNetwork)) {
            sendPayload(out, fp.payload);
            return consumeHttpHandshakeResponses(socket, in, fp, verbose);
        }
        HandshakeResult result = OpenVpnPayload.exchange(fp.payload, in,
                segment -> writeSegment(out, segment), () -> Thread.sleep(1000L), verbose);
        PayloadInput.finish(in);
        if (strictWebSocketHandshake && !result.isWebSocketFramed) {
            throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Missing WebSocket handshake");
        }
        // The raw OpenVPN pump checks the complete first reply independently
        // of how many bytes happened to be buffered at this instant.
        return result;
    }

    private void sendPayload(OutputStream out, String payload) throws IOException, InterruptedException {
        sendPayload(out, payload, () -> Thread.sleep(1000L));
    }

    void sendPayload(OutputStream out, String payload, V2RayTemplate.Delay delay)
            throws IOException, InterruptedException {
        // Legacy and native profiles share write timing. Empty pieces (including a
        // trailing marker) must never create a sleep, a write or an extra request.
        Matcher matcher = SPLITS.matcher(payload);
        boolean sent = false, pendingDelay = false;
        int offset = 0;
        while (true) {
            boolean found = matcher.find();
            int end = found ? matcher.start() : payload.length();
            if (end > offset) {
                if (sent && pendingDelay) delay.waitOneSecond();
                writeSegment(out, payload.substring(offset, end));
                sent = true;
                pendingDelay = false;
            }
            if (!found) break;
            String token = matcher.group();
            pendingDelay |= "[delay]".equalsIgnoreCase(token) || "[delay_split]".equalsIgnoreCase(token)
                    || "[split_delay]".equalsIgnoreCase(token);
            offset = matcher.end();
        }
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

    /**
     * Locates the exact byte offset of the midpoint of the TLS ClientHello SNI (server_name, 0x0000)
     * hostname so that packet fragmentation mathematically guarantees splitting the SNI across two
     * separate TCP segments even when {@code fragmentLength} is large (e.g. "100-200").
     * Returns -1 if {@code data} is not a TLS ClientHello or does not contain an SNI extension.
     */
    public static int findTlsClientHelloSniSplitOffset(byte[] data) {
        if (data == null || data.length < 48) {
            return -1;
        }
        // TLS Handshake record (0x16), version 0x03 0x00..0x04, ClientHello (0x01)
        if ((data[0] & 0xFF) != 0x16 || (data[1] & 0xFF) != 0x03 || (data[5] & 0xFF) != 0x01) {
            return -1;
        }
        int sessionIdLen = data[43] & 0xFF;
        int pos = 44 + sessionIdLen;
        if (pos + 2 > data.length) {
            return -1;
        }
        int cipherLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
        pos += 2 + cipherLen;
        if (pos + 1 > data.length) {
            return -1;
        }
        int compLen = data[pos] & 0xFF;
        pos += 1 + compLen;
        if (pos + 2 > data.length) {
            return -1;
        }
        int extTotalLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
        pos += 2;
        int extEnd = Math.min(data.length, pos + extTotalLen);
        while (pos + 4 <= extEnd) {
            int extType = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            int extLen = ((data[pos + 2] & 0xFF) << 8) | (data[pos + 3] & 0xFF);
            pos += 4;
            if (extLen < 0 || pos + extLen > extEnd) {
                break;
            }
            if (extType == 0x0000 && extLen >= 5) {
                int nameType = data[pos + 2] & 0xFF;
                int nameLen = ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
                int nameStart = pos + 5;
                if (nameType == 0x00 && nameLen >= 2 && nameStart + nameLen <= extEnd) {
                    return nameStart + (nameLen / 2);
                }
            }
            pos += extLen;
        }
        return -1;
    }

    public static void sendFragmented(OutputStream out, byte[] data, VortexTunnelSettings settings) throws IOException, InterruptedException {
        int offset = 0;
        validateFragmentSettings(settings);
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        int minLen = parseRangeMin(settings.fragmentLength, -1);
        int maxLen = parseRangeMax(settings.fragmentLength, -1);
        int minInterval = parseRangeMin(settings.fragmentInterval, -1);
        int maxInterval = parseRangeMax(settings.fragmentInterval, -1);
        int sniSplitOffset = findTlsClientHelloSniSplitOffset(data);

        while (offset < data.length) {
            int span = (maxLen > minLen) ? (maxLen - minLen + 1) : 1;
            int chunkSize = minLen + rnd.nextInt(span);
            if (chunkSize > data.length - offset) {
                chunkSize = data.length - offset;
            }
            if (sniSplitOffset > offset && offset + chunkSize > sniSplitOffset) {
                chunkSize = sniSplitOffset - offset;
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
        private long packetCount;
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
                int parsedMin = parseRangeMin(spec, 1);
                this.startPacket = Math.max(1, parsedMin);
                this.endPacket = Math.max(this.startPacket, parseRangeMax(spec, this.startPacket));
            }
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) throws IOException {
            if (off < 0 || len < 0 || off > b.length - len) throw new IndexOutOfBoundsException();
            if (len == 0) return;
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
                byte[] slice = off == 0 && len == b.length ? b : java.util.Arrays.copyOfRange(b, off, off + len);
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
            packetCount++;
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
        public boolean isInputShutdown() {
            return delegate.isInputShutdown();
        }

        @Override
        public boolean isOutputShutdown() {
            return delegate.isOutputShutdown();
        }

        @Override
        public void shutdownInput() throws IOException {
            delegate.shutdownInput();
        }

        @Override
        public void shutdownOutput() throws IOException {
            delegate.shutdownOutput();
        }

        @Override
        public InetAddress getInetAddress() {
            return delegate.getInetAddress();
        }

        @Override
        public InetAddress getLocalAddress() {
            return delegate.getLocalAddress();
        }

        @Override
        public java.net.SocketAddress getRemoteSocketAddress() {
            return delegate.getRemoteSocketAddress();
        }

        @Override
        public java.net.SocketAddress getLocalSocketAddress() {
            return delegate.getLocalSocketAddress();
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

        @Override
        public void setTcpNoDelay(boolean on) throws java.net.SocketException {
            delegate.setTcpNoDelay(on);
        }

        @Override
        public boolean getTcpNoDelay() throws java.net.SocketException {
            return delegate.getTcpNoDelay();
        }

        @Override
        public void setKeepAlive(boolean on) throws java.net.SocketException {
            delegate.setKeepAlive(on);
        }

        @Override
        public boolean getKeepAlive() throws java.net.SocketException {
            return delegate.getKeepAlive();
        }

        @Override
        public synchronized void setSendBufferSize(int size) throws java.net.SocketException {
            delegate.setSendBufferSize(size);
        }

        @Override
        public synchronized int getSendBufferSize() throws java.net.SocketException {
            return delegate.getSendBufferSize();
        }

        @Override
        public synchronized void setReceiveBufferSize(int size) throws java.net.SocketException {
            delegate.setReceiveBufferSize(size);
        }

        @Override
        public synchronized int getReceiveBufferSize() throws java.net.SocketException {
            return delegate.getReceiveBufferSize();
        }
    }

    public static int countHttpRequests(String formattedPayload) {
        if (formattedPayload == null || formattedPayload.isEmpty()) return 1;
        return Math.max(1, extractRequestMethods(formattedPayload).size());
    }

    /**
     * Reads and validates HTTP handshake responses for single or multi-request payloads.
     * Supports partial TCP reads, headers split across reads, 1xx informational responses (100, 102, 103),
     * multi-request pipelines (when expectedRequests >= 2), Content-Length, Transfer-Encoding: chunked,
     * RFC 6455 Sec-WebSocket-Accept verification, Retry-After parsing on 429/503, and zero-loss preservation
     * of trailing TLS/WebSocket/protocol bytes in the PushbackInputStream.
     */
    static int responseStatus(String headers) throws TunnelException {
        int end = headers.indexOf("\r\n");
        String first = end < 0 ? "" : headers.substring(0, end);
        // The reason phrase is opaque octets, including UTF-8 bytes that map
        // to Unicode line separators when read through ISO-8859-1.
        if (!first.matches("HTTP/1\\.[01] [1-5][0-9][0-9](?:[ \\t][\\t\\x20-\\x7e\\x80-\\xff]*)?")) {
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Malformed HTTP status line");
        }
        return Integer.parseInt(first.substring(9, 12));
    }

    static boolean closesConnection(String headers) {
        return containsHeaderToken(extractHeaderValue(headers, "Connection"), "close")
                || containsHeaderToken(extractHeaderValue(headers, "Proxy-Connection"), "close");
    }

    static ErrorCode rejectedStageCode(int status) {
        ErrorCode error = ErrorCode.PROXY_CONNECT_REJECTED;
        if (status == 401 || status == 407) error = ErrorCode.PROXY_AUTH_REQUIRED;
        else if (status / 100 == 3) error = ErrorCode.HTTP_REDIRECT_UNSUPPORTED;
        else if (status == 429) error = ErrorCode.RATE_LIMITED;
        else if (status / 100 == 5) error = ErrorCode.SERVER_ERROR;
        return error;
    }

    static TunnelException rejectedStage(int status, String headers) {
        long retry = (status == 429 || status == 503) ? parseRetryAfterMs(headers) : 0L;
        return new TunnelException(rejectedStageCode(status), "HTTP negotiation rejected (" + status + ")", status, retry);
    }

    private HandshakeResult readPrefaceResponse(InputStream in, boolean verbose) throws IOException {
        String headers = readSingleHttpHeader(in);
        int status = responseStatus(headers);
        if (verbose) VortexLogManager.log("Payload", "Preface response " + status);
        validatePrefaceResponse(headers, status);
        return new HandshakeResult(false, status, "HTTP/1.1", "PAYLOAD", "PENDING_CORE_AUTH", 1, headers);
    }

    static void validatePrefaceResponse(String headers, int status) throws TunnelException {
        if (status != 101 || !headers.startsWith("HTTP/1.1 ") || closesConnection(headers)) {
            throw rejectedStage(status, headers);
        }
        boolean upgrade = false;
        boolean connection = false;
        for (String line : headers.substring(headers.indexOf("\r\n") + 2).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon < 1 || line.charAt(0) <= ' ') throw rejectedStage(status, headers);
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            switch (name) {
                case "upgrade":
                    upgrade |= containsHeaderToken(value, "websocket");
                    break;
                case "connection":
                    if (containsHeaderToken(value, "close")) throw rejectedStage(status, headers);
                    connection |= containsHeaderToken(value, "upgrade");
                    break;
                case "sec-websocket-accept":
                case "transfer-encoding":
                case "content-length":
                    // A native WS handshake or an HTTP body cannot be handed off as raw transport.
                    throw rejectedStage(status, headers);
            }
        }
        if (!upgrade || !connection) throw rejectedStage(status, headers);
    }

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
        if (fp.finalKind == PayloadFinalKind.OPAQUE_PREFACE) {
            return readPrefaceResponse(in, shouldLogVerbose);
        }
        int expectedRequests = Math.max(1, fp.expectedResponses);
        String lastHttpVer = "HTTP/1.1";
        boolean useRfc6455Framing = ("ws".equalsIgnoreCase(transportNetwork) || "ws-framed".equalsIgnoreCase(transportNetwork))
                && fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE;

        for (int r = 0; r < expectedRequests; r++) {
            if (r > 0) {
                skipUntilNextHttpHeader(in);
            }
            String headerStr = readSingleHttpHeader(in);
            String firstLine = headerStr.contains("\r\n") ? headerStr.substring(0, headerStr.indexOf("\r\n")).trim() : headerStr.trim();
            if (firstLine.startsWith("HTTP/1.0")) {
                lastHttpVer = "HTTP/1.0";
            } else if (firstLine.startsWith("HTTP/1.1")) {
                lastHttpVer = "HTTP/1.1";
            }
            String reqMethod = fp.getMethodForRequest(r);
            String responseLayer = (r < expectedRequests - 1 || "CONNECT".equalsIgnoreCase(reqMethod)) ? "PROXY_OR_STAGE_" + (r + 1) : "ORIGIN";

            int statusCode = parseHttpStatusCode(firstLine);
            if (shouldLogVerbose) {
                VortexLogManager.log("HTTP", "Server response [" + (r + 1) + "/" + expectedRequests + "] " + statusCode);
            }

            // 1xx Informational responses (100 Continue, 102 Processing, 103 Early Hints, 104..199):
            // Consume headers only and continue reading the actual response for the same request slot.
            if (statusCode >= 100 && statusCode < 200 && statusCode != 101) {
                r--;
                continue;
            }

            String lowerHeader = headerStr.toLowerCase(Locale.ROOT);
            if (statusCode == 101) {
                if (useRfc6455Framing || strictWebSocketHandshake) {
                    if (r != expectedRequests - 1 || !"GET".equals(reqMethod)
                            || !firstLine.startsWith("HTTP/1.1 ")) {
                        throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Unexpected WebSocket upgrade", 101, 0L);
                    }
                    validateWebSocketUpgrade(headerStr, fp.expectedWsAccept);
                } else {
                    String accept = extractHeaderValue(headerStr, "Sec-WebSocket-Accept");
                    if (accept != null && (accept.length() != 28 || !accept.endsWith("=")
                            || (fp.expectedWsAccept != null && !fp.expectedWsAccept.equals(accept)))) {
                        throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Invalid WebSocket accept header", 101, 0L);
                    }
                }
                if (!useRfc6455Framing) {
                    inspectBufferedPostHandshakeStreamForContamination(in, 101);
                }
                lastWsVerifyStatus = useRfc6455Framing ? "RFC6455_VERIFIED" : "RAW_101_UPGRADE";
                return new HandshakeResult(useRfc6455Framing, 101, lastHttpVer, responseLayer, lastWsVerifyStatus, 1, headerStr);
            }
            boolean isLastRequest = r == expectedRequests - 1;
            boolean rejectedWebSocket = useRfc6455Framing && (isLastRequest || statusCode >= 300);
            // Consume any body attached to a non-101 response unless the request was HEAD or CONNECT,
            // or status is 204/205/304, or it is a bodyless "200 Connection established" response.
            long contentLength = 0;
            boolean isChunked = isChunkedTransferEncoding(headerStr);
            boolean isHeadOrConnect = "HEAD".equalsIgnoreCase(reqMethod) || "CONNECT".equalsIgnoreCase(reqMethod);
            boolean isBodylessStatus = (statusCode == 204 || statusCode == 205 || statusCode == 304);
            if (!rejectedWebSocket && !isHeadOrConnect && !isBodylessStatus && !lowerHeader.contains("connection established")) {
                contentLength = parseContentLength(headerStr);
                if (contentLength > 0 && contentLength <= 1048576) {
                    discardBytes(in, contentLength);
                } else if (isChunked) {
                    consumeChunkedBody(in);
                }
            }

            if (!isLastRequest && (!useRfc6455Framing || statusCode / 100 == 2)) {
                // A WebSocket handshake must receive its own final 101. A previous response
                // cannot establish a raw tunnel or authorize a rejected WebSocket request.
                if (!useRfc6455Framing && statusCode == 200 && contentLength == 0 && !isChunked && !"HEAD".equalsIgnoreCase(reqMethod)) {
                    if (!waitForNextHttpHeader(remoteSocket, in, 350)) {
                        inspectBufferedPostHandshakeStreamForContamination(in, 200);
                        lastWsVerifyStatus = "TUNNEL_200_EARLY";
                        return new HandshakeResult(false, 200, lastHttpVer, responseLayer, lastWsVerifyStatus, 1, headerStr);
                    }
                }
                continue;
            }

            // 407 Proxy Authentication Required on the final response is fatal and non-retryable
            if (statusCode == 407) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED, "Proxy authentication required (407): " + firstLine, 407, 0L);
            }

            // Only allow an extra queued response when the current response is 200..203 (e.g. proxy 200 + server 101/200).
            // Never allow a terminal 3xx/4xx/5xx error on a single request to be ignored in favor of a trailing 101!
            if (!useRfc6455Framing && (statusCode >= 200 && statusCode <= 203) && hasBufferedNextHttpHeader(in)) {
                expectedRequests++;
                continue;
            }

            // HTTP 200 OK / 200 Connection established (and 201 Created / 202 Accepted / 203 Non-Authoritative on raw TCP tunnels):
            // Accepted for all CONNECT requests (even when Upgrade: websocket headers are present in the CONNECT block),
            // and for TCP/tunnel modes with bodyless 200 responses.
            if (statusCode >= 200 && statusCode <= 203) {
                boolean isConnectMethod = "CONNECT".equalsIgnoreCase(reqMethod) || fp.finalKind == PayloadFinalKind.HTTP_CONNECT;
                if (useRfc6455Framing) {
                    lastWsVerifyStatus = "REJECTED_STATIC_" + statusCode;
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                            "Expected HTTP 101 Switching Protocols for WebSocket, but received " + statusCode + " response (" + firstLine + ")", statusCode, 0L);
                }
                inspectBufferedPostHandshakeStreamForContamination(in, statusCode);
                lastWsVerifyStatus = isConnectMethod ? "CONNECT_200_OK" : "TUNNEL_200_OK";
                return new HandshakeResult(false, 200, lastHttpVer, responseLayer, lastWsVerifyStatus, 1, headerStr);
            }

            // 204 No Content, 205 Reset Content, 206 Partial Content do NOT establish a tunnel
            if (statusCode == 204 || statusCode == 205 || statusCode == 206) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                        "HTTP " + statusCode + " does not establish a tunnel (" + firstLine + ")", statusCode, 0L);
            }

            // 3xx Redirects (300, 301, 302, 303, 304, 305, 307, 308) must NOT be auto-followed
            if (statusCode >= 300 && statusCode < 400) {
                String location = extractHeaderValue(headerStr, "Location");
                throw new TunnelException(ErrorCode.HTTP_REDIRECT_UNSUPPORTED,
                        "HTTP redirect (" + statusCode + ") not followed"
                                + (location != null ? " -> " + location : "") + ": " + firstLine, statusCode, 0L);
            }

            // 429 Too Many Requests: respect Retry-After header
            if (statusCode == 429) {
                long retryAfterMs = parseRetryAfterMs(headerStr);
                throw new TunnelException(ErrorCode.RATE_LIMITED,
                        "HTTP 429 Too Many Requests (Retry-After=" + (retryAfterMs / 1000L) + "s): " + firstLine, 429, retryAfterMs);
            }

            // 401 Unauthorized
            if (statusCode == 401) {
                throw new TunnelException(ErrorCode.PROXY_AUTH_REQUIRED,
                        "HTTP authentication required (401): " + firstLine, 401, 0L);
            }

            // 403 Forbidden
            if (statusCode == 403) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                        "HTTP access denied (403): " + firstLine, 403, 0L);
            }

            // 5xx Server Errors (500..599)
            if (statusCode >= 500 && statusCode < 600) {
                long retryAfterMs = parseRetryAfterMs(headerStr);
                throw new TunnelException(ErrorCode.SERVER_ERROR,
                        "Upstream server error (" + statusCode + "): " + firstLine, statusCode, retryAfterMs);
            }

            // Other 4xx client errors (400..417, etc.)
            if (statusCode >= 400 && statusCode < 500) {
                if (fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE || fp.finalKind == PayloadFinalKind.HTTP_UPGRADE) {
                    throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                            "WebSocket/HTTP upgrade rejected (" + statusCode + "): " + firstLine, statusCode, 0L);
                }
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                        "HTTP handshake rejected (" + statusCode + "): " + firstLine, statusCode, 0L);
            }

            if (fp.finalKind == PayloadFinalKind.WEBSOCKET_UPGRADE || fp.finalKind == PayloadFinalKind.HTTP_UPGRADE) {
                throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED,
                        "Expected HTTP 101 Switching Protocols or 200 OK, but received " + statusCode + " (" + firstLine + ")", statusCode, 0L);
            }
            throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED,
                    "Unexpected final HTTP status: " + firstLine, statusCode, 0L);
        }

        throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Incomplete HTTP handshake");
    }

    public static final int MAX_STAGE_BODY_DRAIN_BYTES = 65_536;

    public static boolean isChunkedTransferEncoding(String headers) {
        if (headers == null || headers.isEmpty()) return false;
        String te = extractHeaderValue(headers, "Transfer-Encoding");
        return te != null && te.toLowerCase(Locale.ROOT).contains("chunked");
    }

    public static boolean isConnectionCloseHeader(String headers) {
        if (headers == null || headers.isEmpty()) return false;
        String conn = extractHeaderValue(headers, "Connection");
        return conn != null && conn.toLowerCase(Locale.ROOT).contains("close");
    }

    /**
     * Pre-Flight Protocol & Challenge Contamination Detector:
     * Identifies leaked Cloudflare JavaScript Detections (JSD) challenge scripts
     * (`window.__CF$cv$params`, `/cdn-cgi/challenge-platform/scripts/jsd/main.js`, `(function(){function c(){`),
     * raw HTML error pages (`<!DOCTYPE html`, `<html`, `<script`, `<head`), or ANY raw HTTP 3xx/4xx/5xx error response
     * (`HTTP/1.x 300..599`) leaking after tunnel establishment so they are never passed into JSch (SSH) or Xray.
     */
    public static boolean isContaminatedChallengeOrHtmlPayload(byte[] data, int off, int len) {
        if (data == null || len <= 0 || off < 0 || off + len > data.length) {
            return false;
        }
        int inspectLen = Math.min(len, 1024);
        String snippet = new String(data, off, inspectLen, StandardCharsets.ISO_8859_1)
                .trim()
                .toLowerCase(Locale.ROOT);
        if (snippet.isEmpty()) {
            return false;
        }
        if (snippet.startsWith("ssh-2.0-") || snippet.startsWith("ssh-1.99-")) {
            return false;
        }
        if (snippet.contains("window.__cf$cv$params")
                || snippet.contains("/cdn-cgi/challenge-platform/")
                || snippet.contains("cf-chl-bypass")
                || snippet.startsWith("(function(){function c(){")
                || snippet.startsWith("<!doctype html")
                || snippet.startsWith("<html")
                || snippet.startsWith("<head")
                || snippet.startsWith("<script")
                || snippet.startsWith("<body")
                || snippet.startsWith("<iframe")
                || snippet.startsWith("<title")) {
            return true;
        }
        // Detect any raw HTTP/1.0 or HTTP/1.1 3xx/4xx/5xx response status line (300..599) leaking into the tunnel stream
        if (snippet.length() >= 12
                && (snippet.startsWith("http/1.1 ") || snippet.startsWith("http/1.0 "))) {
            char c0 = snippet.charAt(9);
            char c1 = snippet.charAt(10);
            char c2 = snippet.charAt(11);
            if ((c0 >= '3' && c0 <= '5') && (c1 >= '0' && c1 <= '9') && (c2 >= '0' && c2 <= '9')) {
                return true;
            }
        }
        return false;
    }

    private void inspectBufferedPostHandshakeStreamForContamination(PushbackInputStream in, int statusCode) throws IOException {
        int avail = 0;
        try {
            avail = in.available();
        } catch (IOException ignored) {
        }
        if (avail <= 0) {
            return;
        }
        int peekLen = Math.min(avail, 512);
        byte[] peek = new byte[peekLen];
        int r = in.read(peek, 0, peekLen);
        if (r <= 0) {
            return;
        }
        if (isContaminatedChallengeOrHtmlPayload(peek, 0, r)) {
            throw new TunnelException(
                    ErrorCode.WS_UPGRADE_REJECTED,
                    "Blocked contaminated Cloudflare/HTML challenge stream after HTTP " + statusCode,
                    statusCode,
                    0L
            );
        }
        in.unread(peek, 0, r);
    }

    public static long parseRetryAfterMs(String headers) {
        if (headers == null || headers.isEmpty()) return 0L;
        String val = extractHeaderValue(headers, "Retry-After");
        if (val == null || val.isEmpty()) return 0L;
        try {
            long seconds = Long.parseLong(val.trim());
            return Math.max(0L, Math.min(300_000L, seconds * 1000L));
        } catch (NumberFormatException ignored) {
            return 5_000L;
        }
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
        byte[] peek = new byte[12];
        int readCount = 0;
        try {
            socket.setSoTimeout(waitTimeoutMs);
            while (readCount < 12) {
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
        if (readCount < 12) {
            return false;
        }
        return isValidHttpStatusLinePrefix(peek, 0, readCount);
    }

    private static boolean isValidHttpStatusLinePrefix(byte[] buf, int off, int len) {
        if (buf == null || len < 12 || off < 0 || off + 12 > buf.length) {
            return false;
        }
        if ((buf[off] != 'H' && buf[off] != 'h')
                || (buf[off + 1] != 'T' && buf[off + 1] != 't')
                || (buf[off + 2] != 'T' && buf[off + 2] != 't')
                || (buf[off + 3] != 'P' && buf[off + 3] != 'p')
                || buf[off + 4] != '/'
                || buf[off + 5] != '1'
                || buf[off + 6] != '.'
                || (buf[off + 7] != '0' && buf[off + 7] != '1')
                || buf[off + 8] != ' ') {
            return false;
        }
        int d0 = buf[off + 9] & 0xFF;
        int d1 = buf[off + 10] & 0xFF;
        int d2 = buf[off + 11] & 0xFF;
        return (d0 >= '1' && d0 <= '9') && (d1 >= '0' && d1 <= '9') && (d2 >= '0' && d2 <= '9');
    }

    /**
     * Scans forward in the PushbackInputStream until a genuine "HTTP/1.x NNN" status line is encountered,
     * then pushes it back so readSingleHttpHeader can read the next HTTP response cleanly even if an intermediate
     * 403/409 response had uncounted HTML/JS challenge body bytes (such as Cloudflare JSD scripts).
     */
    private static int readPushbackChunkWithoutBlockingOverrun(PushbackInputStream pIn, byte[] chunk) throws IOException {
        int avail = 0;
        try {
            avail = pIn.available();
        } catch (IOException ignored) {
        }
        if (avail > 0) {
            return pIn.read(chunk, 0, Math.min(chunk.length, avail));
        }
        int first = pIn.read();
        if (first == -1) {
            return -1;
        }
        chunk[0] = (byte) first;
        int moreAvail = 0;
        try {
            moreAvail = pIn.available();
        } catch (IOException ignored) {
        }
        if (moreAvail > 0 && chunk.length > 1) {
            int r = pIn.read(chunk, 1, Math.min(chunk.length - 1, moreAvail));
            if (r > 0) {
                return 1 + r;
            }
        }
        return 1;
    }

    private void skipUntilNextHttpHeader(PushbackInputStream in) throws IOException {
        ByteArrayOutputStream window = new ByteArrayOutputStream(1024);
        byte[] chunk = new byte[2048];
        while (window.size() < MAX_STAGE_BODY_DRAIN_BYTES) {
            int r = readPushbackChunkWithoutBlockingOverrun(in, chunk);
            if (r == -1) {
                return;
            }
            window.write(chunk, 0, r);
            byte[] acc = window.toByteArray();
            int limit = acc.length - 12;
            for (int i = 0; i <= limit; i++) {
                if (isValidHttpStatusLinePrefix(acc, i, acc.length - i)) {
                    int remainingFromHeader = acc.length - i;
                    in.unread(acc, i, remainingFromHeader);
                    return;
                }
            }
        }
    }

    /**
     * Checks without blocking if another "HTTP/1.x NNN" response is already buffered in the stream
     * (either immediately at byte 0 or following an uncounted intermediate stage body).
     */
    private boolean hasBufferedNextHttpHeader(PushbackInputStream in) throws IOException {
        int avail = in.available();
        if (avail < 12) {
            return false;
        }
        int inspectLen = Math.min(avail, MAX_STAGE_BODY_DRAIN_BYTES);
        byte[] peek = new byte[inspectLen];
        int n = in.read(peek, 0, inspectLen);
        if (n <= 0) {
            return false;
        }
        if (n >= 12) {
            int limit = n - 12;
            for (int i = 0; i <= limit; i++) {
                if (isValidHttpStatusLinePrefix(peek, i, n - i)) {
                    in.unread(peek, i, n - i);
                    return true;
                }
            }
        }
        in.unread(peek, 0, n);
        return false;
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

    static String readSingleHttpHeader(InputStream in) throws IOException {
        if (in instanceof PushbackInputStream) {
            PushbackInputStream pIn = (PushbackInputStream) in;
            ByteArrayOutputStream headerBuf = new ByteArrayOutputStream(512);
            byte[] chunk = new byte[4096];
            int matched = 0;
            boolean foundEnd = false;
            while (!foundEnd) {
                int r = readPushbackChunkWithoutBlockingOverrun(pIn, chunk);
                if (r == -1) {
                    break;
                }
                int consumeLen = r;
                for (int i = 0; i < r; i++) {
                    int b = chunk[i] & 0xFF;
                    if ((matched == 0 || matched == 2) && b == '\r') {
                        matched++;
                    } else if ((matched == 1 || matched == 3) && b == '\n') {
                        matched++;
                        if (matched == 4) {
                            consumeLen = i + 1;
                            foundEnd = true;
                            break;
                        }
                    } else if (b == '\r') {
                        matched = 1;
                    } else {
                        matched = 0;
                    }
                }
                headerBuf.write(chunk, 0, consumeLen);
                if (consumeLen < r) {
                    pIn.unread(chunk, consumeLen, r - consumeLen);
                }
                if (headerBuf.size() > MAX_HTTP_HEADER_BYTES) {
                    throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "HTTP response header exceeded maximum allowed size (64KB)");
                }
            }
            if (headerBuf.size() == 0 && !foundEnd) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Remote server closed connection (EOF) before HTTP handshake response");
            }
            if (!foundEnd) {
                throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Truncated HTTP response header (EOF before CRLFCRLF)");
            }
            return headerBuf.toString(StandardCharsets.ISO_8859_1.name());
        }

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
                // Consume RFC 9112 §7.1 optional trailer fields until the terminating empty CRLF line
                while (true) {
                    String trailer = readAsciiLineCrlf(in);
                    if (trailer.isEmpty()) {
                        break;
                    }
                }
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
            boolean isWebSocketFramed, int openVpnStatus) throws InterruptedException {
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
                pipeBidirectional(clientSocket, remoteSocket, remoteIn, remoteOut, effectiveIdleMs, openVpnStatus);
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
            int effectiveIdleMs, int openVpnStatus) throws InterruptedException {
        final long streamStartMs = System.currentTimeMillis();
        final AtomicLong streamLastActivityMs = new AtomicLong(streamStartMs);
        final AtomicLong firstUplinkTimeMs = new AtomicLong(0L);
        final AtomicLong streamUplinkBytes = new AtomicLong(0L);
        final AtomicLong streamDownlinkBytes = new AtomicLong(0L);
        final AtomicBoolean streamKeyExchangeRecorded = new AtomicBoolean(false);
        final AtomicBoolean clientEofReached = new AtomicBoolean(false);
        final AtomicBoolean remoteEofReached = new AtomicBoolean(false);
        final int allowedRenewals = this.maxIdleRenewals;
        final Object replayLock = new Object();
        final ByteArrayOutputStream initialUplinkCapture = new ByteArrayOutputStream(2048);
        final java.util.concurrent.atomic.AtomicReference<Socket> activeRemoteSocketRef =
                new java.util.concurrent.atomic.AtomicReference<>(remoteSocket);
        final java.util.concurrent.atomic.AtomicReference<OutputStream> activeRemoteOutRef =
                new java.util.concurrent.atomic.AtomicReference<>(remoteOut);

        Thread t1 = new Thread(() -> {
            byte[] buffer = acquireRelayBuffer();
            int idleRenewals = 0;
            try {
                InputStream in = clientSocket.getInputStream();
                while (isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteEofReached.get()) {
                    Socket curRemoteSock = activeRemoteSocketRef.get();
                    if (curRemoteSock == null || curRemoteSock.isClosed()) {
                        if (streamDownlinkBytes.get() == 0L && !remoteEofReached.get()) {
                            Thread.sleep(15);
                            continue;
                        }
                        break;
                    }
                    int n;
                    try {
                        n = HevSocks5Pipeline.readCoalescedBurst(in, buffer);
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
                        if (idleRenewals < allowedRenewals && !clientSocket.isInputShutdown() && !curRemoteSock.isOutputShutdown()) {
                            idleRenewals++;
                            configureTcpKeepAlive(curRemoteSock);
                            continue;
                        }
                        break;
                    }
                    if (n == -1) {
                        break;
                    }
                    idleRenewals = 0;
                    long now = System.currentTimeMillis();
                    firstUplinkTimeMs.compareAndSet(0L, now);
                    streamLastActivityMs.set(now);
                    lastRelayActivityTimeMs.set(now);
                    streamUplinkBytes.addAndGet(n);
                    totalBytesUplink.addAndGet(n);
                    if (dedicatedStream() || streamDownlinkBytes.get() > 0L) {
                        // Lock-free fast path once bidirectional stream is established (zero replayLock or ioctl contention)
                        OutputStream curOut = activeRemoteOutRef.get();
                        if (curOut != null) {
                            curOut.write(buffer, 0, n);
                        }
                    } else {
                        synchronized (replayLock) {
                            if (streamDownlinkBytes.get() == 0L
                                    && initialUplinkCapture.size() + n <= MAX_ZERO_DROP_REPLAY_BYTES) {
                                initialUplinkCapture.write(buffer, 0, n);
                            }
                            OutputStream curOut = activeRemoteOutRef.get();
                            if (curOut != null) {
                                curOut.write(buffer, 0, n);
                                curOut.flush();
                            }
                        }
                    }
                }
                synchronized (replayLock) {
                    OutputStream curOut = activeRemoteOutRef.get();
                    if (curOut != null) {
                        try {
                            curOut.flush();
                        } catch (IOException ignored) {
                        }
                    }
                }
                clientEofReached.set(true);
                Socket curRemoteSock = activeRemoteSocketRef.get();
                shutdownOutputQuietly(curRemoteSock);
                // Give remoteSocket up to 5s to finish sending any remaining response bytes after client EOF,
                // preventing half-open CDN sockets from hanging indefinitely.
                try {
                    if (curRemoteSock != null) {
                        curRemoteSock.setSoTimeout(5_000);
                    }
                } catch (Exception ignored) {
                }
            } catch (Exception ignored) {
                if (streamDownlinkBytes.get() > 0L || remoteEofReached.get()) {
                    clientEofReached.set(true);
                    closeQuietly(activeRemoteSocketRef.get());
                }
            } finally {
                releaseRelayBuffer(buffer);
            }
        }, "Pipe-ClientToRemote");
        t1.setDaemon(true);
        t1.start();

        // Run RemoteToClient directly on the current worker thread to halve thread count per stream
        byte[] buffer = acquireRelayBuffer();
        int idleRenewals = 0;
        int zeroDropReplayAttempts = 0;
        PushbackInputStream currentRemoteIn = remoteIn;
        List<WarmUpstreamConnection> failoverConnections = new ArrayList<>(2);
        try {
            OutputStream out = clientSocket.getOutputStream();
            while (isRunning && !reconnectingPaused.get() && !clientSocket.isClosed()) {
                Socket curRemoteSock = activeRemoteSocketRef.get();
                if (curRemoteSock == null || curRemoteSock.isClosed()) {
                    break;
                }
                int n;
                try {
                    if (openVpnStatus > 0) {
                        n = OpenVpnHandoff.readFirst(currentRemoteIn, curRemoteSock, buffer,
                                openVpnStatus, httpHandshakeTimeoutMs);
                        openVpnStatus = 0;
                    } else {
                        n = HevSocks5Pipeline.readCoalescedBurst(currentRemoteIn, buffer);
                    }
                } catch (OpenVpnHandoff.Failure rejected) {
                    rejectOpenVpnHandoff(rejected);
                    remoteEofReached.set(true);
                    closeQuietly(clientSocket);
                    closeQuietly(curRemoteSock);
                    break;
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
                    if (idleRenewals < allowedRenewals && !curRemoteSock.isInputShutdown() && !clientSocket.isOutputShutdown()) {
                        idleRenewals++;
                        configureTcpKeepAlive(curRemoteSock);
                        continue;
                    }
                    break;
                } catch (IOException readErr) {
                    n = -1;
                }

                // Pre-Flight Protocol & Challenge Contamination Gate on first downlink packet:
                // If the remote proxy leaked a Cloudflare challenge script (e.g. window.__CF$cv$params,
                // /cdn-cgi/challenge-platform/scripts/jsd/main.js, <!DOCTYPE html) instead of genuine protocol bytes,
                // intercept it BEFORE writing to clientSocket (SSH / Xray) and trigger instant Zero-Drop failover!
                boolean contaminatedFirstChunk = (!dedicatedStream() && n > 0 && streamDownlinkBytes.get() == 0L
                        && isContaminatedChallengeOrHtmlPayload(buffer, 0, n));
                if (n == -1 || contaminatedFirstChunk) {
                    if (!dedicatedStream() && streamDownlinkBytes.get() == 0L
                            && zeroDropReplayAttempts < 2
                            && isRunning
                            && !reconnectingPaused.get()
                            && !clientSocket.isClosed()) {
                        byte[] replayPayload;
                        synchronized (replayLock) {
                            replayPayload = initialUplinkCapture.toByteArray();
                        }
                        if (replayPayload.length == 0 && !contaminatedFirstChunk && !clientEofReached.get()) {
                            // Wait up to 40ms in case t1 is just reading the first burst from clientSocket
                            Thread.sleep(40);
                            synchronized (replayLock) {
                                replayPayload = initialUplinkCapture.toByteArray();
                            }
                        }
                        if (replayPayload.length > 0 || contaminatedFirstChunk) {
                            zeroDropReplayAttempts++;
                            try {
                                WarmUpstreamConnection replacement = dialSingleUpstreamConnection(false);
                                if (replacement != null && replacement.relaySocket != null) {
                                    failoverConnections.add(replacement);
                                    replacement.relaySocket.setSoTimeout(effectiveIdleMs);
                                    synchronized (replayLock) {
                                        byte[] latestPayload = initialUplinkCapture.toByteArray();
                                        if (latestPayload.length > 0) {
                                            replacement.relayOut.write(latestPayload);
                                            replacement.relayOut.flush();
                                        }
                                        Socket oldSock = activeRemoteSocketRef.getAndSet(replacement.relaySocket);
                                        activeRemoteOutRef.set(replacement.relayOut);
                                        currentRemoteIn = replacement.relayIn;
                                        closeQuietly(oldSock);
                                    }
                                    zeroDropReplayCount.incrementAndGet();
                                    streamLastActivityMs.set(System.currentTimeMillis());
                                    continue;
                                }
                            } catch (Exception ignoredReplayErr) {
                            }
                        }
                    }
                    break;
                }
                idleRenewals = 0;
                long now = System.currentTimeMillis();
                streamLastActivityMs.set(now);
                lastRelayActivityTimeMs.set(now);
                lastDownlinkActivityTimeMs.set(now);
                long downTotal = streamDownlinkBytes.addAndGet(n);
                long upTotal = streamUplinkBytes.get();
                if (downTotal == n && "openvpn".equalsIgnoreCase(transportNetwork)) {
                    openVpnUnexpectedReply = OpenVpnPayload.unexpectedProtocol(buffer, n);
                }
                totalBytesDownlink.addAndGet(n);
                consecutiveFailures.set(0);
                if (!streamKeyExchangeRecorded.get()
                        && upTotal >= MIN_KEY_EXCHANGE_UPLINK_BYTES
                        && downTotal >= MIN_KEY_EXCHANGE_DOWNLINK_BYTES
                        && streamKeyExchangeRecorded.compareAndSet(false, true)) {
                    long baseMs = firstUplinkTimeMs.get() > 0L ? firstUplinkTimeMs.get() : streamStartMs;
                    lastKeyExchangeLatencyMs.set(Math.max(0L, now - baseMs));
                    // Transport traffic is not proof of inner authentication.
                    stalledKeyExchangeCount.set(0);
                }
                out.write(buffer, 0, n);
            }
            out.flush();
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
            remoteEofReached.set(true);
            releaseRelayBuffer(buffer);
        }

        t1.join(2_500);
        closeQuietly(clientSocket);
        closeQuietly(remoteSocket);
        closeQuietly(activeRemoteSocketRef.get());
        for (WarmUpstreamConnection fc : failoverConnections) {
            closeWarmConnection(fc);
        }

        long finalUp = streamUplinkBytes.get();
        long finalDown = streamDownlinkBytes.get();
        if (finalUp > 0L && finalDown < MIN_KEY_EXCHANGE_DOWNLINK_BYTES) {
            stalledKeyExchangeCount.incrementAndGet();
        }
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
        final long streamStartMs = System.currentTimeMillis();
        final AtomicBoolean streamAlive = new AtomicBoolean(true);
        final AtomicBoolean clientEofReached = new AtomicBoolean(false);
        final AtomicLong streamLastActivityMs = new AtomicLong(streamStartMs);
        final AtomicLong firstUplinkTimeMs = new AtomicLong(0L);
        final AtomicLong streamUplinkBytes = new AtomicLong(0L);
        final AtomicLong streamDownlinkBytes = new AtomicLong(0L);
        final AtomicBoolean streamKeyExchangeRecorded = new AtomicBoolean(false);
        final int allowedRenewals = this.maxIdleRenewals;

        Thread wsKeepAlive = new Thread(() -> {
            byte[] maskKey = new byte[4];
            byte[] pingPayload = new byte[]{'k', 'a'};
            while (streamAlive.get() && isRunning && !remoteSocket.isClosed()) {
                try {
                    long baseInterval = wsKeepAliveIntervalMs;
                    long idleForMs = System.currentTimeMillis() - streamLastActivityMs.get();
                    long sleepMs = (idleForMs > baseInterval * 2)
                            ? Math.max(WS_ADAPTIVE_MIN_KEEPALIVE_MS, baseInterval / 2)
                            : baseInterval;
                    Thread.sleep(sleepMs);
                    if (!streamAlive.get() || !isRunning || remoteSocket.isClosed()) {
                        break;
                    }
                    idleForMs = System.currentTimeMillis() - streamLastActivityMs.get();
                    if (idleForMs < sleepMs - 1_000L) {
                        // Data was exchanged recently; skip redundant Ping frame to save CPU/battery
                        unansweredWsPings.set(0);
                        continue;
                    }
                    if (unansweredWsPings.incrementAndGet() > 3) {
                        // Half-open WebSocket connection detected (3 consecutive unanswered Pings while idle)
                        closeQuietly(remoteSocket);
                        break;
                    }
                    secureRandom.nextBytes(maskKey);
                    byte[] pingFrame = buildMaskedWebSocketFrame((byte) 0x89, pingPayload, 0, pingPayload.length, maskKey);
                    lastPingSentTimeMs.set(System.currentTimeMillis());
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
            byte[] headerScratch = new byte[14];
            int idleRenewals = 0;
            try {
                InputStream clientIn = clientSocket.getInputStream();
                while (streamAlive.get() && isRunning && !reconnectingPaused.get() && !clientSocket.isClosed() && !remoteSocket.isClosed()) {
                    int n;
                    try {
                        n = HevSocks5Pipeline.readCoalescedBurst(clientIn, buffer);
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
                    firstUplinkTimeMs.compareAndSet(0L, now);
                    streamLastActivityMs.set(now);
                    lastRelayActivityTimeMs.set(now);
                    streamUplinkBytes.addAndGet(n);
                    totalBytesUplink.addAndGet(n);
                    secureRandom.nextBytes(maskKey);
                    HevSocks5Pipeline.writeMaskedWebSocketFrameDirect(
                            remoteOut, remoteWriteLock, (byte) 0x82, buffer, 0, n, maskKey, headerScratch);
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
                            HevSocks5Pipeline.maskInPlaceFast(chunkBuf, 0, r, maskKey, (int) (maskOffset & 3));
                            maskOffset += r;
                        }
                        clientOut.write(chunkBuf, 0, r);
                        long downTotal = streamDownlinkBytes.addAndGet(r);
                        long upTotal = streamUplinkBytes.get();
                        if (downTotal == r && "openvpn".equalsIgnoreCase(transportNetwork)) {
                            openVpnUnexpectedReply = OpenVpnPayload.unexpectedProtocol(chunkBuf, r);
                        }
                        totalBytesDownlink.addAndGet(r);
                        if (!streamKeyExchangeRecorded.get()
                                && upTotal >= MIN_KEY_EXCHANGE_UPLINK_BYTES
                                && downTotal >= MIN_KEY_EXCHANGE_DOWNLINK_BYTES
                                && streamKeyExchangeRecorded.compareAndSet(false, true)) {
                            long baseMs = firstUplinkTimeMs.get() > 0L ? firstUplinkTimeMs.get() : streamStartMs;
                            lastKeyExchangeLatencyMs.set(Math.max(0L, System.currentTimeMillis() - baseMs));
                            // Transport traffic is not proof of inner authentication.
                            stalledKeyExchangeCount.set(0);
                        }
                        remaining -= r;
                    }
                    lastDownlinkActivityTimeMs.set(System.currentTimeMillis());
                    if (in.available() <= 0) {
                        clientOut.flush();
                    }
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
                        unansweredWsPings.set(0);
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

        long finalUp = streamUplinkBytes.get();
        long finalDown = streamDownlinkBytes.get();
        if (finalUp > 0L && finalDown < MIN_KEY_EXCHANGE_DOWNLINK_BYTES) {
            stalledKeyExchangeCount.incrementAndGet();
        }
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
            info.explicitHttp = true;
            info.https = lower.startsWith("https://");
            raw = raw.substring(raw.indexOf("://") + 3);
        }

        int defaultPort = info.isSocks5 ? 1080 : info.https ? 443 : 80;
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
                    info.port = defaultPort;
                }
            } else {
                String[] parts = hostPortStr.split(":", 2);
                info.host = parts[0].trim();
                info.port = (parts.length > 1) ? Integer.parseInt(parts[1].trim()) : defaultPort;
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

    private static void validateFragmentSettings(VortexTunnelSettings settings) throws TunnelException {
        if (!validRange(settings.fragmentLength, 1, 16384)
                || !validRange(settings.fragmentInterval, 0, 5000)
                || !validFragmentPackets(settings.fragmentPackets)) {
            throw new TunnelException(ErrorCode.PAYLOAD_INVALID, "Invalid fragmentation range");
        }
    }

    public static boolean validFragmentPackets(String value) {
        String packets = value == null ? "" : value.trim();
        return packets.isEmpty() || "tlshello".equalsIgnoreCase(packets)
                || validRange(packets, 1, Integer.MAX_VALUE);
    }

    public static boolean validRange(String text, int min, int max) {
        int lo = parseRangeMin(text, -1), hi = parseRangeMax(text, -1);
        return lo >= min && hi >= lo && hi <= max;
    }

    private static int rangePart(String text, int fallback, boolean upper) {
        if (text == null) return fallback;
        Matcher range = RANGE.matcher(text.trim());
        if (!range.matches()) return fallback;
        try {
            return Integer.parseInt(range.group(upper && range.group(2) != null ? 2 : 1));
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    public static int parseRangeMin(String rangeStr, int defaultVal) {
        return rangePart(rangeStr, defaultVal, false);
    }

    public static int parseRangeMax(String rangeStr, int defaultVal) {
        return rangePart(rangeStr, defaultVal, true);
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
