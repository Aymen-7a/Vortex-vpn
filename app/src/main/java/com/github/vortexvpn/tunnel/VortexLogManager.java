package com.github.vortexvpn.tunnel;

import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

public class VortexLogManager {

    private static final String TAG = "VortexLog";
    private static final int MAX_LINES = 300;
    private static final long DEDUP_WINDOW_MS = 2500L;
    private static final long UI_UPDATE_THROTTLE_MS = 200L;

    public enum ErrorCode {
        DNS_RESOLUTION_FAILED(true),
        PROXY_AUTH_REQUIRED(false),
        PROXY_CONNECT_REJECTED(true),
        PROXY_RESPONSE_MISMATCH(false),
        HTTP_TUNNEL_FORBIDDEN(false),
        TLS_HANDSHAKE_FAILED(true),
        CERTIFICATE_VERIFY_FAILED(false),
        HOSTNAME_MISMATCH(false),
        WS_UPGRADE_REJECTED(true),
        HTTP_REDIRECT_UNSUPPORTED(false),
        RATE_LIMITED(true),
        SERVER_ERROR(true),
        PROTOCOL_AUTH_FAILED(false),
        OPENVPN_LOCAL_CREDENTIALS_UNAVAILABLE(false),
        OPENVPN_TLS_VERIFICATION_FAILED(false),
        SSH_HOST_KEY_MISMATCH(false),
        SSH_AUTH_CANCELLED(false),
        SSH_HANDSHAKE_FAILED(true),
        TCP_CONNECT_FAILED(true),
        PROFILE_INVALID(false),
        CORE_START_FAILED(true),
        TUNNEL_VERIFICATION_FAILED(true),
        PROTECTED_PROFILE_EXPIRED(false),
        PROTECTED_PROFILE_UNAVAILABLE(false),
        KEY_EXCHANGE_FAILED(true),
        PAYLOAD_INVALID(false),
        REMOTE_TIMEOUT(true),
        CORE_EXITED(true),
        NETWORK_CHANGED(true),
        RECONNECT_SCHEDULED(true),
        TUNNEL_DEGRADED(true),
        RESOURCE_EXHAUSTED(true),
        UNSUPPORTED_COMBINATION(false);

        private final boolean retryable;

        ErrorCode(boolean retryable) {
            this.retryable = retryable;
        }

        public boolean isRetryable() {
            return retryable;
        }
    }

    public static class DiagnosticRecord {
        public String connectionId = "-";
        public int attemptId = 1;
        public String protocol = "tcp";
        public String httpVersion = "HTTP/1.1";
        public String alpn = "-";
        public int requestNumber = 0;
        public int responseStatus = 0;
        public String responseLayer = "-";
        public String currentState = "-";
        public long handshakeDurationMs = 0L;
        public String tlsVerificationResult = "-";
        public String wsVerificationResult = "-";
        public String keyExchangeResult = "-";
        public long lastReceivedDataTimeMs = 0L;
        public String reconnectReason = "-";

        public String formatCompact() {
            return "connId=" + (connectionId != null ? connectionId : "-")
                    + " attempt=" + attemptId
                    + " proto=" + (protocol != null ? protocol : "-")
                    + " http=" + (httpVersion != null ? httpVersion : "-")
                    + " alpn=" + (alpn != null ? alpn : "-")
                    + " req=" + requestNumber
                    + " status=" + responseStatus
                    + " layer=" + (responseLayer != null ? responseLayer : "-")
                    + " state=" + (currentState != null ? currentState : "-")
                    + " durMs=" + handshakeDurationMs
                    + " tls=" + (tlsVerificationResult != null ? tlsVerificationResult : "-")
                    + " ws=" + (wsVerificationResult != null ? wsVerificationResult : "-")
                    + " kex=" + (keyExchangeResult != null ? keyExchangeResult : "-")
                    + " lastRx=" + lastReceivedDataTimeMs
                    + " reason=" + (reconnectReason != null ? reconnectReason : "-");
        }
    }

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b");
    private static final Pattern AUTH_HEADER_PATTERN = Pattern.compile(
            "(?i)(Proxy-Authorization|Authorization)\\s*:\\s*(Basic|Bearer|Digest)\\s+[^\\r\\n\\s]+");
    private static final Pattern URL_CREDENTIAL_PATTERN = Pattern.compile(
            "(?i)((?:socks5|http|https|ssh|vless|vmess|trojan|ss|hysteria2?)://[^:\\s/@]+:)([^@\\s]+)(@)");
    private static final Pattern JSON_SECRET_PATTERN = Pattern.compile(
            "(?i)(\"(?:password|id|uuid|privateKey|secretKey|publicKey|shortId|auth|secret|token|customPayload|remoteProxy|sni|pinnedCertSha256|verifyPeerCertByName)\"\\s*:\\s*\")([^\"]*)(\")");
    private static final Pattern CORE_START_CONFIG_PATTERN = Pattern.compile(
            "(?is)\\bstart\\s*\\{.*");
    private static final Pattern PAYLOAD_MARKER_PATTERN = Pattern.compile(
            "(?i)(\\[crlf\\]|\\[split\\]|\\[host\\]|\\[ua\\]|\\[bug\\]|CF-RAY\\s+/|Upgrade:\\s*websocket)");

    private static final List<String> logs = new ArrayList<>();
    private static final CopyOnWriteArraySet<LogListener> listeners = new CopyOnWriteArraySet<>();
    private static final Handler mainHandler = pickMainHandler();
    private static final SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss", Locale.US);
    private static final AtomicBoolean uiNotifyScheduled = new AtomicBoolean(false);

    private static String lastRawKey = "";
    private static long lastLogTimeMs = 0L;
    private static String latestLine = "";
    private static volatile ErrorCode lastErrorCode = null;
    private static volatile String lastErrorMessage = "";
    private static volatile DiagnosticRecord lastDiagnosticRecord = null;
    private static volatile boolean protectedSessionLogging;

    private static Handler pickMainHandler() {
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                return new Handler(mainLooper);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public interface LogListener {
        void onNewLog(String formattedLine, List<String> allLogs);
        void onLogsCleared();
    }

    /** Enable once the process handles a protected profile, including late transport callbacks. */
    public static void setProtectedSessionLogging(boolean enabled) {
        synchronized (logs) {
            if (enabled && !protectedSessionLogging) {
                lastDiagnosticRecord = null;
                lastErrorMessage = "";
            }
            protectedSessionLogging = enabled;
        }
    }

    public static String redactSensitive(String input) {
        if (input == null || input.isEmpty()) return "";
        if (input.contains("\"vortexSealed\"")
                || input.contains("\"vortexSealIv\"")
                || input.contains("\"ciphertextB64\"")
                || input.contains("vortexvpn://import/v1e/")) {
            return "[REDACTED_PROTECTED_PROFILE]";
        }
        if (CORE_START_CONFIG_PATTERN.matcher(input).find()
                || input.contains("\"vortexTunnel\"")
                || input.contains("\"customPayload\"")
                || input.contains("\"vnext\"")) {
            return "[REDACTED_CORE_CONFIG]";
        }
        if (PAYLOAD_MARKER_PATTERN.matcher(input).find()) {
            return "[REDACTED_PAYLOAD]";
        }
        String sanitized = UUID_PATTERN.matcher(input).replaceAll("****-****-****");
        sanitized = AUTH_HEADER_PATTERN.matcher(sanitized).replaceAll("$1: $2 [REDACTED]");
        sanitized = URL_CREDENTIAL_PATTERN.matcher(sanitized).replaceAll("$1[REDACTED]$3");
        sanitized = JSON_SECRET_PATTERN.matcher(sanitized).replaceAll("$1[REDACTED]$3");
        if (sanitized.contains("-----BEGIN") && sanitized.contains("PRIVATE KEY-----")) {
            sanitized = "[REDACTED_PRIVATE_KEY]";
        }
        return sanitized;
    }

    public static void logDiagnostics(DiagnosticRecord record) {
        if (record == null) return;
        synchronized (logs) {
            if (protectedSessionLogging) return;
            lastDiagnosticRecord = record;
        }
        log("Diag", record.formatCompact());
    }

    public static DiagnosticRecord getLastDiagnosticRecord() {
        return lastDiagnosticRecord;
    }

    public static void logError(String stage, ErrorCode code, String detail) {
        synchronized (logs) {
            lastErrorCode = code;
            if (protectedSessionLogging) {
                lastErrorMessage = code.name();
                appendLog("VPN", "[" + code.name() + "]");
                return;
            }
            String safeDetail = redactSensitive(detail);
            lastErrorMessage = code.name() + (safeDetail.isEmpty() ? "" : ": " + safeDetail);
            appendLog(stage, "[" + code.name() + "] " + safeDetail);
        }
    }

    public static ErrorCode getLastErrorCode() {
        return lastErrorCode;
    }

    public static String getLastErrorMessage() {
        return lastErrorMessage;
    }

    public static void clearLastError() {
        lastErrorCode = null;
        lastErrorMessage = "";
    }

    public static void log(String category, String message) {
        if (message == null) return;
        synchronized (logs) {
            if (protectedSessionLogging) {
                // Transport and parser details can contain unstructured secret values.
                appendLog("VPN", "Protected profile details hidden");
            } else {
                appendLog(category, redactSensitive(message));
            }
        }
    }

    private static void appendLog(String category, String safeMessage) {
        long now = System.currentTimeMillis();
        String rawKey = category + "|" + safeMessage;
        String line;

        synchronized (logs) {
            if (rawKey.equals(lastRawKey) && (now - lastLogTimeMs) < DEDUP_WINDOW_MS) {
                return;
            }
            lastRawKey = rawKey;
            lastLogTimeMs = now;

            String timestamp;
            synchronized (sdf) {
                timestamp = sdf.format(new Date(now));
            }
            line = "[" + timestamp + "] [" + category + "] " + safeMessage;
            latestLine = line;
            logs.add(line);
            while (logs.size() > MAX_LINES) {
                logs.remove(0);
            }
        }

        try {
            Log.i(TAG, line);
        } catch (Throwable ignored) {
        }

        if (!listeners.isEmpty() && mainHandler != null && uiNotifyScheduled.compareAndSet(false, true)) {
            mainHandler.postDelayed(() -> {
                uiNotifyScheduled.set(false);
                List<String> snapshot;
                String last;
                synchronized (logs) {
                    snapshot = new ArrayList<>(logs);
                    last = latestLine;
                }
                for (LogListener listener : listeners) {
                    listener.onNewLog(last, snapshot);
                }
            }, UI_UPDATE_THROTTLE_MS);
        }
    }

    public static void clear() {
        synchronized (logs) {
            logs.clear();
            lastRawKey = "";
            lastLogTimeMs = 0L;
            latestLine = "";
            lastErrorCode = null;
            lastErrorMessage = "";
        }
        if (!listeners.isEmpty() && mainHandler != null) {
            mainHandler.post(() -> {
                for (LogListener listener : listeners) {
                    listener.onLogsCleared();
                }
            });
        }
    }

    public static List<String> getLogs() {
        synchronized (logs) {
            return new ArrayList<>(logs);
        }
    }

    public static String getAllLogsAsText() {
        synchronized (logs) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < logs.size(); i++) {
                sb.append(logs.get(i));
                if (i < logs.size() - 1) {
                    sb.append("\n");
                }
            }
            return sb.toString();
        }
    }

    public static void addListener(LogListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public static void removeListener(LogListener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }
}
