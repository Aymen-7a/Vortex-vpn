package com.github.vortexvpn.service.sharing;

import com.github.vortexvpn.BuildConfig;

import android.content.Context;
import android.os.Build;
import android.os.Looper;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.ParsePosition;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Multi-source clean external HTTPS time consensus client.
 * Queries multiple independent global infrastructure endpoints in parallel and computes
 * an outlier-resistant median consensus timestamp with half-RTT compensation.
 */
public final class TrustedNetworkTimeSync {

    public static final long CACHE_TTL_MS = 5 * 60_000L;
    public static final long CONSENSUS_TOLERANCE_MS = 120_000L;
    private static final long MAX_SAMPLE_RTT_MS = 5_000L;
    private static final long CONNECT_TIMEOUT_MS = 2_200L;
    private static final long READ_TIMEOUT_MS = 2_200L;
    private static final long OVERALL_WAIT_MS = 2_600L;
    private static final long MAX_REASONABLE_UTC_MS = 4_102_444_800_000L; // 2100-01-01T00:00:00Z

    public interface TimeSourceFetcher {
        /**
         * Queries an external endpoint and returns the sampled UTC epoch milliseconds
         * (or <= 0L if unavailable/invalid).
         */
        long fetchUtcMillis(SourceSpec source) throws Exception;
    }

    public static final class SourceSpec {
        public final String id;
        public final String url;
        public final boolean parseTraceTimestamp;

        public SourceSpec(String id, String url, boolean parseTraceTimestamp) {
            this.id = id;
            this.url = url;
            this.parseTraceTimestamp = parseTraceTimestamp;
        }
    }

    public static final class ConsensusResult {
        public final long consensusUtcMs;
        public final int agreedSources;
        public final int validResponses;

        public ConsensusResult(long consensusUtcMs, int agreedSources, int validResponses) {
            this.consensusUtcMs = consensusUtcMs;
            this.agreedSources = agreedSources;
            this.validResponses = validResponses;
        }

        public boolean hasMultiSourceConsensus() {
            return consensusUtcMs > 0L && agreedSources >= 2;
        }
    }

    private static final List<SourceSpec> CLEAN_SOURCES = List.of(
            new SourceSpec("google", "https://www.google.com/generate_204", false),
            new SourceSpec("cloudflare", "https://cloudflare.com/cdn-cgi/trace", true),
            new SourceSpec("apple", "https://www.apple.com/library/test/success.html", false),
            new SourceSpec("microsoft", "https://login.microsoftonline.com/", false),
            new SourceSpec("wikipedia", "https://www.wikipedia.org/", false)
    );

    private static final Object SYNC_LOCK = new Object();
    private static final ExecutorService FETCH_EXECUTOR = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "vortex-time-sync");
        t.setDaemon(true);
        return t;
    });

    private static volatile long syncedUtcMs = 0L;
    private static volatile long syncedElapsedRealtimeMs = 0L;
    private static volatile int syncedAgreedSources = 0;
    private static volatile long lastAttemptElapsedMs = -1L;
    private static volatile TimeSourceFetcher testFetcherOverride = null;

    private TrustedNetworkTimeSync() {
    }

    public static List<SourceSpec> getCleanSources() {
        return CLEAN_SOURCES;
    }

    public static boolean hasValidConsensus() {
        return syncedUtcMs > 0L && syncedAgreedSources >= 2;
    }

    /**
     * Returns the projected current UTC timestamp anchored to the latest verified multi-source
     * external consensus via {@link SystemClock#elapsedRealtime()}, or 0L if not synced yet.
     * Non-blocking O(1) read safe on any thread.
     */
    public static long getCurrentConsensusTimeMillis() {
        long baseUtc = syncedUtcMs;
        int agreed = syncedAgreedSources;
        if (baseUtc <= 0L || agreed < 2) {
            return 0L;
        }
        long elapsedDelta = Math.max(0L, getSafeElapsedRealtime() - syncedElapsedRealtimeMs);
        return baseUtc + elapsedDelta;
    }

    /**
     * Triggers an asynchronous non-blocking external time sync if no fresh consensus is cached.
     */
    public static void refreshAsync(Context context, boolean force) {
        if (isUnitTestWithoutMockFetcher()) {
            return;
        }
        if (!force && isCacheFresh()) {
            return;
        }
        Context appCtx = context != null && context.getApplicationContext() != null
                ? context.getApplicationContext() : context;
        FETCH_EXECUTOR.execute(() -> syncBlocking(appCtx, force));
    }

    /**
     * Queries clean external time sources in parallel to update UTC consensus if needed.
     * Never performs network I/O on the Android Main Thread or in unit tests lacking a mock fetcher.
     */
    public static boolean syncBlocking(Context context, boolean force) {
        if (isUnitTestWithoutMockFetcher() || (testFetcherOverride == null && isMainThread())) {
            return hasValidConsensus();
        }
        if (!force && isCacheFresh()) {
            return true;
        }
        synchronized (SYNC_LOCK) {
            if (!force && isCacheFresh()) {
                return true;
            }
            long nowElapsed = getSafeElapsedRealtime();
            if (!force && lastAttemptElapsedMs > 0L && (nowElapsed - lastAttemptElapsedMs) < 15_000L && syncedUtcMs > 0L) {
                return syncedAgreedSources >= 2;
            }
            lastAttemptElapsedMs = nowElapsed;

            TimeSourceFetcher fetcher = testFetcherOverride != null
                    ? testFetcherOverride
                    : TrustedNetworkTimeSync::fetchHttpSource;

            long minReasonableUtc = Math.max(
                    1_700_000_000_000L,
                    VortexNativeBridge.getCompiledBuildTimestampMillis() - 7L * 24L * 3600L * 1000L
            );

            List<Callable<Long>> tasks = new ArrayList<>(CLEAN_SOURCES.size());
            for (SourceSpec spec : CLEAN_SOURCES) {
                tasks.add(() -> {
                    long before = getSafeElapsedRealtime();
                    long rawUtc = fetcher.fetchUtcMillis(spec);
                    long after = getSafeElapsedRealtime();
                    long rtt = Math.max(0L, after - before);
                    if (rtt > MAX_SAMPLE_RTT_MS || rawUtc < minReasonableUtc || rawUtc > MAX_REASONABLE_UTC_MS) {
                        return 0L;
                    }
                    return rawUtc + (rtt / 2L);
                });
            }

            List<Long> validSamples = new ArrayList<>();
            try {
                List<Future<Long>> futures = FETCH_EXECUTOR.invokeAll(tasks, OVERALL_WAIT_MS, TimeUnit.MILLISECONDS);
                for (Future<Long> f : futures) {
                    if (f.isDone() && !f.isCancelled()) {
                        try {
                            long sample = f.get();
                            if (sample >= minReasonableUtc && sample <= MAX_REASONABLE_UTC_MS) {
                                validSamples.add(sample);
                            }
                        } catch (Exception ignored) {
                        }
                    }
                }
            } catch (Exception ignored) {
            }

            ConsensusResult consensus = selectConsensus(validSamples, CONSENSUS_TOLERANCE_MS);
            if (consensus.hasMultiSourceConsensus()) {
                syncedUtcMs = consensus.consensusUtcMs;
                syncedElapsedRealtimeMs = getSafeElapsedRealtime();
                syncedAgreedSources = consensus.agreedSources;
                return true;
            }
            return hasValidConsensus();
        }
    }

    /**
     * Selects the largest cluster of mutually agreeing timestamps (within {@code toleranceMs})
     * and returns its median UTC millisecond timestamp.
     */
    public static ConsensusResult selectConsensus(List<Long> samples, long toleranceMs) {
        if (samples == null || samples.isEmpty()) {
            return new ConsensusResult(0L, 0, 0);
        }
        List<Long> sorted = new ArrayList<>(samples);
        Collections.sort(sorted);

        int n = sorted.size();
        int bestStart = 0;
        int bestCount = 0;

        for (int i = 0; i < n; i++) {
            long base = sorted.get(i);
            int j = i;
            while (j < n && (sorted.get(j) - base) <= toleranceMs) {
                j++;
            }
            int count = j - i;
            if (count > bestCount) {
                bestCount = count;
                bestStart = i;
            }
        }

        if (bestCount <= 0) {
            return new ConsensusResult(0L, 0, n);
        }

        List<Long> cluster = sorted.subList(bestStart, bestStart + bestCount);
        long median;
        if (bestCount % 2 == 1) {
            median = cluster.get(bestCount / 2);
        } else {
            long a = cluster.get((bestCount / 2) - 1);
            long b = cluster.get(bestCount / 2);
            median = a + ((b - a) / 2L);
        }
        return new ConsensusResult(median, bestCount, n);
    }

    private static boolean isCacheFresh() {
        if (syncedUtcMs <= 0L || syncedAgreedSources < 2) {
            return false;
        }
        long ageMs = Math.max(0L, getSafeElapsedRealtime() - syncedElapsedRealtimeMs);
        return ageMs < CACHE_TTL_MS;
    }

    private static long fetchHttpSource(SourceSpec source) throws Exception {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(source.url);
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setConnectTimeout((int) CONNECT_TIMEOUT_MS);
            conn.setReadTimeout((int) READ_TIMEOUT_MS);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("User-Agent", "VortexVPN-TimeSync/1.0");
            conn.setRequestMethod(source.parseTraceTimestamp ? "GET" : "HEAD");

            int code = conn.getResponseCode();
            if (source.parseTraceTimestamp && code >= 200 && code < 400) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        if (line.startsWith("ts=")) {
                            String val = line.substring(3).trim();
                            double sec = Double.parseDouble(val);
                            long ms = Math.round(sec * 1000.0d);
                            if (ms > 0L) {
                                return ms;
                            }
                        }
                    }
                } catch (Exception ignored) {
                }
            }

            long headerDate = conn.getDate();
            if (headerDate > 0L) {
                return headerDate;
            }
            String dateHeaderStr = conn.getHeaderField("Date");
            return parseHttpDateHeader(dateHeaderStr);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    public static long parseHttpDateHeader(String dateStr) {
        if (dateStr == null || dateStr.trim().isEmpty()) {
            return 0L;
        }
        String trimmed = dateStr.trim();
        String[] patterns = new String[]{
                "EEE, dd MMM yyyy HH:mm:ss zzz",
                "EEE, dd-MMM-yy HH:mm:ss zzz",
                "EEE MMM d HH:mm:ss yyyy"
        };
        for (String pattern : patterns) {
            try {
                SimpleDateFormat sdf = new SimpleDateFormat(pattern, Locale.US);
                sdf.setTimeZone(TimeZone.getTimeZone("GMT"));
                Date parsed = sdf.parse(trimmed, new ParsePosition(0));
                if (parsed != null) {
                    return parsed.getTime();
                }
            } catch (Exception ignored) {
            }
        }
        return 0L;
    }

    private static long getSafeElapsedRealtime() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return System.currentTimeMillis();
        }
    }

    private static boolean isMainThread() {
        try {
            Looper mainLooper = Looper.getMainLooper();
            return mainLooper != null && mainLooper.isCurrentThread();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isUnitTestWithoutMockFetcher() {
        if (testFetcherOverride != null) {
            return false;
        }
        try {
            if ("robolectric".equalsIgnoreCase(Build.FINGERPRINT)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    public static void setTimeSourceFetcherForTest(TimeSourceFetcher fetcher) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (SYNC_LOCK) {
            testFetcherOverride = fetcher;
            syncedUtcMs = 0L;
            syncedElapsedRealtimeMs = 0L;
            syncedAgreedSources = 0;
            lastAttemptElapsedMs = -1L;
        }
    }

    public static void setDirectConsensusForTest(long consensusUtcMs, int agreedSources) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (SYNC_LOCK) {
            syncedUtcMs = consensusUtcMs;
            syncedElapsedRealtimeMs = getSafeElapsedRealtime();
            syncedAgreedSources = agreedSources;
            lastAttemptElapsedMs = syncedElapsedRealtimeMs;
        }
    }

    public static void resetForTest() {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (SYNC_LOCK) {
            testFetcherOverride = null;
            syncedUtcMs = 0L;
            syncedElapsedRealtimeMs = 0L;
            syncedAgreedSources = 0;
            lastAttemptElapsedMs = -1L;
        }
    }
}
