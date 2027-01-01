package com.github.vortexvpn.service.sharing;

import com.github.vortexvpn.BuildConfig;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.os.SystemClock;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Vortex Shield V4 — Anti-Rollback & Anti-Clear-Data Monotonic Time Guard.
 *
 * Defeats both:
 * 1. System Clock Rollback (`System.currentTimeMillis()` moved backward by user).
 * 2. App Data Clearing (`pm clear` / Android Settings -> Clear Storage) combined with Clock Rollback.
 *
 * Mechanisms:
 * 1. Monotonic Kernel Boot Delta (`SystemClock.elapsedRealtime()`):
 *    Anchors wall-clock progression to the monotonic boot clock.
 * 2. Native Build-Time & Package Install Floor (`getMinimumTrustedFloorMillis`):
 *    Enforces a hard lower bound equal to `max(VORTEX_BUILD_TIMESTAMP_MS, PackageInfo.firstInstallTime,
 *    PackageInfo.lastUpdateTime, maxAuthenticatedEnvelopeCreatedAtMs)`. Even if the user wipes
 *    `SharedPreferences` via "Clear Data" and sets the phone date to an earlier year/month, the
 *    trusted clock refuses to drop below the binary build timestamp or the envelope's AEAD-authenticated
 *    `createdAtMillis` timestamp!
 * 3. HMAC-Authenticated Persistent High-Water Mark (`maxObservedWallMillis`):
 *    Persists the highest trusted timestamp in `SharedPreferences` with a native `HMAC-SHA256` tag
 *    (zero `javax.crypto.*` usage).
 */
public final class SecureTimeKeeper {

    private static final String PREFS_TIME_GUARD = "vortex_shield_v4_time_guard";
    private static final String KEY_MAX_OBSERVED_MS = "hwm_max_ms";
    private static final String KEY_HMAC_TAG = "hwm_hmac_v4";
    private static final String KEY_EPOCH_ID = "hwm_epoch_v5";

    public static final long CLOCK_ROLLBACK_TOLERANCE_MS = 120_000L;
    private static final long OFFLINE_ENVELOPE_SKEW_TOLERANCE_MS = 15 * 60_000L;
    private static final long MAX_ENVELOPE_FUTURE_SKEW_MS = 10 * 60_000L;

    private static final Object LOCK = new Object();

    private static volatile long memoryHighWaterMarkMs = 0L;
    private static volatile long maxAuthenticatedEnvelopeTimeMs = 0L;
    private static volatile long anchorWallClockMs = 0L;
    private static volatile long anchorElapsedRealtimeMs = 0L;
    private static volatile boolean storageTamperDetected = false;
    private static volatile long testSimulatedWallClockOverrideMs = -1L;
    private static volatile long cachedPackageInstallFloorMs = -1L;
    private static volatile long lastVerifiedStoredMs = -1L;
    private static volatile String lastVerifiedStoredHmac = null;
    private static volatile String lastVerifiedEpochId = null;
    private static volatile boolean hasVerifiedSealedHwm = false;
    private static volatile String cachedEpochId = null;

    private SecureTimeKeeper() {
    }

    public static void refreshTrustedTimeAsync(Context context) {
        TrustedNetworkTimeSync.refreshAsync(context, false);
    }

    public static boolean syncTrustedTimeBlocking(Context context, boolean force) {
        boolean synced = TrustedNetworkTimeSync.syncBlocking(context, force);
        if (synced) {
            long netNow = TrustedNetworkTimeSync.getCurrentConsensusTimeMillis();
            if (netNow > 0L) {
                synchronized (LOCK) {
                    storageTamperDetected = false;
                    memoryHighWaterMarkMs = netNow;
                    anchorWallClockMs = netNow;
                    anchorElapsedRealtimeMs = getSafeElapsedRealtime();
                    if (persistHighWaterMark(VortexCryptoEngine.resolveContext(context), netNow)) {
                        hasVerifiedSealedHwm = true;
                    }
                }
            }
        }
        return synced;
    }

    /**
     * Returns the immutable minimum timestamp floor derived from:
     * 1. Native compiled build timestamp (`VORTEX_BUILD_TIMESTAMP_MS`)
     * 2. Android OS `PackageInfo.firstInstallTime` & `lastUpdateTime` (survives `Clear Data`!)
     * 3. Highest AEAD-authenticated `createdAtMillis` timestamp seen from any envelope
     */
    public static long getMinimumTrustedFloorMillis(Context context) {
        long floor = VortexNativeBridge.getCompiledBuildTimestampMillis();
        if (maxAuthenticatedEnvelopeTimeMs > floor) {
            floor = maxAuthenticatedEnvelopeTimeMs;
        }
        long pkgFloor = cachedPackageInstallFloorMs;
        if (pkgFloor < 0L) {
            Context ctx = VortexCryptoEngine.resolveContext(context);
            if (ctx != null) {
                try {
                    PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
                    if (pi != null) {
                        long computed = Math.max(pi.firstInstallTime, pi.lastUpdateTime);
                        if (computed > 0L) {
                            cachedPackageInstallFloorMs = computed;
                            pkgFloor = computed;
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        if (pkgFloor > floor) {
            floor = pkgFloor;
        }
        return floor;
    }

    /**
     * Returns the monotonic, rollback-proof, clear-data-proof current timestamp in milliseconds,
     * preferring verified multi-source external consensus time when available.
     */
    public static long getTrustedCurrentTimeMillis(Context context) {
        synchronized (LOCK) {
            Context ctx = VortexCryptoEngine.resolveContext(context);
            long wallNow = getCurrentWallClockMillis();
            long elapsedNow = getSafeElapsedRealtime();
            long networkNow = TrustedNetworkTimeSync.getCurrentConsensusTimeMillis();
            long buildFloor = VortexNativeBridge.getCompiledBuildTimestampMillis();

            if (networkNow > 0L) {
                storageTamperDetected = false;
                long authoritativeNow = Math.max(networkNow, buildFloor);
                memoryHighWaterMarkMs = authoritativeNow;
                anchorWallClockMs = authoritativeNow;
                anchorElapsedRealtimeMs = elapsedNow;
                if (lastVerifiedStoredMs <= 0L || Math.abs(authoritativeNow - lastVerifiedStoredMs) > 5_000L) {
                    if (persistHighWaterMark(ctx, authoritativeNow)) {
                        hasVerifiedSealedHwm = true;
                    }
                }
                return authoritativeNow;
            }

            long minFloor = getMinimumTrustedFloorMillis(ctx);

            if (anchorWallClockMs <= 0L) {
                anchorWallClockMs = Math.max(wallNow, minFloor);
                anchorElapsedRealtimeMs = elapsedNow;
            }

            long monotonicProjectedNow = anchorWallClockMs + Math.max(0L, elapsedNow - anchorElapsedRealtimeMs);
            if (wallNow > monotonicProjectedNow) {
                anchorWallClockMs = wallNow;
                anchorElapsedRealtimeMs = elapsedNow;
                monotonicProjectedNow = wallNow;
            }

            long persistedHwm = loadVerifiedHighWaterMark(ctx, minFloor, wallNow);

            long trustedNow = Math.max(
                    minFloor,
                    Math.max(wallNow, Math.max(monotonicProjectedNow, Math.max(memoryHighWaterMarkMs, persistedHwm)))
            );
            if (trustedNow > memoryHighWaterMarkMs) {
                memoryHighWaterMarkMs = trustedNow;
            }
            if (!storageTamperDetected
                    && trustedNow > persistedHwm + 5_000L
                    && (hasVerifiedSealedHwm || (wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) >= minFloor)) {
                if (persistHighWaterMark(ctx, trustedNow)) {
                    hasVerifiedSealedHwm = true;
                }
            }
            return trustedNow;
        }
    }

    /**
     * Ratchets both the High-Water Mark and the Clear-Data Floor forward using a cryptographically
     * authenticated envelope timestamp (`createdAtMillis` verified by AEAD AAD).
     */
    public static void observeAuthenticatedTimestamp(Context context, long authenticatedTimestampMs) {
        if (authenticatedTimestampMs <= 0L) {
            return;
        }
        synchronized (LOCK) {
            long netNow = TrustedNetworkTimeSync.getCurrentConsensusTimeMillis();
            long wallNow = netNow > 0L ? netNow : getCurrentWallClockMillis();
            if (authenticatedTimestampMs > wallNow + MAX_ENVELOPE_FUTURE_SKEW_MS
                    && memoryHighWaterMarkMs > 0L
                    && authenticatedTimestampMs > memoryHighWaterMarkMs + 365L * 24L * 3600L * 1000L) {
                return;
            }
            if (authenticatedTimestampMs > maxAuthenticatedEnvelopeTimeMs) {
                maxAuthenticatedEnvelopeTimeMs = authenticatedTimestampMs;
            }
            if (netNow <= 0L && authenticatedTimestampMs > memoryHighWaterMarkMs) {
                memoryHighWaterMarkMs = authenticatedTimestampMs;
                long elapsedNow = getSafeElapsedRealtime();
                anchorWallClockMs = Math.max(anchorWallClockMs, authenticatedTimestampMs);
                anchorElapsedRealtimeMs = elapsedNow;
                if (!storageTamperDetected) {
                    persistHighWaterMark(VortexCryptoEngine.resolveContext(context), authenticatedTimestampMs);
                }
            }
        }
    }

    /**
     * Returns true if the system wall clock (`System.currentTimeMillis()`) has been rolled back
     * behind the trusted time (or offline local storage was tampered within the active epoch).
     */
    public static boolean isClockRolledBack(Context context) {
        long trusted = getTrustedCurrentTimeMillis(context);
        long wallNow = getCurrentWallClockMillis();
        return (wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) < trusted;
    }

    public static boolean isExpired(Context context, long expiresAtMillis) {
        return isExpired(context, expiresAtMillis, 0L);
    }

    /**
     * Checks expiration using an already-authenticated creation timestamp (ratcheting HWM offline).
     */
    public static boolean isExpired(Context context, long expiresAtMillis, long authenticatedCreatedAtMillis) {
        if (authenticatedCreatedAtMillis > 0L && authenticatedCreatedAtMillis > maxAuthenticatedEnvelopeTimeMs) {
            observeAuthenticatedTimestamp(context, authenticatedCreatedAtMillis);
        }
        return evaluateExpiration(context, expiresAtMillis, authenticatedCreatedAtMillis);
    }

    /**
     * Pre-AEAD read-only expiration check that validates against trusted time without mutating
     * persistent or in-memory high-water marks on unauthenticated input.
     */
    public static boolean isExpiredReadOnly(Context context, long expiresAtMillis, long candidateCreatedAtMillis) {
        return evaluateExpiration(context, expiresAtMillis, candidateCreatedAtMillis);
    }

    private static boolean evaluateExpiration(Context context, long expiresAtMillis, long createdAtMillis) {
        if (expiresAtMillis <= 0L) {
            return false;
        }

        long trustedNow = getTrustedCurrentTimeMillis(context);
        if (trustedNow >= expiresAtMillis) {
            return true;
        }

        // Case A: Verified multi-source external time consensus is available.
        if (TrustedNetworkTimeSync.hasValidConsensus()) {
            return false;
        }

        // Case C: Local storage tamper detected without external consensus.
        if (storageTamperDetected) {
            return true;
        }

        // Case B: Valid HMAC-sealed HWM in current Epoch anchors trustedNow monotonically;
        // a lagging phone wall clock alone does not expire an unexpired link.
        if (hasVerifiedSealedHwm) {
            return createdAtMillis > 0L && (trustedNow + OFFLINE_ENVELOPE_SKEW_TOLERANCE_MS) < createdAtMillis;
        }

        // Fallback (no consensus and no verified sealed HWM, e.g., fresh install or pm clear):
        // enforce strict wall-clock rollback guard against build floor and envelope creation time.
        long wallNow = getCurrentWallClockMillis();
        long buildFloor = VortexNativeBridge.getCompiledBuildTimestampMillis();
        if ((wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) < buildFloor) {
            return true;
        }
        return createdAtMillis > 0L && (wallNow + OFFLINE_ENVELOPE_SKEW_TOLERANCE_MS) < createdAtMillis;
    }

    private static long getCurrentWallClockMillis() {
        long override = testSimulatedWallClockOverrideMs;
        return override > 0L ? override : System.currentTimeMillis();
    }

    private static long loadVerifiedHighWaterMark(Context context, long minFloor, long wallNow) {
        if (context == null) {
            hasVerifiedSealedHwm = false;
            return memoryHighWaterMarkMs;
        }
        try {
            SharedPreferences sp = context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE);
            if (!sp.contains(KEY_MAX_OBSERVED_MS)) {
                hasVerifiedSealedHwm = false;
                return memoryHighWaterMarkMs;
            }
            String currentEpoch = computeEpochId(context);
            String storedEpoch = sp.getString(KEY_EPOCH_ID, "");
            long storedMs = sp.getLong(KEY_MAX_OBSERVED_MS, 0L);
            String storedHmac = sp.getString(KEY_HMAC_TAG, "");

            // Legitimate APK update or build/install epoch upgrade changes seal key material:
            // reject malformed/empty entries as tamper, otherwise migrate smoothly within tight
            // bounds without allowing an unverified epoch entry to jump into the future.
            if (storedEpoch == null || !storedEpoch.equals(currentEpoch)) {
                if (storedMs <= 0L || storedHmac == null || storedHmac.trim().isEmpty()) {
                    storageTamperDetected = true;
                    hasVerifiedSealedHwm = false;
                    lastVerifiedStoredMs = -1L;
                    lastVerifiedStoredHmac = null;
                    lastVerifiedEpochId = null;
                    return Math.max(memoryHighWaterMarkMs, Math.max(minFloor, wallNow));
                }
                storageTamperDetected = false;
                long safeBaseline = Math.max(minFloor, wallNow);
                if (storedMs > safeBaseline && storedMs <= safeBaseline + CLOCK_ROLLBACK_TOLERANCE_MS) {
                    safeBaseline = storedMs;
                }
                boolean sealed = persistHighWaterMarkWithEpoch(context, sp, safeBaseline, currentEpoch);
                hasVerifiedSealedHwm = sealed && ((wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) >= minFloor);
                return safeBaseline;
            }

            if (storedMs <= 0L || storedHmac == null || storedHmac.trim().isEmpty()) {
                storageTamperDetected = true;
                hasVerifiedSealedHwm = false;
                lastVerifiedStoredMs = -1L;
                lastVerifiedStoredHmac = null;
                lastVerifiedEpochId = null;
                return Math.max(memoryHighWaterMarkMs, Math.max(minFloor, wallNow));
            }

            if (storedMs == lastVerifiedStoredMs
                    && currentEpoch.equals(lastVerifiedEpochId)
                    && storedHmac.equals(lastVerifiedStoredHmac)) {
                storageTamperDetected = false;
                hasVerifiedSealedHwm = true;
                return storedMs;
            }

            String expectedHmac = computeHighWaterMarkHmac(context, storedMs, currentEpoch);
            if (expectedHmac.isEmpty() || !constantTimeEquals(storedHmac, expectedHmac)) {
                storageTamperDetected = true;
                hasVerifiedSealedHwm = false;
                lastVerifiedStoredMs = -1L;
                lastVerifiedStoredHmac = null;
                lastVerifiedEpochId = null;
                return Math.max(memoryHighWaterMarkMs, Math.max(minFloor, wallNow));
            }
            storageTamperDetected = false;
            hasVerifiedSealedHwm = true;
            lastVerifiedStoredMs = storedMs;
            lastVerifiedStoredHmac = storedHmac;
            lastVerifiedEpochId = currentEpoch;
            return storedMs;
        } catch (Exception e) {
            hasVerifiedSealedHwm = false;
            return memoryHighWaterMarkMs;
        }
    }

    private static boolean persistHighWaterMark(Context context, long highWaterMarkMs) {
        if (context == null || highWaterMarkMs <= 0L) {
            return false;
        }
        try {
            SharedPreferences sp = context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE);
            return persistHighWaterMarkWithEpoch(context, sp, highWaterMarkMs, computeEpochId(context));
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean persistHighWaterMarkWithEpoch(
            Context context,
            SharedPreferences sp,
            long highWaterMarkMs,
            String epochId
    ) {
        if (epochId == null || epochId.isEmpty() || highWaterMarkMs <= 0L) {
            return false;
        }
        String hmac = computeHighWaterMarkHmac(context, highWaterMarkMs, epochId);
        if (hmac == null || hmac.isEmpty()) {
            return false;
        }
        sp.edit()
                .putString(KEY_EPOCH_ID, epochId)
                .putLong(KEY_MAX_OBSERVED_MS, highWaterMarkMs)
                .putString(KEY_HMAC_TAG, hmac)
                .apply();
        lastVerifiedStoredMs = highWaterMarkMs;
        lastVerifiedStoredHmac = hmac;
        lastVerifiedEpochId = epochId;
        return true;
    }

    private static String computeEpochId(Context context) {
        String existing = cachedEpochId;
        if (existing != null) {
            return existing;
        }
        StringBuilder sb = new StringBuilder();
        byte[] marker = VortexNativeBridge.getCompiledBuildMarker();
        sb.append(Base64.encodeToString(marker, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));
        sb.append('|').append(VortexNativeBridge.getCompiledBuildTimestampMillis());
        if (context != null) {
            try {
                PackageInfo pi = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
                if (pi != null) {
                    sb.append('|').append(pi.firstInstallTime).append('|').append(pi.lastUpdateTime);
                }
            } catch (Exception ignored) {
            }
        }
        String computed = ShareValidator.sha256Hex(sb.toString().getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        cachedEpochId = computed;
        return computed;
    }

    private static String computeHighWaterMarkHmac(Context context, long timestampMs, String epochId) {
        byte[] key = null;
        try {
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            String payload = String.format(Locale.ROOT, "VORTEX-HWM-V5|%s|%d", epochId != null ? epochId : "", timestampMs);
            byte[] tag = VortexNativeBridge.rawHmacSha256(key, payload.getBytes(StandardCharsets.UTF_8));
            try {
                return Base64.encodeToString(tag, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            } finally {
                VortexCryptoEngine.zeroize(tag);
            }
        } catch (Exception e) {
            return "";
        } finally {
            VortexCryptoEngine.zeroize(key);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        byte[] ba = a.getBytes(StandardCharsets.UTF_8);
        byte[] bb = b.getBytes(StandardCharsets.UTF_8);
        if (ba.length != bb.length) return false;
        int diff = 0;
        for (int i = 0; i < ba.length; i++) {
            diff |= (ba[i] ^ bb[i]);
        }
        return diff == 0;
    }

    private static long getSafeElapsedRealtime() {
        try {
            return SystemClock.elapsedRealtime();
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    public static void simulateFutureHighWaterMarkForTest(Context context, long observedFutureTimeMs) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (LOCK) {
            memoryHighWaterMarkMs = Math.max(memoryHighWaterMarkMs, observedFutureTimeMs);
            anchorWallClockMs = Math.max(anchorWallClockMs, observedFutureTimeMs);
            anchorElapsedRealtimeMs = getSafeElapsedRealtime();
            if (persistHighWaterMark(context, memoryHighWaterMarkMs)) {
                hasVerifiedSealedHwm = true;
            }
        }
    }

    public static void setSimulatedWallClockAndRestartForTest(long wallClockMs) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            maxAuthenticatedEnvelopeTimeMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            hasVerifiedSealedHwm = false;
            lastVerifiedStoredMs = -1L;
            lastVerifiedStoredHmac = null;
            lastVerifiedEpochId = null;
            cachedEpochId = null;
            testSimulatedWallClockOverrideMs = wallClockMs;
            TrustedNetworkTimeSync.resetForTest();
        }
    }

    /**
     * Simulates a user clearing all application data (`pm clear` / Clear Storage) AND rolling their
     * phone system clock back to `rolledBackWallClockMs`.
     */
    public static void simulateClearDataAndWallClockRollbackForTest(Context context, long rolledBackWallClockMs) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            maxAuthenticatedEnvelopeTimeMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            hasVerifiedSealedHwm = false;
            testSimulatedWallClockOverrideMs = rolledBackWallClockMs;
            lastVerifiedStoredMs = -1L;
            lastVerifiedStoredHmac = null;
            lastVerifiedEpochId = null;
            cachedEpochId = null;
            TrustedNetworkTimeSync.resetForTest();
            if (context != null) {
                try {
                    context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE).edit().clear().commit();
                } catch (Exception ignored) {
                }
            }
        }
    }

    public static void resetForTest(Context context) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            maxAuthenticatedEnvelopeTimeMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            hasVerifiedSealedHwm = false;
            testSimulatedWallClockOverrideMs = -1L;
            lastVerifiedStoredMs = -1L;
            lastVerifiedStoredHmac = null;
            lastVerifiedEpochId = null;
            cachedEpochId = null;
            TrustedNetworkTimeSync.resetForTest();
            if (context != null) {
                try {
                    context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE).edit().clear().commit();
                } catch (Exception ignored) {
                }
            }
        }
    }
}
