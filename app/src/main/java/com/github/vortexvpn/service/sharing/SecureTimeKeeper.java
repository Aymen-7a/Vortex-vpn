package com.github.vortexvpn.service.sharing;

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

    public static final long CLOCK_ROLLBACK_TOLERANCE_MS = 120_000L;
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

    private SecureTimeKeeper() {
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
     * Returns the monotonic, rollback-proof, clear-data-proof current timestamp in milliseconds.
     */
    public static long getTrustedCurrentTimeMillis(Context context) {
        synchronized (LOCK) {
            Context ctx = VortexCryptoEngine.resolveContext(context);
            long wallNow = getCurrentWallClockMillis();
            long elapsedNow = getSafeElapsedRealtime();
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

            long persistedHwm = loadVerifiedHighWaterMark(ctx);
            if (storageTamperDetected) {
                return Long.MAX_VALUE / 4;
            }

            long trustedNow = Math.max(
                    minFloor,
                    Math.max(wallNow, Math.max(monotonicProjectedNow, Math.max(memoryHighWaterMarkMs, persistedHwm)))
            );
            if (trustedNow > memoryHighWaterMarkMs) {
                memoryHighWaterMarkMs = trustedNow;
            }
            if (trustedNow > persistedHwm + 5_000L) {
                persistHighWaterMark(ctx, trustedNow);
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
            long wallNow = getCurrentWallClockMillis();
            if (authenticatedTimestampMs > wallNow + MAX_ENVELOPE_FUTURE_SKEW_MS
                    && memoryHighWaterMarkMs > 0L
                    && authenticatedTimestampMs > memoryHighWaterMarkMs + 365L * 24L * 3600L * 1000L) {
                return;
            }
            if (authenticatedTimestampMs > maxAuthenticatedEnvelopeTimeMs) {
                maxAuthenticatedEnvelopeTimeMs = authenticatedTimestampMs;
            }
            if (authenticatedTimestampMs > memoryHighWaterMarkMs) {
                memoryHighWaterMarkMs = authenticatedTimestampMs;
                long elapsedNow = getSafeElapsedRealtime();
                anchorWallClockMs = Math.max(anchorWallClockMs, authenticatedTimestampMs);
                anchorElapsedRealtimeMs = elapsedNow;
                persistHighWaterMark(VortexCryptoEngine.resolveContext(context), authenticatedTimestampMs);
            }
        }
    }

    /**
     * Returns true if the system wall clock (`System.currentTimeMillis()`) has been rolled back
     * behind the trusted time (including behind `VORTEX_BUILD_TIMESTAMP_MS` or `createdAtMillis`
     * after an attacker performs `Clear Data`!).
     */
    public static boolean isClockRolledBack(Context context) {
        long trusted = getTrustedCurrentTimeMillis(context);
        long wallNow = getCurrentWallClockMillis();
        return (wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) < trusted;
    }

    /**
     * Checks whether an `expiresAtMillis` timestamp has expired against the anti-rollback trusted clock,
     * OR if the system clock was rolled back behind the authenticated envelope creation time / build floor.
     */
    public static boolean isExpired(Context context, long expiresAtMillis) {
        return isExpired(context, expiresAtMillis, 0L);
    }

    public static boolean isExpired(Context context, long expiresAtMillis, long authenticatedCreatedAtMillis) {
        if (authenticatedCreatedAtMillis > 0L && authenticatedCreatedAtMillis > maxAuthenticatedEnvelopeTimeMs) {
            observeAuthenticatedTimestamp(context, authenticatedCreatedAtMillis);
        }
        if (expiresAtMillis <= 0L) {
            return false;
        }
        long trustedNow = getTrustedCurrentTimeMillis(context);
        if (trustedNow > expiresAtMillis) {
            return true;
        }
        // If the profile has an expiration date AND the user rolled their system clock backward behind
        // the binary build floor or the envelope's authenticated `createdAtMillis` (e.g. after `Clear Data`),
        // reject immediately as expired/rolled-back!
        long wallNow = getCurrentWallClockMillis();
        long minReference = Math.max(VortexNativeBridge.getCompiledBuildTimestampMillis(), authenticatedCreatedAtMillis);
        return (wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) < minReference;
    }

    private static long getCurrentWallClockMillis() {
        long override = testSimulatedWallClockOverrideMs;
        return override > 0L ? override : System.currentTimeMillis();
    }

    private static long loadVerifiedHighWaterMark(Context context) {
        if (context == null) {
            return memoryHighWaterMarkMs;
        }
        try {
            SharedPreferences sp = context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE);
            if (!sp.contains(KEY_MAX_OBSERVED_MS)) {
                return memoryHighWaterMarkMs;
            }
            long storedMs = sp.getLong(KEY_MAX_OBSERVED_MS, 0L);
            String storedHmac = sp.getString(KEY_HMAC_TAG, "");
            if (storedMs > 0L
                    && storedMs == lastVerifiedStoredMs
                    && storedHmac != null
                    && storedHmac.equals(lastVerifiedStoredHmac)) {
                return storedMs;
            }
            String expectedHmac = computeHighWaterMarkHmac(context, storedMs);
            if (storedMs <= 0L || storedHmac == null || !constantTimeEquals(storedHmac, expectedHmac)) {
                storageTamperDetected = true;
                return Long.MAX_VALUE / 4;
            }
            lastVerifiedStoredMs = storedMs;
            lastVerifiedStoredHmac = storedHmac;
            return storedMs;
        } catch (Exception e) {
            return memoryHighWaterMarkMs;
        }
    }

    private static void persistHighWaterMark(Context context, long highWaterMarkMs) {
        if (context == null || highWaterMarkMs <= 0L) {
            return;
        }
        try {
            SharedPreferences sp = context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE);
            String hmac = computeHighWaterMarkHmac(context, highWaterMarkMs);
            sp.edit()
                    .putLong(KEY_MAX_OBSERVED_MS, highWaterMarkMs)
                    .putString(KEY_HMAC_TAG, hmac)
                    .apply();
            lastVerifiedStoredMs = highWaterMarkMs;
            lastVerifiedStoredHmac = hmac;
        } catch (Exception ignored) {
        }
    }

    private static String computeHighWaterMarkHmac(Context context, long timestampMs) {
        byte[] key = null;
        try {
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            String payload = String.format(Locale.ROOT, "VORTEX-HWM-V4|%d", timestampMs);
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
        synchronized (LOCK) {
            memoryHighWaterMarkMs = Math.max(memoryHighWaterMarkMs, observedFutureTimeMs);
            anchorWallClockMs = Math.max(anchorWallClockMs, observedFutureTimeMs);
            anchorElapsedRealtimeMs = getSafeElapsedRealtime();
            persistHighWaterMark(context, memoryHighWaterMarkMs);
        }
    }

    /**
     * Simulates a user clearing all application data (`pm clear` / Clear Storage) AND rolling their
     * phone system clock back to `rolledBackWallClockMs`.
     */
    public static void simulateClearDataAndWallClockRollbackForTest(Context context, long rolledBackWallClockMs) {
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            maxAuthenticatedEnvelopeTimeMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            testSimulatedWallClockOverrideMs = rolledBackWallClockMs;
            lastVerifiedStoredMs = -1L;
            lastVerifiedStoredHmac = null;
            if (context != null) {
                try {
                    context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE).edit().clear().commit();
                } catch (Exception ignored) {
                }
            }
        }
    }

    public static void resetForTest(Context context) {
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            maxAuthenticatedEnvelopeTimeMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            testSimulatedWallClockOverrideMs = -1L;
            lastVerifiedStoredMs = -1L;
            lastVerifiedStoredHmac = null;
            if (context != null) {
                try {
                    context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE).edit().clear().commit();
                } catch (Exception ignored) {
                }
            }
        }
    }
}
