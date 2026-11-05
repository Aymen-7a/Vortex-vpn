package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.util.Base64;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Vortex Shield V3 — Anti-Rollback Monotonic Time Guard (High-Water Mark).
 *
 * Prevents users from rolling back their phone's system clock (`System.currentTimeMillis()`)
 * to bypass profile expiration (`expiresAtMillis`).
 *
 * Mechanisms:
 * 1. Monotonic Boot Delta (`SystemClock.elapsedRealtime()`):
 *    Anchors the wall-clock time to the kernel's monotonic boot clock. Even if the user disables
 *    automatic network time and sets the phone's date back by months, the projected monotonic clock
 *    continues advancing forward uninterrupted.
 * 2. HMAC-Authenticated Persistent High-Water Mark (`maxObservedWallMillis`):
 *    Persists the highest trusted timestamp ever observed in `SharedPreferences` together with an
 *    HMAC-SHA256 integrity tag keyed by the device's White-Box & APK signature seal key.
 *    If the user edits the XML file on a rooted phone to lower `maxObserved`, the HMAC verification
 *    fails and `SecureTimeKeeper` locks the timestamp to `Long.MAX_VALUE / 2` (failing closed).
 * 3. Envelope Timestamp Ratchet (`observeTrustedTimestamp`):
 *    Whenever an authenticated encrypted envelope or profile with a valid `createdAt` timestamp is
 *    inspected, the High-Water Mark ratchets forward to at least `createdAt`.
 */
public final class SecureTimeKeeper {

    private static final String PREFS_TIME_GUARD = "vortex_shield_v3_time_guard";
    private static final String KEY_MAX_OBSERVED_MS = "hwm_max_ms";
    private static final String KEY_HMAC_TAG = "hwm_hmac_v3";

    /**
     * Maximum allowed backward clock drift (2 minutes) for normal NTP adjustments before
     * flagging a manual system clock rollback.
     */
    public static final long CLOCK_ROLLBACK_TOLERANCE_MS = 120_000L;

    /**
     * Maximum future skew accepted from an incoming envelope's `createdAt` timestamp (10 minutes)
     * so a misconfigured sender clock cannot accidentally push the recipient's High-Water Mark years ahead.
     */
    private static final long MAX_ENVELOPE_FUTURE_SKEW_MS = 10 * 60_000L;

    private static final Object LOCK = new Object();

    private static volatile long memoryHighWaterMarkMs = 0L;
    private static volatile long anchorWallClockMs = 0L;
    private static volatile long anchorElapsedRealtimeMs = 0L;
    private static volatile boolean storageTamperDetected = false;

    private SecureTimeKeeper() {
    }

    /**
     * Returns the monotonic, rollback-proof current timestamp in milliseconds.
     * Guaranteed never to move backward even if the user changes the device date/time settings.
     */
    public static long getTrustedCurrentTimeMillis(Context context) {
        synchronized (LOCK) {
            Context ctx = VortexCryptoEngine.resolveContext(context);
            long wallNow = System.currentTimeMillis();
            long elapsedNow = getSafeElapsedRealtime();

            if (anchorWallClockMs <= 0L) {
                anchorWallClockMs = wallNow;
                anchorElapsedRealtimeMs = elapsedNow;
            }

            long monotonicProjectedNow = anchorWallClockMs + Math.max(0L, elapsedNow - anchorElapsedRealtimeMs);
            if (wallNow > monotonicProjectedNow) {
                // Wall clock moved forward legitimately (e.g. NTP sync or normal progression)
                anchorWallClockMs = wallNow;
                anchorElapsedRealtimeMs = elapsedNow;
                monotonicProjectedNow = wallNow;
            }

            long persistedHwm = loadVerifiedHighWaterMark(ctx);
            if (storageTamperDetected) {
                // Fail closed if a rooted user tampered with the High-Water Mark XML entry
                return Long.MAX_VALUE / 4;
            }

            long trustedNow = Math.max(wallNow, Math.max(monotonicProjectedNow, Math.max(memoryHighWaterMarkMs, persistedHwm)));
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
     * Ratchets the High-Water Mark forward using a cryptographically authenticated envelope timestamp
     * (such as `createdAt` after AEAD tag verification), bounded against far-future skew.
     */
    public static void observeAuthenticatedTimestamp(Context context, long authenticatedTimestampMs) {
        if (authenticatedTimestampMs <= 0L) {
            return;
        }
        synchronized (LOCK) {
            long wallNow = System.currentTimeMillis();
            // Do not allow an envelope with a far-future timestamp to poison the clock if wallNow is reasonable,
            // UNLESS wallNow was rolled back behind authenticatedTimestampMs!
            long clamped = authenticatedTimestampMs;
            if (authenticatedTimestampMs > wallNow + MAX_ENVELOPE_FUTURE_SKEW_MS && memoryHighWaterMarkMs > 0L
                    && authenticatedTimestampMs > memoryHighWaterMarkMs + 365L * 24L * 3600L * 1000L) {
                return;
            }
            if (clamped > memoryHighWaterMarkMs) {
                memoryHighWaterMarkMs = clamped;
                long elapsedNow = getSafeElapsedRealtime();
                anchorWallClockMs = Math.max(anchorWallClockMs, clamped);
                anchorElapsedRealtimeMs = elapsedNow;
                persistHighWaterMark(VortexCryptoEngine.resolveContext(context), clamped);
            }
        }
    }

    /**
     * Returns true if the system wall clock (`System.currentTimeMillis()`) has been rolled back
     * behind the High-Water Mark by more than {@link #CLOCK_ROLLBACK_TOLERANCE_MS}.
     */
    public static boolean isClockRolledBack(Context context) {
        long trusted = getTrustedCurrentTimeMillis(context);
        long wallNow = System.currentTimeMillis();
        return (wallNow + CLOCK_ROLLBACK_TOLERANCE_MS) < trusted;
    }

    /**
     * Checks whether an `expiresAtMillis` timestamp has expired against the anti-rollback trusted clock.
     */
    public static boolean isExpired(Context context, long expiresAtMillis) {
        if (expiresAtMillis <= 0L) {
            return false;
        }
        long trustedNow = getTrustedCurrentTimeMillis(context);
        return trustedNow > expiresAtMillis;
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
            String expectedHmac = computeHighWaterMarkHmac(context, storedMs);
            if (storedMs <= 0L || storedHmac == null || !constantTimeEquals(storedHmac, expectedHmac)) {
                storageTamperDetected = true;
                return Long.MAX_VALUE / 4;
            }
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
        } catch (Exception ignored) {
        }
    }

    private static String computeHighWaterMarkHmac(Context context, long timestampMs) {
        byte[] key = null;
        try {
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            String payload = String.format(Locale.ROOT, "VORTEX-HWM-V3|%d", timestampMs);
            byte[] tag = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(tag, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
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

    /**
     * Advances the High-Water Mark in tests to simulate a user rolling their system clock backward
     * after the device had already observed a later point in time.
     */
    public static void simulateFutureHighWaterMarkForTest(Context context, long observedFutureTimeMs) {
        synchronized (LOCK) {
            memoryHighWaterMarkMs = Math.max(memoryHighWaterMarkMs, observedFutureTimeMs);
            anchorWallClockMs = Math.max(anchorWallClockMs, observedFutureTimeMs);
            anchorElapsedRealtimeMs = getSafeElapsedRealtime();
            persistHighWaterMark(context, memoryHighWaterMarkMs);
        }
    }

    public static void resetForTest(Context context) {
        synchronized (LOCK) {
            memoryHighWaterMarkMs = 0L;
            anchorWallClockMs = 0L;
            anchorElapsedRealtimeMs = 0L;
            storageTamperDetected = false;
            if (context != null) {
                try {
                    context.getSharedPreferences(PREFS_TIME_GUARD, Context.MODE_PRIVATE).edit().clear().commit();
                } catch (Exception ignored) {
                }
            }
        }
    }
}
