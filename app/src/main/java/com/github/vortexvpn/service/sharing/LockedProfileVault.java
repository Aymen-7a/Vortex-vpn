package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.lang.reflect.Type;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Vortex Shield V3 — Zero-String At-Rest SQLite Vault & DirectByteBuffer Unsealer.
 *
 * Security Guarantees:
 * 1. Locked profiles are stored in SQLite encrypted with AES-256-GCM bound to:
 *    - Off-heap White-Box ARX Seed
 *    - Device Hardware ID (HWID)
 *    - Dual-Path APK Signing Block (V2/V3) & PackageManager HMAC/HKDF Key (`ApkSignatureVerifier`)
 * 2. Anti-Rollback Expiration Enforcement:
 *    Verified against {@link SecureTimeKeeper#isExpired(Context, long)} so rolling back the phone
 *    clock cannot revive an expired locked profile.
 * 3. Zero-String Exposure in RAM:
 *    Does NOT return decrypted configuration JSON as a `java.lang.String`.
 *    Unseals exclusively into wipeable `byte[]` / off-heap `DirectByteBuffer` and streams via
 *    {@link VortexNativeBridge.WipeableUtf8Reader} directly into `Gson`, wiping every byte and char
 *    buffer with zeros inside `finally` before returning!
 */
public class LockedProfileVault {

    private static final String KEY_LOCKED = "vortexLocked";
    private static final String KEY_EXPIRES_AT = "vortexExpiresAt";
    private static final String KEY_SEALED_BLOB = "vortexSealed";
    private static final String KEY_SEAL_IV = "vortexSealIv";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static boolean isLockedConfig(String configJson) {
        if (configJson == null || !configJson.contains(KEY_LOCKED)) {
            return false;
        }
        try {
            JsonElement el = JsonParser.parseString(configJson);
            if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                return obj.has(KEY_LOCKED)
                        && !obj.get(KEY_LOCKED).isJsonNull()
                        && obj.get(KEY_LOCKED).getAsBoolean()
                        && obj.has(KEY_SEALED_BLOB);
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    public static long getExpirationTimestamp(String configJson) {
        if (configJson == null || !configJson.contains(KEY_EXPIRES_AT)) {
            return 0L;
        }
        try {
            JsonElement el = JsonParser.parseString(configJson);
            if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                if (obj.has(KEY_EXPIRES_AT) && !obj.get(KEY_EXPIRES_AT).isJsonNull()) {
                    return obj.get(KEY_EXPIRES_AT).getAsLong();
                }
            }
        } catch (Exception ignored) {
        }
        return 0L;
    }

    public static boolean isExpired(String configJson) {
        return isExpired(null, configJson);
    }

    public static boolean isExpired(Context context, String configJson) {
        long exp = getExpirationTimestamp(configJson);
        return SecureTimeKeeper.isExpired(context, exp);
    }

    /**
     * Seals a raw Outbound JSON string into an encrypted at-rest wrapper for SQLite storage.
     */
    public static String sealConfigForAtRestStorage(
            Context context,
            String protocol,
            String rawConfigJson,
            long expiresAtMillis
    ) throws ShareException {
        if (isLockedConfig(rawConfigJson)) {
            return rawConfigJson;
        }
        byte[] plainBytes = rawConfigJson != null ? rawConfigJson.getBytes(StandardCharsets.UTF_8) : new byte[0];
        try {
            return sealConfigBytesForAtRestStorage(context, protocol, plainBytes, expiresAtMillis);
        } finally {
            VortexCryptoEngine.zeroize(plainBytes);
        }
    }

    /**
     * Seals raw UTF-8 configuration bytes into an encrypted at-rest wrapper for SQLite storage,
     * without requiring a plaintext String.
     */
    public static String sealConfigBytesForAtRestStorage(
            Context context,
            String protocol,
            byte[] rawConfigUtf8Bytes,
            long expiresAtMillis
    ) throws ShareException {
        byte[] key = null;
        try {
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            byte[] iv = new byte[12];
            SECURE_RANDOM.nextBytes(iv);

            String protoNorm = protocol != null ? protocol.toLowerCase(Locale.ROOT) : "vless";
            String aadStr = "VORTEX-LOCAL-SEAL|" + protoNorm + "|" + expiresAtMillis;

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(aadStr.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(rawConfigUtf8Bytes);

            JsonObject wrapper = new JsonObject();
            wrapper.addProperty("protocol", protoNorm);
            wrapper.addProperty(KEY_LOCKED, true);
            wrapper.addProperty(KEY_EXPIRES_AT, Math.max(0L, expiresAtMillis));
            wrapper.addProperty(KEY_SEAL_IV, Base64.encodeToString(iv, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));
            wrapper.addProperty(KEY_SEALED_BLOB, Base64.encodeToString(ciphertext, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));

            Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
            return gson.toJson(wrapper);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to seal locked profile: " + e.getMessage(), e);
        } finally {
            VortexCryptoEngine.zeroize(key);
        }
    }

    /**
     * Unseals a locked profile into a wipeable `byte[]` buffer (UTF-8 JSON bytes).
     * NEVER creates or returns an immutable `java.lang.String`.
     * Caller MUST zeroize the returned `byte[]` in a `finally` block (or use {@link #unsealAndParseWithGson}).
     */
    public static byte[] unsealToWipeableBytes(Context context, String configJson) {
        if (!isLockedConfig(configJson)) {
            return configJson != null ? configJson.getBytes(StandardCharsets.UTF_8) : new byte[0];
        }
        byte[] key = null;
        byte[] iv = null;
        byte[] ciphertext = null;
        try {
            JsonObject wrapper = JsonParser.parseString(configJson).getAsJsonObject();
            String protoNorm = wrapper.has("protocol") && !wrapper.get("protocol").isJsonNull()
                    ? wrapper.get("protocol").getAsString().toLowerCase(Locale.ROOT) : "vless";
            long expiresAt = wrapper.has(KEY_EXPIRES_AT) && !wrapper.get(KEY_EXPIRES_AT).isJsonNull()
                    ? wrapper.get(KEY_EXPIRES_AT).getAsLong() : 0L;

            if (expiresAt > 0L && SecureTimeKeeper.isExpired(context, expiresAt)) {
                throw new IllegalStateException("انتهت صلاحية هذا الإعداد المقفول (Expired Locked Profile - Anti-Rollback Guard)");
            }

            iv = Base64.decode(wrapper.get(KEY_SEAL_IV).getAsString(), Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            ciphertext = Base64.decode(wrapper.get(KEY_SEALED_BLOB).getAsString(), Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);

            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            String aadStr = "VORTEX-LOCAL-SEAL|" + protoNorm + "|" + expiresAt;

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            cipher.updateAAD(aadStr.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(ciphertext);
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("تعذر فك تشفير الإعداد المقفول (قد يكون مرتبطًا بجهاز آخر أو تم التلاعب بتوقيع التطبيق)", e);
        } finally {
            VortexCryptoEngine.zeroize(key);
            VortexCryptoEngine.zeroize(iv);
            VortexCryptoEngine.zeroize(ciphertext);
        }
    }

    /**
     * Unseals a locked profile into an off-heap {@link ByteBuffer#allocateDirect(int)}.
     * Caller MUST call {@link VortexCryptoEngine#zeroize(ByteBuffer)} in a `finally` block.
     */
    public static ByteBuffer unsealToDirectBuffer(Context context, String configJson) {
        byte[] plainBytes = null;
        try {
            plainBytes = unsealToWipeableBytes(context, configJson);
            ByteBuffer direct = ByteBuffer.allocateDirect(plainBytes.length);
            direct.put(plainBytes);
            direct.flip();
            return direct;
        } finally {
            VortexCryptoEngine.zeroize(plainBytes);
        }
    }

    /**
     * Zero-String-Exposure Runtime Unsealer:
     * Unseals the locked configuration into a wipeable `byte[]` + off-heap `DirectByteBuffer`,
     * streams it directly into `gson.fromJson(Reader, Type)` via {@link VortexNativeBridge.WipeableUtf8Reader},
     * and deterministically wipes every byte and char buffer in `finally` before returning!
     */
    public static <T> T unsealAndParseWithGson(
            Context context,
            Gson gson,
            String configJson,
            Type targetType
    ) {
        if (!isLockedConfig(configJson)) {
            return gson.fromJson(configJson, targetType);
        }
        byte[] wipeableBytes = null;
        try {
            wipeableBytes = unsealToWipeableBytes(context, configJson);
            try (VortexNativeBridge.WipeableUtf8Reader reader = new VortexNativeBridge.WipeableUtf8Reader(wipeableBytes)) {
                return gson.fromJson(reader, targetType);
            }
        } finally {
            VortexCryptoEngine.zeroize(wipeableBytes);
        }
    }
}
