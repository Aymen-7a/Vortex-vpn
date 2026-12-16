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
import java.util.Set;

/**
 * Vortex Shield V4 — Zero-String & Zero-`javax.crypto` At-Rest SQLite Vault & DirectByteBuffer Unsealer.
 *
 * Security Guarantees:
 * 1. Native-Only AES-256-GCM Sealing (`VortexNativeBridge.aeadSealAes256Gcm` / `aeadOpenAes256Gcm`):
 *    Never instantiates `javax.crypto.Cipher` or `javax.crypto.spec.SecretKeySpec`, defeating
 *    Frida Java Crypto hooks completely.
 * 2. Entangled Key Schedule:
 *    Bound to Polymorphic Build Secret (`VORTEX_BUILD_SECRET_HEX`), MBA White-Box ARX Seed,
 *    Device HWID, Dual-Path APK Signing Block (v2/v3), `/proc/self/status` `TracerPid`,
 *    `/proc/self/maps` Frida scan, and `.text` machine-code prologue integrity.
 * 3. Anti-Rollback & Anti-Clear-Data Expiration Enforcement:
 *    Binds `createdAtMillis` and `expiresAtMillis` into the 128-bit GCM AAD tag and enforces
 *    {@link SecureTimeKeeper#isExpired(Context, long, long)}.
 */
public class LockedProfileVault {

    private static final String KEY_LOCKED = "vortexLocked";
    private static final String KEY_EXPIRES_AT = "vortexExpiresAt";
    private static final String KEY_CREATED_AT = "vortexCreatedAt";
    private static final String KEY_SEALED_BLOB = "vortexSealed";
    private static final String KEY_SEAL_IV = "vortexSealIv";
    private static final Set<String> CURRENT_VAULT_FIELDS = Set.of(
            "protocol", KEY_LOCKED, KEY_EXPIRES_AT, KEY_CREATED_AT, KEY_SEAL_IV, KEY_SEALED_BLOB);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static final class ProtectedProfileUnavailable extends IllegalStateException {
        public final boolean expired;

        private ProtectedProfileUnavailable(boolean expired) {
            super(expired ? "Protected profile expired." : "Protected profile could not be authenticated.");
            this.expired = expired;
        }
    }

    static boolean hasVaultFields(JsonObject object) {
        return object.has(KEY_LOCKED) || object.has(KEY_SEALED_BLOB) || object.has(KEY_SEAL_IV)
                || object.has(KEY_EXPIRES_AT) || object.has(KEY_CREATED_AT);
    }

    private static boolean hasSealedEnvelope(JsonObject wrapper) {
        JsonElement lock = wrapper.get(KEY_LOCKED);
        return lock != null && lock.isJsonPrimitive() && lock.getAsJsonPrimitive().isBoolean()
                && lock.getAsBoolean() && wrapper.has(KEY_SEAL_IV) && wrapper.has(KEY_SEALED_BLOB);
    }

    // Only wrappers produced during preview may enter storage. Reject mixed plaintext/encrypted fields.
    static boolean isSealedForImport(String json, String protocol, long expiresAt) {
        try {
            JsonObject wrapper = JsonParser.parseString(json).getAsJsonObject();
            return wrapper.keySet().equals(CURRENT_VAULT_FIELDS) && hasSealedEnvelope(wrapper)
                    && wrapper.get("protocol").getAsString().equalsIgnoreCase(protocol)
                    && wrapper.get(KEY_EXPIRES_AT).getAsLong() == expiresAt;
        } catch (RuntimeException invalid) {
            return false;
        }
    }

    public static boolean isLockedConfig(String configJson) {
        if (configJson == null || !(configJson.contains(KEY_LOCKED) || configJson.contains(KEY_SEALED_BLOB)
                || configJson.contains(KEY_SEAL_IV) || configJson.contains(KEY_EXPIRES_AT)
                || configJson.contains(KEY_CREATED_AT) || configJson.contains("\\u"))) {
            return false;
        }
        try {
            JsonElement element = JsonParser.parseString(configJson);
            return element.isJsonObject() && hasVaultFields(element.getAsJsonObject());
        } catch (RuntimeException malformed) {
            // Never send a damaged vault record to a plain-text editor or exporter.
            return true;
        }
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

    public static long getCreatedAtTimestamp(String configJson) {
        if (configJson == null || !configJson.contains(KEY_CREATED_AT)) {
            return 0L;
        }
        try {
            JsonElement el = JsonParser.parseString(configJson);
            if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                if (obj.has(KEY_CREATED_AT) && !obj.get(KEY_CREATED_AT).isJsonNull()) {
                    return obj.get(KEY_CREATED_AT).getAsLong();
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
        if (configJson == null || !configJson.contains(KEY_EXPIRES_AT)) {
            return false;
        }
        long exp = 0L;
        long cat = 0L;
        try {
            JsonElement el = JsonParser.parseString(configJson);
            if (el.isJsonObject()) {
                JsonObject obj = el.getAsJsonObject();
                if (obj.has(KEY_EXPIRES_AT) && !obj.get(KEY_EXPIRES_AT).isJsonNull()) {
                    exp = obj.get(KEY_EXPIRES_AT).getAsLong();
                }
                if (obj.has(KEY_CREATED_AT) && !obj.get(KEY_CREATED_AT).isJsonNull()) {
                    cat = obj.get(KEY_CREATED_AT).getAsLong();
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        if (exp <= 0L && cat <= 0L) {
            return false;
        }
        return SecureTimeKeeper.isExpiredReadOnly(context, exp, cat);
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
            throw new ShareException(ShareException.Code.PROFILE_LOCKED, "Cannot import a local vault record");
        }
        byte[] plainBytes = rawConfigJson != null ? rawConfigJson.getBytes(StandardCharsets.UTF_8) : new byte[0];
        try {
            return sealConfigBytesForAtRestStorage(context, protocol, plainBytes, expiresAtMillis);
        } finally {
            VortexCryptoEngine.zeroize(plainBytes);
        }
    }

    /**
     * Seals raw UTF-8 configuration bytes into an encrypted at-rest wrapper for SQLite storage
     * using Native-Only AES-256-GCM (`VortexNativeBridge.aeadSealAes256Gcm`).
     */
    public static String sealConfigBytesForAtRestStorage(
            Context context,
            String protocol,
            byte[] rawConfigUtf8Bytes,
            long expiresAtMillis
    ) throws ShareException {
        byte[] key = null;
        byte[] ciphertext = null;
        try {
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            byte[] iv = new byte[12];
            SECURE_RANDOM.nextBytes(iv);

            String protoNorm = protocol != null ? protocol.toLowerCase(Locale.ROOT) : "vless";
            expiresAtMillis = Math.max(0L, expiresAtMillis);
            long createdAtMillis = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
            String aadStr = "VORTEX-LOCAL-SEAL-V4|" + protoNorm + "|" + expiresAtMillis + "|" + createdAtMillis;

            try (VortexNativeBridge.SplitKeySession splitSealKey = new VortexNativeBridge.SplitKeySession(key)) {
                ciphertext = splitSealKey.seal(
                        iv,
                        aadStr.getBytes(StandardCharsets.UTF_8),
                        rawConfigUtf8Bytes
                );
            }

            JsonObject wrapper = new JsonObject();
            wrapper.addProperty("protocol", protoNorm);
            wrapper.addProperty(KEY_LOCKED, true);
            wrapper.addProperty(KEY_EXPIRES_AT, expiresAtMillis);
            wrapper.addProperty(KEY_CREATED_AT, createdAtMillis);
            wrapper.addProperty(KEY_SEAL_IV, Base64.encodeToString(iv, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));
            wrapper.addProperty(KEY_SEALED_BLOB, Base64.encodeToString(ciphertext, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING));

            Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
            return gson.toJson(wrapper);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to seal locked profile: " + e.getMessage(), e);
        } finally {
            VortexCryptoEngine.zeroize(key);
            VortexCryptoEngine.zeroize(ciphertext);
        }
    }

    /**
     * Unseals a locked profile into a wipeable `byte[]` buffer (UTF-8 JSON bytes) using
     * Native-Only Triple-Cascade AEAD + 4-Way Split-Key White-Box Masking.
     * NEVER creates or returns an immutable `java.lang.String` or `SecretKeySpec`.
     */
    public static byte[] unsealToWipeableBytes(Context context, String configJson) {
        if (!isLockedConfig(configJson)) {
            return configJson != null ? configJson.getBytes(StandardCharsets.UTF_8) : new byte[0];
        }
        byte[] key = null;
        byte[] iv = null;
        byte[] ciphertext = null;
        byte[] plain = null;
        try {
            JsonObject wrapper = JsonParser.parseString(configJson).getAsJsonObject();
            if (!hasSealedEnvelope(wrapper)) {
                throw new ProtectedProfileUnavailable(false);
            }
            String protoNorm = wrapper.has("protocol") && !wrapper.get("protocol").isJsonNull()
                    ? wrapper.get("protocol").getAsString().toLowerCase(Locale.ROOT) : "vless";
            long expiresAt = wrapper.has(KEY_EXPIRES_AT) && !wrapper.get(KEY_EXPIRES_AT).isJsonNull()
                    ? wrapper.get(KEY_EXPIRES_AT).getAsLong() : 0L;
            long createdAt = wrapper.has(KEY_CREATED_AT) && !wrapper.get(KEY_CREATED_AT).isJsonNull()
                    ? wrapper.get(KEY_CREATED_AT).getAsLong() : 0L;

            if (expiresAt < 0L || createdAt < 0L) throw new ProtectedProfileUnavailable(false);
            if (expiresAt > 0L && SecureTimeKeeper.isExpiredReadOnly(context, expiresAt, createdAt)) {
                throw new ProtectedProfileUnavailable(true);
            }

            iv = Base64.decode(wrapper.get(KEY_SEAL_IV).getAsString(), Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            ciphertext = Base64.decode(wrapper.get(KEY_SEALED_BLOB).getAsString(), Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);

            if (iv.length != 12 || ciphertext.length < 16) {
                throw new ProtectedProfileUnavailable(false);
            }
            key = VortexCryptoEngine.getLocalDeviceAndCertSealKey(context);
            String aadStr = (createdAt > 0L)
                    ? ("VORTEX-LOCAL-SEAL-V4|" + protoNorm + "|" + expiresAt + "|" + createdAt)
                    : ("VORTEX-LOCAL-SEAL|" + protoNorm + "|" + expiresAt);

            try (VortexNativeBridge.SplitKeySession splitSealKey = new VortexNativeBridge.SplitKeySession(key)) {
                plain = splitSealKey.open(
                        iv,
                        aadStr.getBytes(StandardCharsets.UTF_8),
                        ciphertext
                );
            }
            if (plain == null) {
                throw new ProtectedProfileUnavailable(false);
            }
            if (createdAt > 0L) {
                SecureTimeKeeper.observeAuthenticatedTimestamp(context, createdAt);
            }
            if (expiresAt > 0L && SecureTimeKeeper.isExpired(context, expiresAt, createdAt)) {
                throw new ProtectedProfileUnavailable(true);
            }
            byte[] result = plain;
            plain = null; // Transfer ownership to the caller.
            return result;
        } catch (ProtectedProfileUnavailable failure) {
            throw failure;
        } catch (RuntimeException malformed) {
            // Do not surface parser exceptions containing protected configuration values.
            throw new ProtectedProfileUnavailable(false);
        } finally {
            VortexCryptoEngine.zeroize(plain);
            VortexCryptoEngine.zeroize(key);
            VortexCryptoEngine.zeroize(iv);
            VortexCryptoEngine.zeroize(ciphertext);
        }
    }

    /**
     * Unseals a locked profile into an off-heap {@link ByteBuffer#allocateDirect(int)}.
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
                T result = gson.fromJson(reader, targetType);
                if (result == null) throw new ProtectedProfileUnavailable(false);
                return result;
            }
        } catch (ProtectedProfileUnavailable failure) {
            throw failure;
        } catch (RuntimeException malformed) {
            throw new ProtectedProfileUnavailable(false);
        } finally {
            VortexCryptoEngine.zeroize(wipeableBytes);
        }
    }
}
