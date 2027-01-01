package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.lang.reflect.Type;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Set;

import java.io.IOException;
import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Device-local locked profiles. Each configuration has its own random data key
 * wrapped by AndroidKeyStore. Only the small key goes through the Keystore IPC.
 * Ordinary configurations never require a device key or a trusted publisher.
 */
public class LockedProfileVault {

    private static final String KEY_LOCKED = "vortexLocked";
    private static final String KEY_EXPIRES_AT = "vortexExpiresAt";
    private static final String KEY_CREATED_AT = "vortexCreatedAt";
    private static final String KEY_SEALED_BLOB = "vortexSealed";
    private static final String KEY_SEAL_IV = "vortexSealIv";
    private static final String KEY_DEVICE = "vortexKeystore";
    private static final int NONCE_BYTES = VortexCryptoEngine.NONCE_BYTES;
    private static final int TAG_BITS = VortexCryptoEngine.TAG_BITS;
    private static final int KEY_BYTES = 32;
    private static final int BASE64_FLAGS = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    private static final Set<String> CURRENT_VAULT_FIELDS = Set.of(
            "protocol", KEY_DEVICE, KEY_LOCKED, KEY_EXPIRES_AT, KEY_CREATED_AT, KEY_SEAL_IV, KEY_SEALED_BLOB);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static final class ProtectedProfileUnavailable extends IllegalStateException {
        public final boolean expired;

        private ProtectedProfileUnavailable(boolean expired) {
            super(expired ? "Protected profile expired." : "Protected profile could not be authenticated.");
            this.expired = expired;
        }
    }

    static boolean hasVaultFields(JsonObject object) {
        return object.has(KEY_DEVICE) || object.has(KEY_LOCKED) || object.has(KEY_SEALED_BLOB) || object.has(KEY_SEAL_IV)
                || object.has(KEY_EXPIRES_AT) || object.has(KEY_CREATED_AT);
    }

    private static boolean hasSealedEnvelope(JsonObject wrapper) {
        JsonElement lock = wrapper.get(KEY_LOCKED);
        return lock != null && lock.isJsonPrimitive() && lock.getAsJsonPrimitive().isBoolean()
                && lock.getAsBoolean() && wrapper.keySet().equals(CURRENT_VAULT_FIELDS);
    }

    // Only wrappers produced during preview may enter storage. Reject mixed plaintext/encrypted fields.
    static boolean isSealedForImport(String json, String protocol, long expiresAt) {
        try {
            JsonObject wrapper = JsonParser.parseString(json).getAsJsonObject();
            return hasSealedEnvelope(wrapper)
                    && wrapper.get("protocol").getAsString().equalsIgnoreCase(protocol)
                    && wrapper.get(KEY_EXPIRES_AT).getAsLong() == expiresAt;
        } catch (RuntimeException invalid) {
            return false;
        }
    }

    public static boolean isLockedConfig(String configJson) {
        if (configJson == null || !(configJson.contains(KEY_DEVICE) || configJson.contains(KEY_LOCKED) || configJson.contains(KEY_SEALED_BLOB)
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

    private static byte[] authenticatedPolicy(String protocol, long expires, long created) {
        return ("Vortex/V6/vault|" + protocol + "|" + expires + "|" + created).getBytes(StandardCharsets.UTF_8);
    }

    private static Cipher dataCipher(int mode, byte[] key, byte[] nonce, byte[] policy)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(policy);
        return cipher;
    }

    private static byte[] deviceKeyOperation(Context context, byte[] data, byte[] policy, boolean wrap)
            throws GeneralSecurityException, IOException, ShareException {
        byte[] signer = VortexCryptoEngine.verifiedPublisher(context);
        byte[] build = null;
        byte[] binding = null;
        try {
            build = VortexNativeBridge.getCompiledBuildSecretDigest();
            if (build == null || build.length != KEY_BYTES) throw new GeneralSecurityException();
            binding = VortexNativeBridge.rawSha256(
                    "Vortex/V6/vault".getBytes(StandardCharsets.US_ASCII), signer, build, policy);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            if (wrap) {
                // AndroidKeyStore generates a fresh IV. A requested IV is never used for encryption.
                cipher.init(Cipher.ENCRYPT_MODE, DeviceVaultKey.load(true));
            } else {
                if (data.length != NONCE_BYTES + KEY_BYTES + TAG_BITS / 8) throw new GeneralSecurityException();
                cipher.init(Cipher.DECRYPT_MODE, DeviceVaultKey.load(false),
                        new GCMParameterSpec(TAG_BITS, data, 0, NONCE_BYTES));
            }
            cipher.updateAAD(binding);
            if (!wrap) return cipher.doFinal(data, NONCE_BYTES, data.length - NONCE_BYTES);
            byte[] iv = cipher.getIV();
            byte[] wrapped = cipher.doFinal(data);
            if (iv.length != NONCE_BYTES || wrapped.length != KEY_BYTES + TAG_BITS / 8) {
                throw new GeneralSecurityException();
            }
            return ByteBuffer.allocate(iv.length + wrapped.length).put(iv).put(wrapped).array();
        } finally {
            VortexCryptoEngine.zeroize(signer);
            VortexCryptoEngine.zeroize(build);
            VortexCryptoEngine.zeroize(binding);
        }
    }

    public static String sealConfigBytesForAtRestStorage(
            Context context, String protocol, byte[] rawConfigUtf8Bytes, long expiresAtMillis
    ) throws ShareException {
        if (rawConfigUtf8Bytes == null || rawConfigUtf8Bytes.length == 0 || protocol == null
                || protocol.trim().isEmpty() || expiresAtMillis < 0L) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid profile.");
        }
        byte[] key = new byte[KEY_BYTES];
        byte[] ciphertext = null;
        byte[] wrapped = null;
        try {
            String proto = protocol.toLowerCase(Locale.ROOT);
            long created = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
            byte[] policy = authenticatedPolicy(proto, expiresAtMillis, created);
            SECURE_RANDOM.nextBytes(key);
            wrapped = deviceKeyOperation(context, key, policy, true);
            byte[] iv = new byte[NONCE_BYTES];
            SECURE_RANDOM.nextBytes(iv);
            ciphertext = dataCipher(Cipher.ENCRYPT_MODE, key, iv, policy).doFinal(rawConfigUtf8Bytes);
            JsonObject wrapper = new JsonObject();
            wrapper.addProperty("protocol", proto);
            wrapper.addProperty(KEY_LOCKED, true);
            wrapper.addProperty(KEY_EXPIRES_AT, expiresAtMillis);
            wrapper.addProperty(KEY_CREATED_AT, created);
            wrapper.addProperty(KEY_DEVICE, Base64.encodeToString(wrapped, BASE64_FLAGS));
            wrapper.addProperty(KEY_SEAL_IV, Base64.encodeToString(iv, BASE64_FLAGS));
            wrapper.addProperty(KEY_SEALED_BLOB, Base64.encodeToString(ciphertext, BASE64_FLAGS));
            return wrapper.toString();
        } catch (GeneralSecurityException | IOException | RuntimeException error) {
            throw new ShareException(ShareException.Code.DEVICE_KEY_UNAVAILABLE, "Could not store a locked profile.");
        } finally {
            VortexCryptoEngine.zeroize(key);
            VortexCryptoEngine.zeroize(ciphertext);
            VortexCryptoEngine.zeroize(wrapped);
        }
    }

    private static byte[] readField(JsonObject wrapper, String name) {
        String encoded = wrapper.get(name).getAsString();
        byte[] bytes = Base64.decode(encoded, BASE64_FLAGS);
        if (!Base64.encodeToString(bytes, BASE64_FLAGS).equals(encoded)) {
            throw new ProtectedProfileUnavailable(false);
        }
        return bytes;
    }

    /** Caller owns the returned buffer and must wipe it after use. */
    public static byte[] unsealToWipeableBytes(Context context, String configJson) {
        if (!isLockedConfig(configJson)) {
            return configJson != null ? configJson.getBytes(StandardCharsets.UTF_8) : new byte[0];
        }
        byte[] key = null;
        byte[] plain = null;
        try {
            JsonObject wrapper = JsonParser.parseString(configJson).getAsJsonObject();
            if (!hasSealedEnvelope(wrapper)) throw new ProtectedProfileUnavailable(false);
            String proto = wrapper.get("protocol").getAsString();
            long expires = wrapper.get(KEY_EXPIRES_AT).getAsLong();
            long created = wrapper.get(KEY_CREATED_AT).getAsLong();
            if (expires < 0L || created <= 0L) throw new ProtectedProfileUnavailable(false);
            byte[] iv = readField(wrapper, KEY_SEAL_IV);
            byte[] ciphertext = readField(wrapper, KEY_SEALED_BLOB);
            if (iv.length != NONCE_BYTES || ciphertext.length <= TAG_BITS / 8) {
                throw new ProtectedProfileUnavailable(false);
            }
            byte[] policy = authenticatedPolicy(proto, expires, created);
            key = deviceKeyOperation(context, readField(wrapper, KEY_DEVICE), policy, false);
            if (key.length != KEY_BYTES) throw new ProtectedProfileUnavailable(false);
            if (SecureTimeKeeper.isExpiredReadOnly(context, expires, created)) {
                throw new ProtectedProfileUnavailable(true);
            }
            plain = dataCipher(Cipher.DECRYPT_MODE, key, iv, policy).doFinal(ciphertext);
            if (SecureTimeKeeper.isExpired(context, expires, created)) {
                throw new ProtectedProfileUnavailable(true);
            }
            byte[] result = plain;
            plain = null;
            return result;
        } catch (ProtectedProfileUnavailable failure) {
            throw failure;
        } catch (GeneralSecurityException | IOException | ShareException | RuntimeException error) {
            throw new ProtectedProfileUnavailable(false);
        } finally {
            VortexCryptoEngine.zeroize(plain);
            VortexCryptoEngine.zeroize(key);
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
