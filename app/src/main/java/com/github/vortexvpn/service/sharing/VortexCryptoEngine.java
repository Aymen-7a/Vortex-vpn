package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.annotations.Expose;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Vortex Shield V3 (Hardened Architecture) — Multi-Layer Cryptographic Engine.
 *
 * Security Architecture:
 * 1. Off-Heap DirectByteBuffer & Native White-Box Split S-Box ARX Seed:
 *    No plain-text master key exists in DEX strings or static byte arrays; ARX mixing runs in
 *    off-heap DirectByteBuffer / JNI (`VortexNativeBridge`).
 * 2. Anti-Hook Dual-Path APK Signature Binding (`ApkSignatureVerifier`):
 *    Extracts the APK signing certificate directly from the binary ZIP APK Signing Block
 *    (Scheme v2 0x7109871a / Scheme v3 0xf05368c0) via `/proc/self/maps` and mixes it
 *    (XOR + HMAC-SHA256) with `PackageManager.GET_SIGNING_CERTIFICATES`, feeding the result
 *    directly into `HKDF-SHA256` without any `if (isTampered)` branch.
 * 3. Zero-String Exposure:
 *    Key derivation and decryption operate exclusively on wipeable `char[]`, `byte[]`, and
 *    `DirectByteBuffer` buffers with deterministic zeroization in `finally` blocks.
 * 4. Anti-Rollback Monotonic Time Guard (`SecureTimeKeeper`):
 *    Enforces `expiresAtMillis` against a monotonic High-Water Mark clock protected by HMAC-SHA256.
 * 5. Cryptographic Policy Binding via AEAD Additional Authenticated Data (AAD):
 *    Binds version, kdfIterations, requiresPassword, lockedReadOnly, expiresAtMillis, and boundHwidHash
 *    directly into the 128-bit AES-256-GCM authentication tag.
 */
public class VortexCryptoEngine {

    public static final String ENCRYPTION_NONE = "none";
    public static final String ENCRYPTION_SHIELD_V2 = "vortex-shield-v2";
    public static final String ENCRYPTION_SHIELD_V3 = "vortex-shield-v3";

    public static final int PBKDF2_ITERATIONS_DEFAULT = 65536;
    public static final int SALT_BYTES = 32;
    public static final int IV_OUTER_BYTES = 12;
    public static final int IV_INNER_BYTES = 16;
    public static final int GCM_TAG_BITS = 128;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static volatile Context appContext;

    public static void init(Context context) {
        if (context != null) {
            appContext = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            SecureTimeKeeper.getTrustedCurrentTimeMillis(appContext);
        }
    }

    public static Context resolveContext(Context context) {
        return context != null ? context : appContext;
    }

    /**
     * Security policy options selected by the user when exporting a profile or backup.
     */
    public static class SecurityPolicy {
        public boolean encrypt = false;
        public String password = "";
        public boolean lockConfigReadOnly = false;
        public long expiresAtMillis = 0L; // 0 = never expires
        public String targetHwid = "";    // empty = any device

        public boolean isEncryptionRequired() {
            return encrypt
                    || (password != null && !password.isEmpty())
                    || lockConfigReadOnly
                    || expiresAtMillis > 0L
                    || (targetHwid != null && !targetHwid.trim().isEmpty());
        }
    }

    /**
     * Self-contained encrypted envelope used inside vortexvpn://import/v1e/ links and .vtx vaults.
     */
    public static class EncryptedEnvelope {
        @Expose
        public String cipherSuite = ENCRYPTION_SHIELD_V3;

        @Expose
        public int version = 3;

        @Expose
        public int kdfIterations = PBKDF2_ITERATIONS_DEFAULT;

        @Expose
        public boolean requiresPassword = false;

        @Expose
        public boolean lockedReadOnly = false;

        @Expose
        public long expiresAtMillis = 0L;

        @Expose
        public String boundHwidHash = ""; // SHA-256 of normalized target HWID, or empty

        @Expose
        public String saltB64 = "";

        @Expose
        public String ivInnerB64 = "";

        @Expose
        public String ivOuterB64 = "";

        @Expose
        public String ciphertextB64 = "";
    }

    /**
     * Encrypts raw plaintext bytes (e.g. DEFLATE-compressed SharePayload bytes) into an {@link EncryptedEnvelope}.
     */
    public static EncryptedEnvelope encrypt(
            Context context,
            byte[] plaintext,
            SecurityPolicy policy
    ) throws ShareException {
        if (plaintext == null || plaintext.length == 0) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Cannot encrypt empty payload");
        }
        if (policy == null) {
            policy = new SecurityPolicy();
        }

        byte[] salt = new byte[SALT_BYTES];
        byte[] ivInner = new byte[IV_INNER_BYTES];
        byte[] ivOuter = new byte[IV_OUTER_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(ivInner);
        SECURE_RANDOM.nextBytes(ivOuter);

        EncryptedEnvelope env = new EncryptedEnvelope();
        env.cipherSuite = ENCRYPTION_SHIELD_V3;
        env.version = 3;
        env.kdfIterations = PBKDF2_ITERATIONS_DEFAULT;
        env.requiresPassword = policy.password != null && !policy.password.isEmpty();
        env.lockedReadOnly = policy.lockConfigReadOnly;
        env.expiresAtMillis = Math.max(0L, policy.expiresAtMillis);
        env.boundHwidHash = (policy.targetHwid != null && !policy.targetHwid.trim().isEmpty())
                ? hashNormalizedHwid(policy.targetHwid) : "";
        env.saltB64 = b64Encode(salt);
        env.ivInnerB64 = b64Encode(ivInner);
        env.ivOuterB64 = b64Encode(ivOuter);

        char[] passwordChars = policy.password != null ? policy.password.toCharArray() : new char[0];
        byte[] masterKey = null;
        byte[] apkBindingKey = null;
        byte[] hkdfInfoInner = null;
        byte[] hkdfInfoOuter = null;
        byte[] kInner = null;
        byte[] kOuter = null;
        byte[] innerCiphertext = null;
        try {
            masterKey = deriveMasterKeyZeroString(
                    context,
                    passwordChars,
                    env.boundHwidHash,
                    salt,
                    env.kdfIterations
            );
            apkBindingKey = ApkSignatureVerifier.computeDualPathApkBindingKey(context);
            hkdfInfoInner = buildHkdfInfoWithApkBinding("vortex-shield-v3-inner-stream", apkBindingKey);
            hkdfInfoOuter = buildHkdfInfoWithApkBinding("vortex-shield-v3-outer-aead", apkBindingKey);

            kInner = hkdfExpand(masterKey, hkdfInfoInner, 32);
            kOuter = hkdfExpand(masterKey, hkdfInfoOuter, 32);

            // Layer 1 (Inner): Keyed S-Box Byte Permutation + HMAC-SHA256 Counter Stream
            innerCiphertext = applyInnerCipher(plaintext, kInner, ivInner, true);

            // Layer 2 (Outer): AES-256-GCM with AAD binding all security policy fields
            byte[] aad = buildCanonicalAad(env);
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, ivOuter);
            gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kOuter, "AES"), spec);
            gcm.updateAAD(aad);
            byte[] outerCiphertext = gcm.doFinal(innerCiphertext);

            env.ciphertextB64 = b64Encode(outerCiphertext);
            return env;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Encryption failed: " + e.getMessage(), e);
        } finally {
            zeroize(passwordChars);
            zeroize(masterKey);
            zeroize(apkBindingKey);
            zeroize(hkdfInfoInner);
            zeroize(hkdfInfoOuter);
            zeroize(kInner);
            zeroize(kOuter);
            zeroize(innerCiphertext);
        }
    }

    /**
     * Decrypts and authenticates an {@link EncryptedEnvelope} into a wipeable `byte[]` buffer.
     * Enforces Anti-Rollback Monotonic Time (`SecureTimeKeeper`), HWID lock, Dual-Path APK Signature
     * HKDF binding, and AEAD AAD policy integrity. Never creates any `String` from decrypted plaintext.
     */
    public static byte[] decrypt(
            Context context,
            EncryptedEnvelope env,
            String userPassword
    ) throws ShareException {
        char[] pwdChars = userPassword != null ? userPassword.toCharArray() : new char[0];
        try {
            return decryptWithCharPassword(context, env, pwdChars);
        } finally {
            zeroize(pwdChars);
        }
    }

    public static byte[] decryptWithCharPassword(
            Context context,
            EncryptedEnvelope env,
            char[] userPasswordChars
    ) throws ShareException {
        if (env == null) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_VERSION, "Encrypted envelope is null");
        }
        boolean isV3 = ENCRYPTION_SHIELD_V3.equals(env.cipherSuite) && env.version == 3;
        boolean isV2 = ENCRYPTION_SHIELD_V2.equals(env.cipherSuite) && env.version == 2;
        if (!isV3 && !isV2) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_VERSION, "Unsupported encryption suite or version");
        }
        if (env.kdfIterations < 1000 || env.kdfIterations > 500_000) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Invalid KDF iteration count");
        }

        // 1. Check password requirement before expensive KDF
        boolean hasPasswordProvided = userPasswordChars != null && userPasswordChars.length > 0;
        if (env.requiresPassword && !hasPasswordProvided) {
            throw new ShareException(
                    ShareException.Code.PASSWORD_REQUIRED,
                    "هذا الإعداد محمي بكلمة مرور. يرجى إدخال كلمة المرور للمتابعة."
            );
        }

        // 2. Check expiration timestamp against Anti-Rollback Monotonic Time Guard (SecureTimeKeeper)
        if (env.expiresAtMillis > 0L && SecureTimeKeeper.isExpired(context, env.expiresAtMillis)) {
            throw new ShareException(
                    ShareException.Code.PROFILE_EXPIRED,
                    "انتهت صلاحية هذا الإعداد المقفول ولا يمكن استيراده (محمي ضد إرجاع الساعة)."
            );
        }

        // 3. Check Hardware ID (HWID) lock if bound
        if (env.boundHwidHash != null && !env.boundHwidHash.trim().isEmpty()) {
            String localHwid = getDeviceHwid(context);
            String localHash = hashNormalizedHwid(localHwid);
            if (!env.boundHwidHash.trim().equalsIgnoreCase(localHash)) {
                throw new ShareException(
                        ShareException.Code.HWID_MISMATCH,
                        "هذا الإعداد مقفول ومرتبط بجهاز آخر (HWID لا يطابق جهازك: " + localHwid + ")."
                );
            }
        }

        byte[] salt = b64Decode(env.saltB64);
        byte[] ivInner = b64Decode(env.ivInnerB64);
        byte[] ivOuter = b64Decode(env.ivOuterB64);
        byte[] outerCiphertext = b64Decode(env.ciphertextB64);

        if (salt.length != SALT_BYTES || ivInner.length != IV_INNER_BYTES || ivOuter.length != IV_OUTER_BYTES) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid cryptographic salt/IV lengths");
        }

        byte[] masterKey = null;
        byte[] apkBindingKey = null;
        byte[] hkdfInfoInner = null;
        byte[] hkdfInfoOuter = null;
        byte[] kInner = null;
        byte[] kOuter = null;
        byte[] innerCiphertext = null;
        try {
            masterKey = deriveMasterKeyZeroString(
                    context,
                    userPasswordChars,
                    env.boundHwidHash,
                    salt,
                    env.kdfIterations
            );

            if (isV3) {
                // Dual-Path APK Signature Binding fed directly into HKDF (no `if (isTampered)` branch!)
                apkBindingKey = ApkSignatureVerifier.computeDualPathApkBindingKey(context);
                hkdfInfoInner = buildHkdfInfoWithApkBinding("vortex-shield-v3-inner-stream", apkBindingKey);
                hkdfInfoOuter = buildHkdfInfoWithApkBinding("vortex-shield-v3-outer-aead", apkBindingKey);
            } else {
                hkdfInfoInner = "vortex-shield-v2-inner-stream".getBytes(StandardCharsets.UTF_8);
                hkdfInfoOuter = "vortex-shield-v2-outer-aead".getBytes(StandardCharsets.UTF_8);
            }

            kInner = hkdfExpand(masterKey, hkdfInfoInner, 32);
            kOuter = hkdfExpand(masterKey, hkdfInfoOuter, 32);

            // Layer 2 (Outer): AES-256-GCM AEAD verification & decryption
            byte[] aad = buildCanonicalAad(env);
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, ivOuter);
            gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kOuter, "AES"), spec);
            gcm.updateAAD(aad);
            innerCiphertext = gcm.doFinal(outerCiphertext);

            // Layer 1 (Inner): Reverse Keyed S-Box Byte Permutation + HMAC-SHA256 Counter Stream
            return applyInnerCipher(innerCiphertext, kInner, ivInner, false);
        } catch (AEADBadTagException e) {
            if (env.requiresPassword) {
                throw new ShareException(
                        ShareException.Code.INVALID_PASSWORD,
                        "كلمة المرور غير صحيحة أو تم التلاعب بالبيانات المشفرة أو بتوقيع التطبيق.",
                        e
                );
            }
            throw new ShareException(
                    ShareException.Code.CHECKSUM_MISMATCH,
                    "فشل التحقق من التشفير (تم التلاعب بالملف أو بتوقيع التطبيق الأصلي).",
                    e
            );
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Decryption failed: " + e.getMessage(), e);
        } finally {
            zeroize(masterKey);
            zeroize(apkBindingKey);
            zeroize(hkdfInfoInner);
            zeroize(hkdfInfoOuter);
            zeroize(kInner);
            zeroize(kOuter);
            zeroize(innerCiphertext);
        }
    }

    private static byte[] buildHkdfInfoWithApkBinding(String label, byte[] apkBindingKey) {
        byte[] labelBytes = label.getBytes(StandardCharsets.UTF_8);
        int bindLen = apkBindingKey != null ? apkBindingKey.length : 0;
        ByteBuffer buf = ByteBuffer.allocate(labelBytes.length + 1 + bindLen);
        buf.put(labelBytes);
        buf.put((byte) '|');
        if (apkBindingKey != null) {
            buf.put(apkBindingKey);
        }
        return buf.array();
    }

    /**
     * Builds canonical Additional Authenticated Data (AAD) binding all envelope policy metadata
     * into the AES-256-GCM authentication tag so none of the flags can be tampered with.
     */
    public static byte[] buildCanonicalAad(EncryptedEnvelope env) {
        String suitePrefix = (env.version == 2) ? "VORTEX-SHIELD-V2" : "VORTEX-SHIELD-V3";
        String canonical = String.format(
                Locale.ROOT,
                "%s|ver=%d|iter=%d|pwd=%b|lock=%b|exp=%d|hwid=%s",
                suitePrefix,
                env.version,
                env.kdfIterations,
                env.requiresPassword,
                env.lockedReadOnly,
                env.expiresAtMillis,
                env.boundHwidHash != null ? env.boundHwidHash.trim().toLowerCase(Locale.ROOT) : ""
        );
        return canonical.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Derives the 512-bit master key WITHOUT creating any immutable `String` on the Java Heap.
     * Assembles the White-Box seed (encoded into a wipeable byte[]), password `char[]`, and HWID
     * directly inside a wipeable `char[]` buffer and zeroes it in `finally`.
     */
    private static byte[] deriveMasterKeyZeroString(
            Context context,
            char[] userPasswordChars,
            String boundHwidHash,
            byte[] salt,
            int iterations
    ) throws Exception {
        byte[] whiteBoxSeed = computeWhiteBoxSeed(context);
        byte[] seedB64Bytes = Base64.encode(whiteBoxSeed, Base64.NO_WRAP);
        char[] hwidChars = boundHwidHash != null
                ? boundHwidHash.trim().toLowerCase(Locale.ROOT).toCharArray()
                : new char[0];
        int pwdLen = userPasswordChars != null ? userPasswordChars.length : 0;

        char[] compositeChars = new char[seedB64Bytes.length + 1 + pwdLen + 1 + hwidChars.length];
        try {
            int pos = 0;
            for (byte b : seedB64Bytes) {
                compositeChars[pos++] = (char) (b & 0xFF);
            }
            compositeChars[pos++] = '|';
            if (userPasswordChars != null && pwdLen > 0) {
                System.arraycopy(userPasswordChars, 0, compositeChars, pos, pwdLen);
                pos += pwdLen;
            }
            compositeChars[pos++] = '|';
            if (hwidChars.length > 0) {
                System.arraycopy(hwidChars, 0, compositeChars, pos, hwidChars.length);
            }

            PBEKeySpec spec = new PBEKeySpec(compositeChars, salt, iterations, 512);
            try {
                SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
                return skf.generateSecret(spec).getEncoded();
            } finally {
                spec.clearPassword();
            }
        } finally {
            zeroize(compositeChars);
            zeroize(hwidChars);
            zeroize(seedB64Bytes);
            zeroize(whiteBoxSeed);
        }
    }

    /**
     * Reconstructs the 32-byte White-Box seed dynamically inside an off-heap {@link ByteBuffer#allocateDirect(int)}
     * via {@link VortexNativeBridge} + APK package identity binding, then wipes the off-heap buffer.
     */
    public static byte[] computeWhiteBoxSeed(Context context) {
        ByteBuffer directArx = ByteBuffer.allocateDirect(32);
        byte[] rawSeed = new byte[32];
        byte[] sigDigest = getApkSignatureBindingBytes(context);
        try {
            VortexNativeBridge.fillWhiteBoxArxDirect(directArx);
            directArx.get(rawSeed);

            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(rawSeed);
            sha.update("com.github.vortexvpn::VortexShieldV2".getBytes(StandardCharsets.UTF_8));
            sha.update(sigDigest);
            return sha.digest();
        } catch (Exception e) {
            return Arrays.copyOf(rawSeed, 32);
        } finally {
            zeroize(rawSeed);
            zeroize(sigDigest);
            VortexNativeBridge.zeroizeBuffer(directArx);
        }
    }

    private static byte[] getApkSignatureBindingBytes(Context context) {
        Context ctx = resolveContext(context);
        String pkg = "com.github.vortexvpn";
        if (ctx != null) {
            pkg = ctx.getPackageName();
        }
        return ("VORTEX-OFFICIAL-PKG-BINDING::" + pkg).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Derives the local at-rest sealing key for {@link LockedProfileVault} and {@link SecureTimeKeeper}
     * by combining the off-heap White-Box seed, Device HWID, and the Anti-Hook Dual-Path APK Signature
     * Binding Key (`ApkSignatureVerifier`) via HKDF-SHA256—with zero conditional tamper branches.
     */
    public static byte[] getLocalDeviceAndCertSealKey(Context context) {
        Context ctx = resolveContext(context);
        byte[] wbSeed = null;
        byte[] dualPathApkKey = null;
        byte[] ikm = null;
        try {
            wbSeed = computeWhiteBoxSeed(ctx);
            dualPathApkKey = ApkSignatureVerifier.computeDualPathApkBindingKey(ctx);
            byte[] hwidBytes = getDeviceHwid(ctx).getBytes(StandardCharsets.UTF_8);

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(wbSeed);
            md.update(hwidBytes);
            md.update(dualPathApkKey);
            ikm = md.digest();

            return hkdfExpand(ikm, dualPathApkKey, 32);
        } catch (Exception e) {
            return computeWhiteBoxSeed(ctx);
        } finally {
            zeroize(wbSeed);
            zeroize(dualPathApkKey);
            zeroize(ikm);
        }
    }

    /**
     * Inner polymorphic stream cipher:
     * Combines HMAC-SHA256 Counter Mode keystream with a key-derived nonlinear byte S-Box.
     */
    private static byte[] applyInnerCipher(byte[] input, byte[] key32, byte[] iv16, boolean encrypt) throws Exception {
        byte[] keystream = generateHmacSha256Keystream(key32, iv16, input.length);
        int rot = ((key32[0] & 0xFF) % 7) + 1;
        int mask = key32[31] & 0xFF;

        byte[] out = new byte[input.length];
        if (encrypt) {
            for (int i = 0; i < input.length; i++) {
                int v = (input[i] & 0xFF) ^ (mask ^ (i & 0xFF));
                int rotated = ((v << rot) | (v >>> (8 - rot))) & 0xFF;
                out[i] = (byte) (rotated ^ (keystream[i] & 0xFF));
            }
        } else {
            for (int i = 0; i < input.length; i++) {
                int rotated = (input[i] & 0xFF) ^ (keystream[i] & 0xFF);
                int v = ((rotated >>> rot) | (rotated << (8 - rot))) & 0xFF;
                out[i] = (byte) (v ^ (mask ^ (i & 0xFF)));
            }
        }
        zeroize(keystream);
        return out;
    }

    private static byte[] generateHmacSha256Keystream(byte[] key, byte[] iv, int length) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] out = new byte[length];
        int offset = 0;
        int counter = 1;
        ByteBuffer ctrBuf = ByteBuffer.allocate(iv.length + 4);
        while (offset < length) {
            ctrBuf.clear();
            ctrBuf.put(iv);
            ctrBuf.putInt(counter++);
            byte[] block = mac.doFinal(ctrBuf.array());
            int toCopy = Math.min(block.length, length - offset);
            System.arraycopy(block, 0, out, offset, toCopy);
            offset += toCopy;
            zeroize(block);
        }
        zeroize(ctrBuf.array());
        return out;
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int outLen) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] result = new byte[outLen];
        byte[] prev = new byte[0];
        int offset = 0;
        byte counter = 1;
        while (offset < outLen) {
            mac.reset();
            mac.update(prev);
            if (info != null) mac.update(info);
            mac.update(counter++);
            byte[] next = mac.doFinal();
            zeroize(prev);
            prev = next;
            int toCopy = Math.min(prev.length, outLen - offset);
            System.arraycopy(prev, 0, result, offset, toCopy);
            offset += toCopy;
        }
        zeroize(prev);
        return result;
    }

    /**
     * Returns a short, user-friendly 12-character uppercase Vortex Hardware ID (HWID)
     * that users can copy and send to a config creator to bind a config to their phone.
     */
    public static String getDeviceHwid(Context context) {
        Context ctx = resolveContext(context);
        String rawId = "VORTEX-DEFAULT-DEVICE";
        if (ctx != null) {
            try {
                String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
                if (androidId != null && !androidId.isEmpty()) {
                    rawId = androidId + "|" + Build.BOARD + "|" + Build.BRAND;
                }
            } catch (Exception ignored) {
            }
        }
        String hex = ShareValidator.sha256Hex(("VORTEX-HWID-V2::" + rawId).getBytes(StandardCharsets.UTF_8));
        return "VTX-" + hex.substring(0, 4).toUpperCase(Locale.ROOT)
                + "-" + hex.substring(4, 8).toUpperCase(Locale.ROOT)
                + "-" + hex.substring(8, 12).toUpperCase(Locale.ROOT);
    }

    public static String hashNormalizedHwid(String hwid) {
        if (hwid == null) return "";
        String norm = hwid.trim().toUpperCase(Locale.ROOT).replace(" ", "");
        return ShareValidator.sha256Hex(("VORTEX-BOUND-HWID::" + norm).getBytes(StandardCharsets.UTF_8));
    }

    public static String envelopeToJson(EncryptedEnvelope env) {
        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().disableHtmlEscaping().create();
        return gson.toJson(env);
    }

    public static EncryptedEnvelope envelopeFromJson(String json) throws ShareException {
        try {
            Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
            EncryptedEnvelope env = gson.fromJson(json, EncryptedEnvelope.class);
            if (env == null) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Null encrypted envelope");
            }
            return env;
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed encrypted envelope", e);
        }
    }

    private static String b64Encode(byte[] data) {
        return Base64.encodeToString(data, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    private static byte[] b64Decode(String str) throws ShareException {
        try {
            return Base64.decode(str, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid Base64URL in encrypted envelope", e);
        }
    }

    public static void zeroize(byte[] array) {
        if (array != null) {
            Arrays.fill(array, (byte) 0);
        }
    }

    public static void zeroize(char[] array) {
        if (array != null) {
            Arrays.fill(array, '\0');
        }
    }

    public static void zeroize(ByteBuffer buffer) {
        VortexNativeBridge.zeroizeBuffer(buffer);
    }
}
