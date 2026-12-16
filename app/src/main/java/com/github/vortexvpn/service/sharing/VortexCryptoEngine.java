package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.provider.Settings;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.annotations.Expose;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/**
 * Vortex Shield V4 (Zero-Source-Trust & Anti-Frida Native Hardening) —
 * Multi-Layer Cryptographic Engine.
 *
 * Security Architecture:
 * 1. Build-Time Polymorphic Secret & MBA White-Box ARX Seed (`VORTEX_BUILD_SECRET_HEX`):
 *    Uses untracked build-time generated S-Boxes, ARX tables, and Mixed Boolean-Arithmetic (MBA)
 *    combiners (`vortex_generated_polymorphic.h` / `VortexPolymorphicGenerated`) so reading the
 *    public GitHub source code cannot reproduce the official release binary's key schedule.
 * 2. Zero `javax.crypto.Cipher` / `SecretKeySpec` Exposure:
 *    Executes PBKDF2, HKDF-SHA256, HMAC-SHA256, Polymorphic S-Box Stream, and AES-256-GCM AEAD
 *    entirely via `VortexNativeBridge` (`libvortex_shield.so` C++ / register arithmetic) without
 *    ever instantiating `javax.crypto.Cipher` or `javax.crypto.spec.SecretKeySpec`.
 * 3. Native Syscall & RAM Integrity Entanglement (`ApkSignatureVerifier` + `VortexNativeBridge`):
 *    Mixes `/proc/self/status` (`TracerPid`), `/proc/self/maps` (Frida/Xposed/Zygisk scan),
 *    `.text` prologue integrity, and Dual-Path APK Signing Block (v2/v3) digest directly into HKDF
 *    with ZERO `if (isHooked)` branches.
 * 4. Anti-Rollback & Anti-Clear-Data Monotonic Time Guard (`SecureTimeKeeper`):
 *    Enforces `expiresAtMillis` against a monotonic High-Water Mark AND an immutable build/envelope
 *    `createdAtMillis` floor authenticated inside the AEAD AAD.
 */
public class VortexCryptoEngine {

    public static final String ENCRYPTION_NONE = "none";
    public static final String ENCRYPTION_SHIELD_V2 = "vortex-shield-v2";
    public static final String ENCRYPTION_SHIELD_V3 = "vortex-shield-v3";
    public static final String ENCRYPTION_SHIELD_V4 = "vortex-shield-v4";
    public static final String ENCRYPTION_SHIELD_V5 = "vortex-shield-v5";

    public static final String CONTEXT_DEFAULT = "DEFAULT";
    public static final String CONTEXT_FILE = "FILE-CONTEXT";
    public static final String CONTEXT_CONFIG = "CONFIG-CONTEXT";

    public static final int PBKDF2_ITERATIONS_DEFAULT = 10000;
    public static final int SALT_BYTES = 32;
    public static final int IV_OUTER_BYTES = 12;
    public static final int IV_INNER_BYTES = 16;
    public static final int GCM_TAG_BITS = 128;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static volatile Context appContext;

    private static volatile VortexNativeBridge.PolymorphicShieldVerificationReport lastStartupReport;

    public static void init(Context context) {
        if (context != null) {
            appContext = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            SecureTimeKeeper.getTrustedCurrentTimeMillis(appContext);
        }
        lastStartupReport = VortexNativeBridge.verifyPolymorphicShieldStartupIntegrity();
    }

    public static VortexNativeBridge.PolymorphicShieldVerificationReport getLastStartupReport() {
        return lastStartupReport;
    }

    public static Context resolveContext(Context context) {
        return context != null ? context : appContext;
    }

    /** Security gate for file/link cryptography only, never for the running VPN or local vault. */
    public static void requireShareIntegrity(Context context) throws ShareException {
        if (lastStartupReport == null) {
            synchronized (VortexCryptoEngine.class) {
                if (lastStartupReport == null) {
                    lastStartupReport = VortexNativeBridge.verifyPolymorphicShieldStartupIntegrity();
                }
            }
        }
        if (VortexNativeBridge.hasConfirmedShareParameterFailure()
                || hasConfirmedApkSignerMismatch(resolveContext(context))) {
            throw new ShareException(ShareException.Code.INTEGRITY_CHECK_FAILED,
                    "App integrity could not be verified for encrypted sharing.");
        }
    }

    private static boolean hasConfirmedApkSignerMismatch(Context context) {
        if (context == null) return false;
        byte[] diskSigner = null;
        try {
            PackageInfo installed = context.getPackageManager().getPackageInfo(
                    context.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
            if (installed.signingInfo == null || context.getApplicationInfo().sourceDir == null) return false;
            Signature[] activeSigners = installed.signingInfo.getApkContentsSigners();
            if (activeSigners == null || activeSigners.length == 0) return false;
            diskSigner = ApkSignatureVerifier.extractSignerCertFromApkFile(
                    new File(context.getApplicationInfo().sourceDir));
            if (diskSigner == null || !ApkSignatureVerifier.isPlausibleX509CertBytes(diskSigner)) return false;
            for (Signature signer : activeSigners) {
                if (signer == null) return false;
                byte[] candidate = signer.toByteArray();
                try {
                    if (!ApkSignatureVerifier.isPlausibleX509CertBytes(candidate)) return false;
                    if (Arrays.equals(diskSigner, candidate)) return false;
                } finally {
                    zeroize(candidate);
                }
            }
            return true;
        } catch (Exception unavailable) {
            // Unsupported signing format, missing read or uninitialized test context is not a mismatch.
            return false;
        } finally {
            zeroize(diskSigner);
        }
    }

    /**
     * Security policy options selected by the user when exporting a profile or backup.
     */
    public static class SecurityPolicy {
        public boolean encrypt = false;
        public String password = "";
        public boolean lockConfigReadOnly = false;
        public long expiresAtMillis = 0L; // 0 = never expires
        public transient long presetDurationMillis = 0L; // relative duration resolved after network time sync
        public String targetHwid = "";    // empty = any device
        public int envelopeVersion = 3;   // 3 (default V3/V4 compatible), 4, or 5 (explicit V5 domain-separated)
        public String domainContext = CONTEXT_DEFAULT;

        public boolean isEncryptionRequired() {
            return encrypt
                    || (password != null && !password.isEmpty())
                    || lockConfigReadOnly
                    || expiresAtMillis > 0L
                    || presetDurationMillis > 0L
                    || (targetHwid != null && !targetHwid.trim().isEmpty());
        }
    }

    static void resolvePolicyPresetExpiry(Context context, SecurityPolicy policy) {
        if (policy != null && policy.presetDurationMillis > 0L) {
            long trustedNow = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
            policy.expiresAtMillis = trustedNow + policy.presetDurationMillis;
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
        public long createdAtMillis = 0L;

        @Expose
        public String boundHwidHash = ""; // SHA-256 of normalized target HWID, or empty

        @Expose
        public String buildMarkerB64 = ""; // Public non-secret HKDF build marker (VORTEX/V4/BUILD-MARKER)

        @Expose
        public String domainContext = "";  // FILE-CONTEXT or CONFIG-CONTEXT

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
     * Encrypts raw plaintext bytes into a V5 domain-separated {@link EncryptedEnvelope}.
     */
    public static EncryptedEnvelope encryptV5(
            Context context,
            byte[] plaintext,
            SecurityPolicy basePolicy,
            String domainContext
    ) throws ShareException {
        SecurityPolicy v5Policy = new SecurityPolicy();
        if (basePolicy != null) {
            v5Policy.encrypt = basePolicy.encrypt;
            v5Policy.password = basePolicy.password;
            v5Policy.lockConfigReadOnly = basePolicy.lockConfigReadOnly;
            v5Policy.expiresAtMillis = basePolicy.expiresAtMillis;
            v5Policy.targetHwid = basePolicy.targetHwid;
        } else {
            v5Policy.encrypt = true;
        }
        v5Policy.envelopeVersion = 5;
        v5Policy.domainContext = (domainContext != null && !domainContext.trim().isEmpty())
                ? domainContext.trim() : CONTEXT_CONFIG;
        return encrypt(context, plaintext, v5Policy);
    }

    /**
     * Optional, non-destructive migration helper: decrypts and authenticates a legacy (V2/V3/V4)
     * envelope first, and only after full verification re-encrypts the plaintext into a V5 envelope.
     */
    public static EncryptedEnvelope upgradeEnvelopeToV5IfNeeded(
            Context context,
            EncryptedEnvelope legacyEnv,
            String password,
            SecurityPolicy newPolicy,
            String domainContext
    ) throws ShareException {
        byte[] verifiedPlaintext = null;
        try {
            verifiedPlaintext = decrypt(context, legacyEnv, password);
            return encryptV5(context, verifiedPlaintext, newPolicy, domainContext);
        } finally {
            zeroize(verifiedPlaintext);
        }
    }

    /**
     * Encrypts raw plaintext bytes into an {@link EncryptedEnvelope} using the Native-Only AEAD engine.
     */
    public static EncryptedEnvelope encrypt(
            Context context,
            byte[] plaintext,
            SecurityPolicy policy
    ) throws ShareException {
        if (plaintext == null || plaintext.length == 0) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Cannot encrypt empty payload");
        }
        requireShareIntegrity(context);
        if (policy == null) {
            policy = new SecurityPolicy();
        }

        byte[] salt = new byte[SALT_BYTES];
        byte[] ivInner = new byte[IV_INNER_BYTES];
        byte[] ivOuter = new byte[IV_OUTER_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(ivInner);
        SECURE_RANDOM.nextBytes(ivOuter);
        while (Arrays.equals(Arrays.copyOf(ivInner, IV_OUTER_BYTES), ivOuter)) {
            SECURE_RANDOM.nextBytes(ivOuter);
        }

        EncryptedEnvelope env = new EncryptedEnvelope();
        if (policy.envelopeVersion == 5) {
            env.cipherSuite = ENCRYPTION_SHIELD_V5;
            env.version = 5;
            env.buildMarkerB64 = b64Encode(VortexPolymorphicGenerated.BUILD_MARKER);
            env.domainContext = (policy.domainContext != null && !policy.domainContext.trim().isEmpty())
                    ? policy.domainContext.trim() : CONTEXT_CONFIG;
        } else if (policy.envelopeVersion == 4) {
            env.cipherSuite = ENCRYPTION_SHIELD_V4;
            env.version = 4;
        } else {
            env.cipherSuite = ENCRYPTION_SHIELD_V3;
            env.version = 3;
        }
        resolvePolicyPresetExpiry(context, policy);
        env.kdfIterations = PBKDF2_ITERATIONS_DEFAULT;
        env.requiresPassword = policy.password != null && !policy.password.isEmpty();
        env.lockedReadOnly = policy.lockConfigReadOnly;
        env.expiresAtMillis = Math.max(0L, policy.expiresAtMillis);
        env.createdAtMillis = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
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
            if (env.version == 5) {
                byte[] ctxDomainKey = CONTEXT_FILE.equalsIgnoreCase(env.domainContext)
                        ? VortexNativeBridge.getCompiledFileContextDomainKey()
                        : VortexNativeBridge.getCompiledConfigContextDomainKey();
                byte[] innerDomainKey = VortexNativeBridge.getCompiledInnerStreamDomainKey();
                byte[] outerDomainKey = VortexNativeBridge.getCompiledOuterAeadDomainKey();
                try {
                    hkdfInfoInner = buildV5DomainHkdfInfo(
                            VortexBuildSecretDeriver.DOMAIN_INNER_STREAM,
                            innerDomainKey,
                            ctxDomainKey,
                            apkBindingKey
                    );
                    hkdfInfoOuter = buildV5DomainHkdfInfo(
                            VortexBuildSecretDeriver.DOMAIN_OUTER_AEAD,
                            outerDomainKey,
                            ctxDomainKey,
                            apkBindingKey
                    );
                } finally {
                    zeroize(ctxDomainKey);
                    zeroize(innerDomainKey);
                    zeroize(outerDomainKey);
                }
            } else {
                hkdfInfoInner = buildHkdfInfoWithApkBinding("vortex-shield-v4-inner-stream", apkBindingKey);
                hkdfInfoOuter = buildHkdfInfoWithApkBinding("vortex-shield-v4-outer-aead", apkBindingKey);
            }

            if (env.version == 5) {
                stretchV5MasterKeyInPlace(masterKey, salt, apkBindingKey);
            }

            kInner = hkdfExpand(masterKey, hkdfInfoInner, 32);
            kOuter = hkdfExpand(masterKey, hkdfInfoOuter, 32);

            if (env.version == 5) {
                byte[] feistelInner = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                        kInner,
                        salt,
                        VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY
                );
                byte[] feistelOuter = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                        kOuter,
                        salt,
                        VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY
                );
                zeroize(kInner);
                zeroize(kOuter);
                kInner = feistelInner;
                kOuter = feistelOuter;

                // Layer 1 (V5 Coupled Inner): Double Polymorphic S-Box + Ciphertext Feedback (CFB/ARX) Stream
                innerCiphertext = applyV5CoupledInnerCipher(plaintext, kInner, ivInner, true);
            } else {
                // Layer 1 (Legacy V3/V4 Inner): Polymorphic Build-Secret S-Box + HMAC-SHA256 Counter Stream
                innerCiphertext = applyInnerCipher(plaintext, kInner, ivInner, true, true);
            }

            // Layer 2 (Outer): 4-Way Split-Key White-Box Masking + Native Triple-Cascade AEAD
            byte[] aad = (env.version == 5)
                    ? buildCanonicalAadWithKeyCommitment(env, kInner, kOuter, salt, ivInner, ivOuter)
                    : buildCanonicalAad(env);
            byte[] outerCiphertext;
            try (VortexNativeBridge.SplitKeySession splitOuter = new VortexNativeBridge.SplitKeySession(kOuter)) {
                outerCiphertext = splitOuter.seal(ivOuter, aad, innerCiphertext);
            } finally {
                zeroize(aad);
            }

            env.ciphertextB64 = b64Encode(outerCiphertext);
            zeroize(outerCiphertext);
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
     * Decrypts and authenticates an {@link EncryptedEnvelope} into a wipeable `byte[]` buffer
     * using the Native-Only AEAD engine.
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
        boolean isV5 = ENCRYPTION_SHIELD_V5.equals(env.cipherSuite) && env.version == 5;
        boolean isV4 = ENCRYPTION_SHIELD_V4.equals(env.cipherSuite) && (env.version == 4 || env.version == 3);
        boolean isV3 = ENCRYPTION_SHIELD_V3.equals(env.cipherSuite) && env.version == 3;
        boolean isV2 = ENCRYPTION_SHIELD_V2.equals(env.cipherSuite) && env.version == 2;
        if (!isV5 && !isV4 && !isV3 && !isV2) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_VERSION, "Unsupported encryption suite or version");
        }
        if (env.kdfIterations < 1000 || env.kdfIterations > 500_000) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Invalid KDF iteration count");
        }

        requireShareIntegrity(context);

        // 1. Check password requirement before expensive KDF
        boolean hasPasswordProvided = userPasswordChars != null && userPasswordChars.length > 0;
        if (env.requiresPassword && !hasPasswordProvided) {
            throw new ShareException(
                    ShareException.Code.PASSWORD_REQUIRED,
                    "هذا الإعداد محمي بكلمة مرور. يرجى إدخال كلمة المرور للمتابعة."
            );
        }

        // 2. Read-only pre-check before expensive KDF (never mutates HWM prior to AEAD verification)
        if (env.expiresAtMillis > 0L && SecureTimeKeeper.isExpiredReadOnly(context, env.expiresAtMillis, env.createdAtMillis)) {
            throw new ShareException(
                    ShareException.Code.PROFILE_EXPIRED,
                    "انتهت صلاحية هذا الإعداد المقفول ولا يمكن استيراده (محمي ضد إرجاع الساعة ومسح البيانات)."
            );
        }

        // 3. Check Hardware ID (HWID) lock if bound
        if (env.boundHwidHash != null && !env.boundHwidHash.trim().isEmpty()) {
            String localHwid = getDeviceHwid(context);
            String localHash = hashNormalizedHwid(localHwid);
            if (!env.boundHwidHash.trim().equalsIgnoreCase(localHash)) {
                throw new ShareException(
                        ShareException.Code.HWID_MISMATCH,
                        "هذا الإعداد مقفول ومرتبط بجهاز آخر."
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

            if (isV5) {
                apkBindingKey = ApkSignatureVerifier.computeDualPathApkBindingKey(context);
                byte[] ctxDomainKey = CONTEXT_FILE.equalsIgnoreCase(env.domainContext)
                        ? VortexNativeBridge.getCompiledFileContextDomainKey()
                        : VortexNativeBridge.getCompiledConfigContextDomainKey();
                byte[] innerDomainKey = VortexNativeBridge.getCompiledInnerStreamDomainKey();
                byte[] outerDomainKey = VortexNativeBridge.getCompiledOuterAeadDomainKey();
                try {
                    hkdfInfoInner = buildV5DomainHkdfInfo(
                            VortexBuildSecretDeriver.DOMAIN_INNER_STREAM,
                            innerDomainKey,
                            ctxDomainKey,
                            apkBindingKey
                    );
                    hkdfInfoOuter = buildV5DomainHkdfInfo(
                            VortexBuildSecretDeriver.DOMAIN_OUTER_AEAD,
                            outerDomainKey,
                            ctxDomainKey,
                            apkBindingKey
                    );
                } finally {
                    zeroize(ctxDomainKey);
                    zeroize(innerDomainKey);
                    zeroize(outerDomainKey);
                }
            } else if (isV3 || isV4) {
                // Entangles Build Secret + Dual-Path APK Signature + Native TracerPid/Maps/.text into HKDF
                apkBindingKey = ApkSignatureVerifier.computeDualPathApkBindingKey(context);
                hkdfInfoInner = buildHkdfInfoWithApkBinding("vortex-shield-v4-inner-stream", apkBindingKey);
                hkdfInfoOuter = buildHkdfInfoWithApkBinding("vortex-shield-v4-outer-aead", apkBindingKey);
            } else {
                hkdfInfoInner = "vortex-shield-v2-inner-stream".getBytes(StandardCharsets.UTF_8);
                hkdfInfoOuter = "vortex-shield-v2-outer-aead".getBytes(StandardCharsets.UTF_8);
            }

            if (isV5) {
                stretchV5MasterKeyInPlace(masterKey, salt, apkBindingKey);
            }

            kInner = hkdfExpand(masterKey, hkdfInfoInner, 32);
            kOuter = hkdfExpand(masterKey, hkdfInfoOuter, 32);

            if (isV5) {
                byte[] feistelInner = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                        kInner,
                        salt,
                        VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY
                );
                byte[] feistelOuter = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                        kOuter,
                        salt,
                        VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY
                );
                zeroize(kInner);
                zeroize(kOuter);
                kInner = feistelInner;
                kOuter = feistelOuter;
            }

            // Layer 2 (Outer): 4-Way Split-Key White-Box Masking + Native Triple-Cascade AEAD Open
            byte[] aad = isV5
                    ? buildCanonicalAadWithKeyCommitment(env, kInner, kOuter, salt, ivInner, ivOuter)
                    : buildCanonicalAad(env);
            try (VortexNativeBridge.SplitKeySession splitOuter = new VortexNativeBridge.SplitKeySession(kOuter)) {
                innerCiphertext = splitOuter.open(ivOuter, aad, outerCiphertext);
            } finally {
                zeroize(aad);
            }
            if (innerCiphertext == null) {
                if (env.requiresPassword) {
                    throw new ShareException(
                            ShareException.Code.INVALID_PASSWORD,
                            "كلمة المرور غير صحيحة أو تم التلاعب بالبيانات المشفرة أو بتوقيع/بذرة التطبيق."
                    );
                }
                throw new ShareException(
                        ShareException.Code.CHECKSUM_MISMATCH,
                        "فشل التحقق من التشفير (تم التلاعب بالملف أو بتوقيع/بذرة التطبيق الأصلي)."
                );
            }

            // Ratchet SecureTimeKeeper with the AEAD-authenticated createdAtMillis timestamp
            if (env.createdAtMillis > 0L) {
                SecureTimeKeeper.observeAuthenticatedTimestamp(context, env.createdAtMillis);
                if (env.expiresAtMillis > 0L && SecureTimeKeeper.isExpired(context, env.expiresAtMillis, env.createdAtMillis)) {
                    throw new ShareException(
                            ShareException.Code.PROFILE_EXPIRED,
                            "انتهت صلاحية هذا الإعداد المقفول ولا يمكن استيراده (محمي ضد إرجاع الساعة ومسح البيانات)."
                    );
                }
            }

            // Layer 1 (Inner): Reverse V5 Coupled Non-Linear S-Box CFB/ARX or V2/V3/V4 Stream
            if (isV5) {
                return applyV5CoupledInnerCipher(innerCiphertext, kInner, ivInner, false);
            }
            return applyInnerCipher(innerCiphertext, kInner, ivInner, false, isV3 || isV4);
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
            zeroize(outerCiphertext);
        }
    }

    /**
     * Stretches both 256-bit halves of the 512-bit PBKDF2 master key in-place through the 12-round
     * White-Box Feistel-ARX-MBA sponge entangled with the Dual-Path APK Signature Binding Key.
     * Even if an attacker dumps or hooks the raw PBKDF2 output, it cannot be used directly for HKDF.
     */
    private static void stretchV5MasterKeyInPlace(byte[] masterKey64, byte[] salt, byte[] apkBindingKey32) {
        if (masterKey64 == null || masterKey64.length < 64) return;
        byte[] leftHalf = Arrays.copyOfRange(masterKey64, 0, 32);
        byte[] rightHalf = Arrays.copyOfRange(masterKey64, 32, 64);
        byte[] contextDigest = VortexNativeBridge.rawHmacSha256(
                apkBindingKey32 != null ? apkBindingKey32 : new byte[32],
                salt,
                rightHalf
        );
        byte[] feistelLeft = null;
        byte[] feistelRight = null;
        try {
            feistelLeft = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    leftHalf,
                    contextDigest,
                    VortexPolymorphicGenerated.TAG_BUILD_SECRET_DIGEST
            );
            feistelRight = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    rightHalf,
                    feistelLeft,
                    VortexPolymorphicGenerated.TAG_APK_BINDING_KEY
            );
            System.arraycopy(feistelLeft, 0, masterKey64, 0, 32);
            System.arraycopy(feistelRight, 0, masterKey64, 32, 32);
        } finally {
            zeroize(leftHalf);
            zeroize(rightHalf);
            zeroize(contextDigest);
            zeroize(feistelLeft);
            zeroize(feistelRight);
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

    private static byte[] buildV5DomainHkdfInfo(
            String domainLabel,
            byte[] buildDomainKey32,
            byte[] contextDomainKey32,
            byte[] apkBindingKey32
    ) {
        byte[] labelBytes = ("VORTEX-HKDF-V5|" + domainLabel).getBytes(StandardCharsets.UTF_8);
        int bLen = buildDomainKey32 != null ? buildDomainKey32.length : 0;
        int cLen = contextDomainKey32 != null ? contextDomainKey32.length : 0;
        int aLen = apkBindingKey32 != null ? apkBindingKey32.length : 0;
        ByteBuffer buf = ByteBuffer.allocate(labelBytes.length + 3 + bLen + cLen + aLen);
        buf.put(labelBytes);
        buf.put((byte) '|');
        if (buildDomainKey32 != null) buf.put(buildDomainKey32);
        buf.put((byte) '|');
        if (contextDomainKey32 != null) buf.put(contextDomainKey32);
        buf.put((byte) '|');
        if (apkBindingKey32 != null) buf.put(apkBindingKey32);
        return buf.array();
    }

    /**
     * Builds canonical Additional Authenticated Data (AAD) binding all envelope policy metadata
     * (including `createdAtMillis`) into the 128-bit AES-256-GCM authentication tag.
     */
    public static byte[] buildCanonicalAad(EncryptedEnvelope env) {
        if (env.version == 5) {
            String canonicalV5 = String.format(
                    Locale.ROOT,
                    "VORTEX-SHIELD-V5|ver=%d|suite=%s|iter=%d|pwd=%b|lock=%b|exp=%d|cat=%d|hwid=%s|bm=%s|ctx=%s",
                    env.version,
                    env.cipherSuite != null ? env.cipherSuite : ENCRYPTION_SHIELD_V5,
                    env.kdfIterations,
                    env.requiresPassword,
                    env.lockedReadOnly,
                    env.expiresAtMillis,
                    env.createdAtMillis,
                    env.boundHwidHash != null ? env.boundHwidHash.trim().toLowerCase(Locale.ROOT) : "",
                    env.buildMarkerB64 != null ? env.buildMarkerB64.trim() : "",
                    env.domainContext != null ? env.domainContext.trim() : ""
            );
            return canonicalV5.getBytes(StandardCharsets.UTF_8);
        }
        String suitePrefix = (env.version == 2) ? "VORTEX-SHIELD-V2" : "VORTEX-SHIELD-V4";
        String canonical = String.format(
                Locale.ROOT,
                "%s|ver=%d|iter=%d|pwd=%b|lock=%b|exp=%d|cat=%d|hwid=%s",
                suitePrefix,
                env.version,
                env.kdfIterations,
                env.requiresPassword,
                env.lockedReadOnly,
                env.expiresAtMillis,
                env.createdAtMillis,
                env.boundHwidHash != null ? env.boundHwidHash.trim().toLowerCase(Locale.ROOT) : ""
        );
        return canonical.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Builds a 256-Bit Key-Committed Canonical Transcript AAD for V5 envelopes (`version == 5`).
     * Defeats AES-GCM multi-key collision ("Invisible Salamanders") and offline IV/salt splicing
     * by binding `(kInner32, kOuter32, salt, ivInner, ivOuter, baseAad)` through the 12-Round
     * White-Box Feistel-ARX-MBA Sponge directly into the authenticated AAD buffer before AEAD verification.
     */
    public static byte[] buildCanonicalAadWithKeyCommitment(
            EncryptedEnvelope env,
            byte[] kInner32,
            byte[] kOuter32,
            byte[] salt,
            byte[] ivInner,
            byte[] ivOuter
    ) {
        byte[] baseAad = buildCanonicalAad(env);
        if (env == null || env.version != 5 || kInner32 == null || kOuter32 == null
                || kInner32.length != 32 || kOuter32.length != 32) {
            return baseAad;
        }
        byte[] safeSalt = salt != null ? salt : new byte[0];
        byte[] safeIvInner = ivInner != null ? ivInner : new byte[0];
        byte[] safeIvOuter = ivOuter != null ? ivOuter : new byte[0];
        byte[] commitInput = null;
        byte[] keyCommitmentTag32 = null;
        try {
            commitInput = VortexNativeBridge.rawHmacSha256(
                    kOuter32,
                    kInner32,
                    safeSalt,
                    safeIvInner,
                    safeIvOuter,
                    baseAad
            );
            keyCommitmentTag32 = VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    commitInput,
                    baseAad,
                    VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY
            );
            ByteBuffer buf = ByteBuffer.allocate(
                    baseAad.length + 4 + safeSalt.length + safeIvInner.length + safeIvOuter.length + 32
            );
            buf.put(baseAad);
            buf.put((byte) '|');
            buf.put(safeSalt);
            buf.put((byte) '|');
            buf.put(safeIvInner);
            buf.put((byte) '|');
            buf.put(safeIvOuter);
            buf.put((byte) '|');
            buf.put(keyCommitmentTag32);
            return buf.array();
        } finally {
            zeroize(baseAad);
            zeroize(commitInput);
            zeroize(keyCommitmentTag32);
        }
    }

    /**
     * Derives the 512-bit master key WITHOUT creating any immutable `String` or `SecretKeySpec`
     * on the Java Heap. Uses `VortexNativeBridge.rawPbkdf2HmacSha256`.
     */
    private static byte[] deriveMasterKeyZeroString(
            Context context,
            char[] userPasswordChars,
            String boundHwidHash,
            byte[] salt,
            int iterations
    ) {
        byte[] whiteBoxSeed = computeWhiteBoxSeed(context);
        byte[] seedB64Bytes = Base64.encode(whiteBoxSeed, Base64.NO_WRAP);
        char[] hwidChars = boundHwidHash != null
                ? boundHwidHash.trim().toLowerCase(Locale.ROOT).toCharArray()
                : new char[0];
        int pwdLen = userPasswordChars != null ? userPasswordChars.length : 0;

        char[] compositeChars = new char[seedB64Bytes.length + 1 + pwdLen + 1 + hwidChars.length];
        ByteBuffer utf8BytesBuf = null;
        byte[] compositeUtf8Bytes = null;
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

            utf8BytesBuf = StandardCharsets.UTF_8.encode(CharBuffer.wrap(compositeChars));
            compositeUtf8Bytes = new byte[utf8BytesBuf.remaining()];
            utf8BytesBuf.get(compositeUtf8Bytes);

            return VortexNativeBridge.rawPbkdf2HmacSha256(compositeUtf8Bytes, salt, iterations, 64);
        } finally {
            zeroize(compositeChars);
            zeroize(hwidChars);
            zeroize(seedB64Bytes);
            zeroize(whiteBoxSeed);
            zeroize(compositeUtf8Bytes);
            if (utf8BytesBuf != null && utf8BytesBuf.hasArray()) {
                zeroize(utf8BytesBuf.array());
            }
        }
    }

    /**
     * Reconstructs the 32-byte polymorphic MBA + S-Box White-Box seed dynamically inside an off-heap
     * {@link ByteBuffer#allocateDirect(int)} via {@link VortexNativeBridge}, then wipes the buffer.
     */
    public static byte[] computeWhiteBoxSeed(Context context) {
        ByteBuffer directArx = ByteBuffer.allocateDirect(32);
        byte[] rawSeed = new byte[32];
        byte[] sigDigest = getApkSignatureBindingBytes(context);
        try {
            VortexNativeBridge.fillWhiteBoxArxDirect(directArx);
            directArx.get(rawSeed);
            return VortexNativeBridge.rawSha256(
                    rawSeed,
                    "com.github.vortexvpn::VortexShieldV4".getBytes(StandardCharsets.UTF_8),
                    sigDigest
            );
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
     * by combining the polymorphic MBA White-Box seed, Device HWID, and the Entangled Runtime Integrity
     * & Dual-Path APK Signature Key via `hkdfExpand`—with zero `javax.crypto.*` usage.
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

            ikm = VortexNativeBridge.rawSha256(wbSeed, hwidBytes, dualPathApkKey);
            return hkdfExpand(ikm, dualPathApkKey, 32);
        } finally {
            zeroize(wbSeed);
            zeroize(dualPathApkKey);
            zeroize(ikm);
        }
    }

    /**
     * Inner polymorphic stream cipher:
     * Combines HMAC-SHA256 Counter Mode keystream with the build-secret Polymorphic S-Box bijection.
     */
    private static byte[] applyInnerCipher(
            byte[] input,
            byte[] key32,
            byte[] iv16,
            boolean encrypt,
            boolean usePolymorphicSbox
    ) {
        byte[] keystream = generateHmacSha256Keystream(key32, iv16, input.length);
        int rot = ((key32[0] & 0xFF) % 7) + 1;
        int mask = key32[31] & 0xFF;

        byte[] out = new byte[input.length];
        if (encrypt) {
            for (int i = 0; i < input.length; i++) {
                int sub = usePolymorphicSbox
                        ? (VortexPolymorphicGenerated.POLYMORPHIC_SBOX[input[i] & 0xFF] & 0xFF)
                        : (input[i] & 0xFF);
                int v = sub ^ (mask ^ (i & 0xFF));
                int rotated = ((v << rot) | (v >>> (8 - rot))) & 0xFF;
                out[i] = (byte) (rotated ^ (keystream[i] & 0xFF));
            }
        } else {
            for (int i = 0; i < input.length; i++) {
                int rotated = (input[i] & 0xFF) ^ (keystream[i] & 0xFF);
                int v = ((rotated >>> rot) | (rotated << (8 - rot))) & 0xFF;
                int sub = v ^ (mask ^ (i & 0xFF));
                out[i] = usePolymorphicSbox
                        ? VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX[sub & 0xFF]
                        : (byte) sub;
            }
        }
        zeroize(keystream);
        return out;
    }

    /**
     * V5 Coupled Non-Linear S-Box + Ciphertext Feedback (CFB/ARX) Inner Cipher:
     * Defeats Known-Plaintext XOR keystream recovery (`HttpCustomAllversion.py` style stream attacks)
     * by chaining two rounds of build-specific `POLYMORPHIC_SBOX` lookups with modular addition,
     * data-dependent bit rotations, and 2-stage non-linear ciphertext feedback (`prevC1`, `prevC2`).
     */
    public static byte[] applyV5CoupledInnerCipher(
            byte[] input,
            byte[] key32,
            byte[] iv16,
            boolean encrypt
    ) {
        byte[] keystream = generateHmacSha256Keystream(key32, iv16, input.length);
        int mask = key32[31] & 0xFF;
        int prevC1 = (iv16[0] ^ key32[15]) & 0xFF;
        int prevC2 = (iv16[15] ^ key32[16]) & 0xFF;

        byte[] out = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            int fbMix = (VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(prevC1 + (i & 0xFF)) & 0xFF] & 0xFF)
                    ^ (VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(prevC2 ^ ((i * 37) & 0xFF)) & 0xFF] & 0xFF);
            int dynRot = (((key32[i & 31] & 0xFF) ^ prevC1 ^ i) % 7) + 1;
            int ksByte = (keystream[i] & 0xFF) ^ fbMix;

            if (encrypt) {
                int s1 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[input[i] & 0xFF] & 0xFF;
                int mixed = (s1 + prevC1) & 0xFF;
                int s2 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[mixed ^ (mask ^ (i & 0xFF))] & 0xFF;
                int rotated = ((s2 << dynRot) | (s2 >>> (8 - dynRot))) & 0xFF;
                int ctByte = (rotated ^ ksByte) & 0xFF;
                out[i] = (byte) ctByte;
                prevC2 = prevC1;
                prevC1 = ctByte;
            } else {
                int ctByte = input[i] & 0xFF;
                int rotated = (ctByte ^ ksByte) & 0xFF;
                int s2 = ((rotated >>> dynRot) | (rotated << (8 - dynRot))) & 0xFF;
                int mixed = (VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX[s2] & 0xFF) ^ (mask ^ (i & 0xFF));
                int s1 = (mixed - prevC1) & 0xFF;
                out[i] = VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX[s1];
                prevC2 = prevC1;
                prevC1 = ctByte;
            }
        }
        zeroize(keystream);
        return out;
    }

    private static byte[] generateHmacSha256Keystream(byte[] key, byte[] iv, int length) {
        byte[] out = new byte[length];
        int offset = 0;
        int counter = 1;
        ByteBuffer ctrBuf = ByteBuffer.allocate(iv.length + 4);
        while (offset < length) {
            ctrBuf.clear();
            ctrBuf.put(iv);
            ctrBuf.putInt(counter++);
            byte[] block = VortexNativeBridge.rawHmacSha256(key, ctrBuf.array());
            int toCopy = Math.min(block.length, length - offset);
            System.arraycopy(block, 0, out, offset, toCopy);
            offset += toCopy;
            zeroize(block);
        }
        zeroize(ctrBuf.array());
        return out;
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int outLen) {
        return VortexNativeBridge.rawHkdfExpandSha256(prk, info, outLen);
    }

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
        VortexNativeBridge.zeroizeByteArray(array);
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
