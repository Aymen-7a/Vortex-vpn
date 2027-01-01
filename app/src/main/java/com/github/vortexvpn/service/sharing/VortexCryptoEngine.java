package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.os.Build;
import android.provider.Settings;

import com.github.vortexvpn.BuildConfig;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import static com.github.vortexvpn.service.sharing.ShareException.Code;

/**
 * Protected exchanges use one versioned binary format for documents and links.
 * Keys are scoped to a publisher (build material, verified signer, application ID)
 * and purpose. A user password is optional and is never part of the application.
 * A local build secret alone cannot guarantee secrecy on a compromised device.
 */
public final class VortexCryptoEngine {
    private VortexCryptoEngine() {}

    public static final String ENCRYPTION_NONE = "none";
    public static final String ENCRYPTION_SHIELD_V6 = "vortex-shield-v6";
    public static final String CONTEXT_DEFAULT = "DEFAULT";
    public static final String CONTEXT_FILE = "FILE-CONTEXT";
    public static final String CONTEXT_CONFIG = "CONFIG-CONTEXT";
    private static final int PASSWORD_ITERATIONS = 600_000;
    private static final int SALT_BYTES = 32;
    static final int NONCE_BYTES = 12;
    static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static volatile Context appContext;

    private static volatile VortexNativeBridge.PolymorphicShieldVerificationReport lastStartupReport;

    /** Make the package context available before asynchronous startup work begins. */
    public static void bindApplication(Context context) {
        if (context != null) {
            Context application = context.getApplicationContext();
            if (application != null) appContext = application;
        }
    }

    public static void init(Context context) {
        bindApplication(context);
        if (appContext != null) {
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

    public static final class SecurityPolicy implements AutoCloseable {
        public boolean encrypt;
        public transient String password = "";
        private transient char[] inputPassword;
        private transient boolean disposed;
        public boolean lockConfigReadOnly;
        public long expiresAtMillis;
        public transient long presetDurationMillis;
        public String targetHwid = "";
        public int envelopeVersion = 6;
        public String domainContext = CONTEXT_DEFAULT;

        /** The UI transfers ownership of its temporary character array. Never save it to a Bundle. */
        public void takePassword(char[] value) {
            if (disposed) {
                zeroize(value);
                throw new IllegalStateException("Export request has closed.");
            }
            zeroize(inputPassword);
            password = "";
            inputPassword = value;
            if (hasPassword()) encrypt = true;
        }

        private boolean hasPassword() {
            return inputPassword != null ? inputPassword.length > 0 : password != null && !password.isEmpty();
        }

        private char[] passwordCopy() {
            if (inputPassword != null) return inputPassword.clone();
            return password == null ? new char[0] : password.toCharArray();
        }

        public boolean isEncryptionRequired() {
            return disposed || encrypt || hasPassword() || lockConfigReadOnly || expiresAtMillis != 0L
                    || presetDurationMillis != 0L || (targetHwid != null && !targetHwid.trim().isEmpty());
        }

        @Override public void close() {
            disposed = true;
            zeroize(inputPassword);
            inputPassword = null;
            password = "";
        }
    }

    static long expiryAt(SecurityPolicy policy, long now) throws ShareException {
        if (policy.presetDurationMillis < 0 || policy.expiresAtMillis < 0
                || policy.presetDurationMillis > Long.MAX_VALUE - now) {
            throw new ShareException(Code.SCHEMA_VALIDATION_FAILED, "Invalid profile expiry.");
        }
        return policy.presetDurationMillis == 0 ? policy.expiresAtMillis : now + policy.presetDurationMillis;
    }

    static ShareException unsupportedProtection() {
        return new ShareException(Code.PROTECTED_FORMAT_UNSUPPORTED, "Unsupported protected format.");
    }

    /**
     * VX6E, big endian. The entire fixed-width header, including any optional device
     * binding, is GCM additional authenticated data. The remainder is ciphertext and
     * its 16-byte tag. No untrusted input selects a provider, algorithm or work factor.
     */
    public static final class EncryptedEnvelope {
        private static final int MAGIC = 0x56583645; // VX6E
        private static final int HEADER_BYTES = 4 + 1 + 1 + 4 + 8 + 8 + SALT_BYTES + NONCE_BYTES;
        private static final int PASSWORD = 1, LOCK = 2, DEVICE = 4;
        public final int version = 6;
        public String domainContext;
        public int kdfIterations;
        public boolean requiresPassword;
        public boolean lockedReadOnly;
        public long createdAtMillis;
        public long expiresAtMillis;
        public byte[] deviceBinding = new byte[0];
        public byte[] salt = new byte[SALT_BYTES];
        public byte[] nonce = new byte[NONCE_BYTES];
        public byte[] ciphertext;

        private static ShareException malformed() {
            return new ShareException(Code.SCHEMA_VALIDATION_FAILED, "Invalid protected header.");
        }

        private byte[] header() throws ShareException {
            boolean file = CONTEXT_FILE.equals(domainContext);
            if ((!file && !CONTEXT_CONFIG.equals(domainContext))
                    || kdfIterations != (requiresPassword ? PASSWORD_ITERATIONS : 0)
                    || createdAtMillis <= 0 || expiresAtMillis < 0
                    || salt == null || salt.length != SALT_BYTES || nonce == null || nonce.length != NONCE_BYTES
                    || deviceBinding == null || (deviceBinding.length != 0 && deviceBinding.length != 32)) {
                throw malformed();
            }
            int flags = (requiresPassword ? PASSWORD : 0) | (lockedReadOnly ? LOCK : 0)
                    | (deviceBinding.length == 0 ? 0 : DEVICE);
            return ByteBuffer.allocate(HEADER_BYTES + deviceBinding.length)
                    .putInt(MAGIC).put((byte) (file ? 1 : 2)).put((byte) flags)
                    .putInt(kdfIterations).putLong(createdAtMillis).putLong(expiresAtMillis)
                    .put(salt).put(nonce).put(deviceBinding).array();
        }

        public byte[] toBytes() throws ShareException {
            byte[] prefix = header();
            if (ciphertext == null || ciphertext.length <= TAG_BITS / 8) throw malformed();
            if ((long) prefix.length + ciphertext.length > VortexFileCodec.MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES) {
                throw new ShareException(Code.SIZE_LIMIT_EXCEEDED, "Protected data exceeds the file limit.");
            }
            return ByteBuffer.allocate(prefix.length + ciphertext.length).put(prefix).put(ciphertext).array();
        }

        public static EncryptedEnvelope fromBytes(byte[] wire, String purpose) throws ShareException {
            if (wire == null || wire.length < 4) throw malformed();
            ByteBuffer source = ByteBuffer.wrap(wire);
            if (source.getInt() != MAGIC) throw unsupportedProtection();
            if (wire.length <= HEADER_BYTES + TAG_BITS / 8
                    || wire.length > VortexFileCodec.MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES) throw malformed();
            EncryptedEnvelope env = new EncryptedEnvelope();
            int type = source.get();
            env.domainContext = type == 1 ? CONTEXT_FILE : type == 2 ? CONTEXT_CONFIG : null;
            if (env.domainContext == null || !env.domainContext.equals(purpose)) throw malformed();
            int flags = source.get() & 255;
            if ((flags & ~(PASSWORD | LOCK | DEVICE)) != 0) throw malformed();
            env.requiresPassword = (flags & PASSWORD) != 0;
            env.lockedReadOnly = (flags & LOCK) != 0;
            env.kdfIterations = source.getInt();
            env.createdAtMillis = source.getLong();
            env.expiresAtMillis = source.getLong();
            source.get(env.salt).get(env.nonce);
            if ((flags & DEVICE) != 0) {
                if (source.remaining() <= 32 + TAG_BITS / 8) throw malformed();
                env.deviceBinding = new byte[32];
                source.get(env.deviceBinding);
            }
            env.header(); // Validate the fixed work factor before allocating or requesting a password.
            env.ciphertext = new byte[source.remaining()];
            source.get(env.ciphertext);
            return env;
        }
    }

    public static EncryptedEnvelope encrypt(Context context, byte[] plain, SecurityPolicy policy)
            throws ShareException {
        if (policy == null) policy = new SecurityPolicy();
        String purpose = CONTEXT_DEFAULT.equals(policy.domainContext) ? CONTEXT_CONFIG : policy.domainContext;
        long now = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
        return encrypt(context, plain, policy, purpose, now, expiryAt(policy, now));
    }

    static EncryptedEnvelope encrypt(Context context, byte[] plain, SecurityPolicy policy,
                                     String purpose, long created, long expiry) throws ShareException {
        if (plain == null || plain.length == 0) throw new ShareException(Code.CORRUPT_PAYLOAD, "Empty payload.");
        if (policy.disposed) throw new ShareException(Code.SCHEMA_VALIDATION_FAILED, "Closed export request.");
        if (policy.envelopeVersion != 6) throw unsupportedProtection();
        EncryptedEnvelope env = new EncryptedEnvelope();
        env.domainContext = purpose;
        env.requiresPassword = policy.hasPassword();
        env.kdfIterations = env.requiresPassword ? PASSWORD_ITERATIONS : 0;
        env.lockedReadOnly = policy.lockConfigReadOnly;
        env.createdAtMillis = created;
        env.expiresAtMillis = expiry;
        RANDOM.nextBytes(env.salt);
        RANDOM.nextBytes(env.nonce);
        if (policy.targetHwid != null && !policy.targetHwid.trim().isEmpty()) {
            if (!validDeviceId(policy.targetHwid)) {
                throw new ShareException(Code.SCHEMA_VALIDATION_FAILED, "Invalid recipient device ID.");
            }
            env.deviceBinding = deviceBinding(policy.targetHwid, env.salt);
        }
        char[] chars = policy.passwordCopy();
        try {
            env.ciphertext = transform(context, env, chars, plain, Cipher.ENCRYPT_MODE);
            return env;
        } finally {
            zeroize(chars);
        }
    }

    public static byte[] decrypt(Context context, EncryptedEnvelope env, String password) throws ShareException {
        char[] chars = password == null ? new char[0] : password.toCharArray();
        try {
            return decryptWithCharPassword(context, env, chars);
        } finally {
            zeroize(chars);
        }
    }

    public static byte[] decryptWithCharPassword(Context context, EncryptedEnvelope env, char[] chars)
            throws ShareException {
        if (env == null || env.ciphertext == null || env.ciphertext.length <= TAG_BITS / 8) {
            throw EncryptedEnvelope.malformed();
        }
        byte[] plain = transform(context, env, chars, env.ciphertext, Cipher.DECRYPT_MODE);
        try {
            // Authenticated policy only. No rejected input may advance the trusted clock.
            if (env.deviceBinding.length != 0) {
                String device = getDeviceHwid(context);
                if (device.isEmpty() || !MessageDigest.isEqual(env.deviceBinding, deviceBinding(device, env.salt))) {
                    throw new ShareException(Code.HWID_MISMATCH, "This profile belongs to a different device.");
                }
            }
            if (SecureTimeKeeper.isExpiredReadOnly(context, env.expiresAtMillis, env.createdAtMillis)) {
                throw new ShareException(Code.PROFILE_EXPIRED, "This profile has expired.");
            }
            SecureTimeKeeper.observeAuthenticatedTimestamp(context, env.createdAtMillis);
            byte[] result = plain;
            plain = null;
            return result;
        } finally {
            zeroize(plain);
        }
    }

    static byte[] verifiedPublisher(Context context) throws ShareException {
        Context ctx = resolveContext(context);
        byte[] signer = ProtectedBuild.signerDigest(ctx);
        try {
            if (VortexNativeBridge.computeLiveTamperSyndrome() == 0
                    && ApkSignatureVerifier.consistentWithVerifiedSigner(ctx, signer)) return signer;
        } catch (RuntimeException | LinkageError unavailable) {
            // Do not leak local package/provider details to the caller.
        }
        zeroize(signer);
        throw new ShareException(Code.PROTECTED_BUILD_UNAVAILABLE, "Cannot verify the protected build.");
    }

    private static byte[] transform(Context context, EncryptedEnvelope env, char[] password, byte[] input, int mode)
            throws ShareException {
        byte[] signer = verifiedPublisher(context);
        byte[] key = null;
        try {
            byte[] header = env.header();
            if (env.requiresPassword && (password == null || password.length == 0)) {
                throw new ShareException(Code.PASSWORD_REQUIRED, "Password required.");
            }
            key = deriveKey(env, signer, password);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, env.nonce));
            cipher.updateAAD(header);
            return cipher.doFinal(input);
        } catch (BadPaddingException mismatch) {
            throw new ShareException(env.requiresPassword ? Code.INVALID_PASSWORD : Code.CHECKSUM_MISMATCH,
                    "Unable to authenticate the protected data.");
        } catch (GeneralSecurityException | RuntimeException error) {
            throw new ShareException(Code.CORRUPT_PAYLOAD, "Protected operation failed.");
        } finally {
            zeroize(key);
            zeroize(signer);
        }
    }

    private static byte[] deriveKey(EncryptedEnvelope env, byte[] signer, char[] password)
            throws GeneralSecurityException {
        byte[] purposeKey = null, binding = null, secret = null, input = null;
        PBEKeySpec spec = null;
        try {
            purposeKey = CONTEXT_FILE.equals(env.domainContext)
                    ? VortexNativeBridge.getCompiledFileContextDomainKey()
                    : VortexNativeBridge.getCompiledConfigContextDomainKey();
            // Do not mix the device, clock, version, runtime environment or APK bytes into portable keys.
            binding = VortexNativeBridge.getCompiledBuildSecretDigest();
            if (purposeKey.length != 32 || binding.length != 32) throw new GeneralSecurityException();
            if (env.requiresPassword) {
                spec = new PBEKeySpec(password, env.salt, PASSWORD_ITERATIONS, 256);
                secret = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
                if (secret.length != 32) throw new GeneralSecurityException();
            }
            input = new byte[env.requiresPassword ? 96 : 64];
            ByteBuffer ikm = ByteBuffer.wrap(input).put(purposeKey).put(binding);
            if (secret != null) ikm.put(secret);
            byte[] label = ("Vortex/V6/AES-256-GCM/" + env.domainContext + "/" + BuildConfig.APPLICATION_ID)
                    .getBytes(StandardCharsets.UTF_8);
            byte[] info = ByteBuffer.allocate(label.length + 32).put(label).put(signer).array();
            HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
            hkdf.init(new HKDFParameters(input, env.salt, info));
            byte[] key = new byte[32];
            hkdf.generateBytes(key, 0, key.length);
            return key;
        } finally {
            if (spec != null) spec.clearPassword();
            zeroize(input);
            zeroize(secret);
            zeroize(binding);
            zeroize(purposeKey);
        }
    }

    private static String normalizeDeviceId(String hwid) {
        return hwid.trim().toUpperCase(Locale.ROOT).replace(" ", "");
    }

    public static boolean validDeviceId(String hwid) {
        return hwid != null && normalizeDeviceId(hwid).matches("VTX(-[0-9A-F]{4}){3}");
    }

    private static byte[] deviceBinding(String hwid, byte[] salt) {
        String normalized = normalizeDeviceId(hwid);
        return VortexNativeBridge.rawSha256("Vortex/V6/device".getBytes(StandardCharsets.UTF_8),
                salt, normalized.getBytes(StandardCharsets.UTF_8));
    }

    // Preserve the local device and certificate binding already used by SecureTimeKeeper.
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
    public static byte[] hkdfExpand(byte[] prk, byte[] info, int outLen) {
        return VortexNativeBridge.rawHkdfExpandSha256(prk, info, outLen);
    }
    /** Never issue a shared fallback identifier when Android cannot identify the device. */
    public static String getDeviceHwid(Context context) {
        Context ctx = resolveContext(context);
        if (ctx == null) return "";
        String androidId;
        try {
            androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
        } catch (RuntimeException unavailable) {
            return "";
        }
        if (androidId == null || androidId.trim().isEmpty()) return "";
        String rawId = androidId + "|" + Build.BOARD + "|" + Build.BRAND;
        String hex = ShareValidator.sha256Hex(("VORTEX-HWID-V2::" + rawId).getBytes(StandardCharsets.UTF_8));
        return "VTX-" + hex.substring(0, 4).toUpperCase(Locale.ROOT)
                + "-" + hex.substring(4, 8).toUpperCase(Locale.ROOT)
                + "-" + hex.substring(8, 12).toUpperCase(Locale.ROOT);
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
