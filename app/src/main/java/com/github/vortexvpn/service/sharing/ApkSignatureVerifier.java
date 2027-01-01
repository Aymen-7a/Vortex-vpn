package com.github.vortexvpn.service.sharing;

import com.github.vortexvpn.BuildConfig;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Vortex Shield V4 — Anti-Hook Dual-Path APK Signature Extractor & Native Runtime Integrity Entangler.
 *
 * Defeats Frida / Xposed / Zygisk VFS Redirection / SandHook by:
 * 1. Extracting the APK Signing Block (Scheme v2 0x7109871a / Scheme v3 0xf05368c0) directly inside
 *    native C++ (`VortexNativeBridge.extractApkSigningBlockDigestNative`) from `/proc/self/maps`.
 * 2. Mixing (`XOR` + native `HMAC-SHA256`) the raw APK Signing Block certificate digest with the
 *    `PackageManager` certificate digest without instantiating `javax.crypto.Mac` or `SecretKeySpec`.
 * 3. Entangling the mixed Dual-Path digest with `VortexNativeBridge.computeEntangledIntegrityKey`
 *    (which folds in `VORTEX_BUILD_SECRET_HEX`, `/proc/self/status` `TracerPid`, `/proc/self/maps`
 *    Frida/Xposed memory scan, and `.text` machine-code prologue integrity)—with ZERO `if (isHooked)`
 *    conditional branches.
 */
public final class ApkSignatureVerifier {

    public static final int APK_SIG_SCHEME_V2_ID = 0x7109871a;
    public static final int APK_SIG_SCHEME_V3_ID = 0xf05368c0;

    // "APK Sig Block 42" in little-endian 64-bit words
    public static final long APK_SIG_BLOCK_MAGIC_LO = 0x3234206b636f6c42L;
    public static final long APK_SIG_BLOCK_MAGIC_HI = 0x20676953204b5041L;
    private static final int APK_SIG_BLOCK_MIN_SIZE = 32;

    private static final int ZIP_EOCD_MAGIC = 0x06054b50;
    private static final int ZIP_EOCD_MIN_SIZE = 22;
    private static final int ZIP_EOCD_MAX_COMMENT_SIZE = 65535;

    private ApkSignatureVerifier() {
    }

    private static volatile byte[] testOverrideRawApkDigest = null;
    private static volatile byte[] testOverridePmDigest = null;
    private static volatile int testSimulatedDexOrVfsTamperSyndrome = 0;
    private static volatile int testSimulatedSignatureSpoofSyndrome = 0;
    private static volatile int detectedRuntimePmsSpoofBits = 0;

    public static void setSimulatedDualPathDigestsForTest(byte[] rawApkDigest, byte[] pmDigest) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testOverrideRawApkDigest = rawApkDigest != null ? Arrays.copyOf(rawApkDigest, rawApkDigest.length) : null;
        testOverridePmDigest = pmDigest != null ? Arrays.copyOf(pmDigest, pmDigest.length) : null;
    }

    public static void clearSimulatedDualPathDigestsForTest() {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testOverrideRawApkDigest = null;
        testOverridePmDigest = null;
        testSimulatedDexOrVfsTamperSyndrome = 0;
        testSimulatedSignatureSpoofSyndrome = 0;
        detectedRuntimePmsSpoofBits = 0;
    }

    public static void setSimulatedDexOrVfsTamperForTest(int syndrome) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testSimulatedDexOrVfsTamperSyndrome = syndrome;
    }

    public static void clearSimulatedDexOrVfsTamperForTest() {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testSimulatedDexOrVfsTamperSyndrome = 0;
    }

    public static void setSimulatedSignatureSpoofSyndromeForTest(int spoofSyndrome) {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testSimulatedSignatureSpoofSyndrome = spoofSyndrome;
    }

    public static void clearSimulatedSignatureSpoofSyndromeForTest() {
        if (!BuildConfig.DEBUG) throw new UnsupportedOperationException("Debug tests only");
        testSimulatedSignatureSpoofSyndrome = 0;
        detectedRuntimePmsSpoofBits = 0;
    }

    /**
     * Secondary evidence must never change file keys. The platform and archive
     * signer have already been verified by ProtectedBuild. Reject conflicts.
     */
    static boolean consistentWithVerifiedSigner(Context context, byte[] signer) {
        if (computeApkDexAndVfsTamperSyndrome(context) != 0) return false;
        byte[] raw = testOverrideRawApkDigest;
        byte[] pm = testOverridePmDigest;
        if (raw != null && pm != null) return Arrays.equals(raw, pm);
        byte[] onDisk = extractDiskApkSigningBlockCertDigest(context);
        return onDisk == null || Arrays.equals(onDisk, signer);
    }

    /**
     * Computes a 32-byte cryptographic binding key that fuses:
     * - Path A: Native C++ / Raw byte-level APK Signing Block (v2/v3) certificate digest from `/proc/self/maps`
     * - Path B: PackageManager runtime signing certificate digest
     * - Path C: Native C++ vs Java `classes.dex` Central Directory CRC32 & `/proc/self/maps` VFS inode verification
     * - Path D: Native C++ Runtime Integrity & Build-Secret Entanglement (`TracerPid`, `/proc/self/maps` & `/proc/self/task`
     *           Frida scan, `.text` prologue verification, and White-Box unmasked `VORTEX_BUILD_SECRET_HEX`)
     *
     * Any discrepancy between Path A and Path B, any VFS redirection / DEX tampering, or any active debugger /
     * Frida injection / wrong build secret non-linearly alters the resulting 32-byte key with zero conditional branches.
     */
    public static byte[] computeDualPathApkBindingKey(Context context) {
        int dexVfsSyndrome = computeApkDexAndVfsTamperSyndrome(context);
        if (testOverrideRawApkDigest != null && testOverridePmDigest != null) {
            byte[] dual = mixDualPathDigests(testOverrideRawApkDigest, testOverridePmDigest, dexVfsSyndrome);
            try {
                return VortexNativeBridge.computeEntangledIntegrityKey(dual);
            } finally {
                VortexCryptoEngine.zeroize(dual);
            }
        }
        Context ctx = VortexCryptoEngine.resolveContext(context);
        byte[] pmDigest = extractPackageManagerCertDigest(ctx);
        byte[] rawApkDigest = extractDiskApkSigningBlockCertDigest(ctx);
        // Re-evaluate syndrome after extractPackageManagerCertDigest so any GET_SIGNATURES vs GET_SIGNING_CERTIFICATES
        // discrepancy or XSpoofSignatures/Key-Forward hook anomaly is folded into dualMixed.
        dexVfsSyndrome = computeApkDexAndVfsTamperSyndrome(ctx);

        // If only one path is available (e.g. unit test environment without installed APK file),
        // align both paths to the available digest so legitimate unhooked execution is deterministic.
        if (rawApkDigest == null && pmDigest != null) {
            rawApkDigest = Arrays.copyOf(pmDigest, pmDigest.length);
        } else if (pmDigest == null && rawApkDigest != null) {
            pmDigest = Arrays.copyOf(rawApkDigest, rawApkDigest.length);
        } else if (pmDigest == null) {
            byte[] fallback = computeDeterministicFallbackDigest(ctx);
            pmDigest = Arrays.copyOf(fallback, fallback.length);
            rawApkDigest = fallback;
        }

        byte[] dualMixed = null;
        try {
            dualMixed = mixDualPathDigests(rawApkDigest, pmDigest, dexVfsSyndrome);
            return VortexNativeBridge.computeEntangledIntegrityKey(dualMixed);
        } finally {
            VortexCryptoEngine.zeroize(pmDigest);
            VortexCryptoEngine.zeroize(rawApkDigest);
            VortexCryptoEngine.zeroize(dualMixed);
        }
    }

    /**
     * Mixes the raw APK Signing Block digest and the PackageManager digest without any conditional
     * `if (Arrays.equals(...))` branch and without using `javax.crypto.Mac` or `SecretKeySpec`.
     */
    public static byte[] mixDualPathDigests(byte[] rawApkDigest, byte[] pmDigest) {
        return mixDualPathDigests(rawApkDigest, pmDigest, testSimulatedDexOrVfsTamperSyndrome);
    }

    public static byte[] mixDualPathDigests(byte[] rawApkDigest, byte[] pmDigest, int dexVfsSyndrome) {
        byte[] xorDiff = new byte[32];
        byte[] hmacKey = new byte[32];
        try {
            for (int i = 0; i < 32; i++) {
                int w = i >>> 2;
                int laneShift = (3 - (i & 3)) << 3;
                int dexPoisonWord = VortexBuildSecretDeriver.branchlessPoisonMix32(
                        dexVfsSyndrome, w, VortexBuildSecretDeriver.TAG_APK_BINDING_KEY);
                byte dexPoisonByte = (byte) ((dexPoisonWord >>> laneShift) & 0xFF);
                byte r = i < rawApkDigest.length ? rawApkDigest[i] : 0;
                byte p = i < pmDigest.length ? pmDigest[i] : 0;
                xorDiff[i] = (byte) ((r ^ p) ^ dexPoisonByte);
                hmacKey[i] = (byte) (r ^ ((xorDiff[i] & 0xFF) * 31) ^ 0x5C ^ dexPoisonByte);
            }
            return VortexNativeBridge.rawHmacSha256(hmacKey, rawApkDigest, xorDiff, pmDigest);
        } finally {
            VortexCryptoEngine.zeroize(xorDiff);
            VortexCryptoEngine.zeroize(hmacKey);
        }
    }

    /**
     * Cross-verifies the APK's `classes.dex` Central Directory CRC32, `/proc/self/maps` inode,
     * and anti-`XSpoofSignatures` / anti-`Key-Forward` / anti-`HookPMS` runtime integrity checks.
     * Returns `0` when untampered, or a non-zero syndrome if VFS redirection (`KillerApplication` /
     * `openat` hook), DEX tampering, or signature spoofing is detected.
     */
    public static int computeApkDexAndVfsTamperSyndrome(Context context) {
        int syndrome = testSimulatedDexOrVfsTamperSyndrome
                | inspectSignatureSpoofingAndPmsHookSyndrome(context);
        File apkFile = resolveApkFileOnDisk(context);
        if (apkFile != null && apkFile.isFile() && apkFile.canRead()) {
            long nativePacked = VortexNativeBridge.extractApkDexCrcAndVfsCheckNative(apkFile.getAbsolutePath());
            int vfsMask = (int) (nativePacked >>> 32);
            int nativeDexCrc = (int) nativePacked;
            int javaDexCrc = extractClassesDexCrc32FromApkFile(apkFile);
            syndrome ^= vfsMask;
            if (nativeDexCrc != 0 && javaDexCrc != 0) {
                syndrome ^= (nativeDexCrc ^ javaDexCrc);
            }
        }
        return syndrome;
    }

    /**
     * Inspects the Android runtime for signature-spoofing modules (`XSpoofSignatures`, `Key-Forward`,
     * `CorePatch`, `FakeGApps`, `HookPMS`, `LSPatch`, `KillerApplication`, `NP Manager Signature Killer`):
     * - Bit `0x0200`: `PackageInfo.CREATOR` replaced or wrapped in a `Proxy`
     * - Bit `0x0400`: `Context.getPackageManager()` or `ActivityThread.sPackageManager` wrapped in a `Proxy`
     * - Bit `0x1000`: Active Xposed / LSPosed / Signature-Spoofing hook classes loaded in the process or call stack
     */
    public static int inspectSignatureSpoofingAndPmsHookSyndrome(Context context) {
        int mask = testSimulatedSignatureSpoofSyndrome | detectedRuntimePmsSpoofBits;
        try {
            if (PackageInfo.CREATOR != null) {
                Class<?> creatorCls = PackageInfo.CREATOR.getClass();
                String creatorName = creatorCls.getName();
                if (Proxy.isProxyClass(creatorCls)
                        || (!creatorName.startsWith("android.content.pm.PackageInfo")
                        && !creatorName.startsWith("org.robolectric"))) {
                    mask |= 0x0200;
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            if (context != null) {
                PackageManager pm = context.getPackageManager();
                if (pm != null && Proxy.isProxyClass(pm.getClass())) {
                    mask |= 0x0400;
                }
            }
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Field sPmField = atClass.getDeclaredField("sPackageManager");
            sPmField.setAccessible(true);
            Object sPm = sPmField.get(null);
            if (sPm != null && Proxy.isProxyClass(sPm.getClass())) {
                mask |= 0x0400;
            }
            Method curAt = atClass.getDeclaredMethod("currentActivityThread");
            curAt.setAccessible(true);
            Object atInstance = curAt.invoke(null);
            if (atInstance != null) {
                Object instancePm = sPmField.get(atInstance);
                if (instancePm != null && Proxy.isProxyClass(instancePm.getClass())) {
                    mask |= 0x0400;
                }
            }
        } catch (Throwable ignored) {
        }

        String[] suspiciousClasses = new String[]{
                "de.robv.android.xposed.XposedBridge",
                "de.robv.android.xposed.XC_MethodHook",
                "io.github.libxposed.api.XposedInterface",
                "org.lsposed.lspd.core.Main",
                "bin.mt.signature.KillerApplication",
                "com.aviraxp.xspoofsignatures.MainHook",
                "com.thermatk.android.xf.fakegapps.FakeSignature"
        };
        ClassLoader sysLoader = ClassLoader.getSystemClassLoader();
        for (String clsName : suspiciousClasses) {
            try {
                Class.forName(clsName, false, sysLoader);
                mask |= 0x1000;
                break;
            } catch (Throwable ignored) {
            }
        }

        try {
            StackTraceElement[] stack = Thread.currentThread().getStackTrace();
            for (StackTraceElement el : stack) {
                String cn = el.getClassName();
                if (cn != null) {
                    String lower = cn.toLowerCase(java.util.Locale.ROOT);
                    if (lower.contains("xposed")
                            || lower.contains("lsposed")
                            || lower.contains("xspoof")
                            || lower.contains("fakegapps")
                            || lower.contains("keyforward")
                            || lower.contains("killerapplication")
                            || lower.contains("sandhook")) {
                        mask |= 0x1000;
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        return mask;
    }

    /**
     * Validates that an extracted X.509 certificate byte array is structurally plausible
     * (starts with ASN.1 DER SEQUENCE tag `0x30`, has non-trivial byte entropy, and for
     * multi-byte DER length `0x30 0x82 lenHi lenLo` matches the buffer length).
     */
    public static boolean isPlausibleX509CertBytes(byte[] certBytes) {
        if (certBytes == null || certBytes.length < 16) {
            return false;
        }
        if ((certBytes[0] & 0xFF) != 0x30) {
            return false;
        }
        boolean[] seen = new boolean[256];
        int distinct = 0;
        for (byte b : certBytes) {
            int idx = b & 0xFF;
            if (!seen[idx]) {
                seen[idx] = true;
                distinct++;
            }
        }
        if (distinct < 8) {
            return false;
        }
        if (certBytes.length >= 128 && (certBytes[1] & 0xFF) == 0x82) {
            int declaredBodyLen = ((certBytes[2] & 0xFF) << 8) | (certBytes[3] & 0xFF);
            if (declaredBodyLen + 4 != certBytes.length) {
                return false;
            }
        }
        return true;
    }

    /**
     * Extracts the 32-bit CRC32 of `classes.dex` directly from an APK's ZIP Central Directory in Java.
     */
    public static int extractClassesDexCrc32FromApkFile(File apkFile) {
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead()) {
            return 0;
        }
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            long fileLen = raf.length();
            if (fileLen < ZIP_EOCD_MIN_SIZE) return 0;
            int searchLen = (int) Math.min(fileLen, (long) ZIP_EOCD_MIN_SIZE + ZIP_EOCD_MAX_COMMENT_SIZE);
            byte[] tail = new byte[searchLen];
            raf.seek(fileLen - searchLen);
            raf.readFully(tail);
            ByteBuffer tailBuf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN);
            long cdOffset = -1L;
            int cdSize = 0;
            for (int i = searchLen - ZIP_EOCD_MIN_SIZE; i >= 0; i--) {
                if (tailBuf.getInt(i) == ZIP_EOCD_MAGIC) {
                    int commentLen = tailBuf.getShort(i + 20) & 0xFFFF;
                    if (i + ZIP_EOCD_MIN_SIZE + commentLen == searchLen) {
                        cdSize = tailBuf.getInt(i + 12);
                        cdOffset = tailBuf.getInt(i + 16) & 0xFFFFFFFFL;
                        break;
                    }
                }
            }
            if (cdOffset < 0 || cdSize <= 46 || cdSize > 16 * 1024 * 1024 || cdOffset + cdSize > fileLen) {
                return 0;
            }
            byte[] cdBytes = new byte[cdSize];
            raf.seek(cdOffset);
            raf.readFully(cdBytes);
            ByteBuffer cdBuf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN);
            int pos = 0;
            while (pos + 46 <= cdSize) {
                if (cdBuf.getInt(pos) != 0x02014b50) break;
                int crc32 = cdBuf.getInt(pos + 16);
                int nameLen = cdBuf.getShort(pos + 28) & 0xFFFF;
                int extraLen = cdBuf.getShort(pos + 30) & 0xFFFF;
                int commentLen = cdBuf.getShort(pos + 32) & 0xFFFF;
                if (pos + 46 + nameLen > cdSize) break;
                if (nameLen == 11) {
                    String name = new String(cdBytes, pos + 46, 11, StandardCharsets.US_ASCII);
                    if ("classes.dex".equals(name)) {
                        return crc32;
                    }
                }
                pos += 46 + nameLen + extraLen + commentLen;
            }
        } catch (Exception ignored) {
        }
        return 0;
    }

    /**
     * Path A: Locates the APK file via Native C++ `/proc/self/maps` first (defeating Java VFS / IO redirection),
     * then falls back to byte-level APK Signing Block (v2/v3) parsing.
     */
    public static byte[] extractDiskApkSigningBlockCertDigest(Context context) {
        byte[] nativeDigest = VortexNativeBridge.extractApkSigningBlockDigestNative(null);
        if (nativeDigest != null && nativeDigest.length == 32) {
            return nativeDigest;
        }
        File apkFile = resolveApkFileOnDisk(context);
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead()) {
            return null;
        }
        byte[] nativeFromPath = VortexNativeBridge.extractApkSigningBlockDigestNative(apkFile.getAbsolutePath());
        if (nativeFromPath != null && nativeFromPath.length == 32) {
            return nativeFromPath;
        }
        byte[] certBytes = null;
        try {
            certBytes = extractSignerCertFromApkFile(apkFile);
            if (certBytes == null || certBytes.length == 0) {
                return null;
            }
            return VortexNativeBridge.rawSha256(certBytes);
        } catch (Exception e) {
            return null;
        } finally {
            VortexCryptoEngine.zeroize(certBytes);
        }
    }

    /**
     * Path B: Queries Android's PackageManager for the signing certificate SHA-256 digest
     * using BOTH `GET_SIGNING_CERTIFICATES` (API 28+) AND `GET_SIGNATURES` (legacy) and hashes
     * directly via `VortexNativeBridge.rawSha256` (zero `java.security.MessageDigest` usage).
     *
     * If a signature-spoofing module (`XSpoofSignatures`, `Key-Forward`, `FakeGApps`) hooks only one
     * of the two flags or returns mismatched/degenerate DER bytes, `detectedRuntimePmsSpoofBits` is
     * latched so the derived key schedule is silently poisoned.
     */
    @SuppressWarnings("deprecation")
    public static byte[] extractPackageManagerCertDigest(Context context) {
        if (context == null) {
            return null;
        }
        byte[] v28CertBytes = null;
        byte[] legacyCertBytes = null;
        try {
            PackageManager pm = context.getPackageManager();
            if (pm == null) return null;
            String pkg = context.getPackageName();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
                    if (pi != null && pi.signingInfo != null) {
                        Signature[] sigs = pi.signingInfo.hasMultipleSigners()
                                ? pi.signingInfo.getApkContentsSigners()
                                : pi.signingInfo.getSigningCertificateHistory();
                        if (sigs != null && sigs.length > 0 && sigs[0] != null) {
                            v28CertBytes = sigs[0].toByteArray();
                        }
                    }
                } catch (Exception ignored) {
                }
            }
            try {
                PackageInfo legacyPi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                if (legacyPi != null && legacyPi.signatures != null && legacyPi.signatures.length > 0 && legacyPi.signatures[0] != null) {
                    legacyCertBytes = legacyPi.signatures[0].toByteArray();
                }
            } catch (Exception ignored) {
            }

            if (v28CertBytes != null && legacyCertBytes != null) {
                if (!Arrays.equals(v28CertBytes, legacyCertBytes)) {
                    // Partial PackageManager hook detected (GET_SIGNING_CERTIFICATES != GET_SIGNATURES)
                    detectedRuntimePmsSpoofBits |= 0x0100;
                }
            }

            byte[] chosen = (v28CertBytes != null) ? v28CertBytes : legacyCertBytes;
            if (chosen != null) {
                if (!isPlausibleX509CertBytes(chosen)) {
                    detectedRuntimePmsSpoofBits |= 0x0800;
                }
                return VortexNativeBridge.rawSha256(chosen);
            }
        } catch (Exception ignored) {
        } finally {
            VortexCryptoEngine.zeroize(v28CertBytes);
            VortexCryptoEngine.zeroize(legacyCertBytes);
        }
        return null;
    }

    /**
     * Resolves the real APK file path by scanning `/proc/self/maps` first (hardened against Java
     * ApplicationInfo field hooking), then checking `ApplicationInfo.sourceDir`.
     */
    public static File resolveApkFileOnDisk(Context context) {
        String pkg = context != null ? context.getPackageName() : "com.github.vortexvpn";
        String procMapsPath = findApkPathInProcMaps(pkg);
        if (procMapsPath != null) {
            File f = new File(procMapsPath);
            if (f.isFile() && f.canRead()) {
                return f;
            }
        }
        if (context != null) {
            try {
                ApplicationInfo ai = context.getApplicationInfo();
                if (ai != null && ai.sourceDir != null && !ai.sourceDir.isEmpty()) {
                    File f = new File(ai.sourceDir);
                    if (f.isFile() && f.canRead()) {
                        return f;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    /**
     * Scans `/proc/self/maps` directly from procfs to locate the mapped base.apk of this process.
     */
    public static String findApkPathInProcMaps(String packageName) {
        File mapsFile = new File("/proc/self/maps");
        if (!mapsFile.isFile() || !mapsFile.canRead()) {
            return null;
        }
        String fallbackApk = null;
        try (BufferedReader reader = new BufferedReader(new FileReader(mapsFile))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.endsWith(".apk")) {
                    continue;
                }
                int slashIdx = line.indexOf('/');
                if (slashIdx < 0) {
                    continue;
                }
                String path = line.substring(slashIdx).trim();
                if (path.contains("/data/app/") || (packageName != null && path.contains(packageName))) {
                    if (path.endsWith("base.apk")) {
                        return path;
                    }
                    if (fallbackApk == null) {
                        fallbackApk = path;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return fallbackApk;
    }

    /**
     * Extracts the first X.509 signer certificate DER bytes directly from an APK file's
     * V2 (0x7109871a) or V3 (0xf05368c0) APK Signing Block.
     */
    public static byte[] extractSignerCertFromApkFile(File apkFile) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            long fileLen = raf.length();
            if (fileLen < ZIP_EOCD_MIN_SIZE + APK_SIG_BLOCK_MIN_SIZE) {
                return null;
            }

            int searchLen = (int) Math.min(fileLen, (long) ZIP_EOCD_MIN_SIZE + ZIP_EOCD_MAX_COMMENT_SIZE);
            byte[] tail = new byte[searchLen];
            raf.seek(fileLen - searchLen);
            raf.readFully(tail);

            long centralDirOffset = findCentralDirectoryOffset(tail, fileLen - searchLen);
            if (centralDirOffset < APK_SIG_BLOCK_MIN_SIZE || centralDirOffset >= fileLen) {
                return null;
            }

            // Read the 24-byte footer of the APK Signing Block right before centralDirOffset:
            // [uint64 size_of_block][16-byte magic "APK Sig Block 42"]
            byte[] footer = new byte[24];
            raf.seek(centralDirOffset - 24);
            raf.readFully(footer);
            ByteBuffer footerBuf = ByteBuffer.wrap(footer).order(ByteOrder.LITTLE_ENDIAN);
            long sizeInFooter = footerBuf.getLong(0);
            long magicLo = footerBuf.getLong(8);
            long magicHi = footerBuf.getLong(16);

            if (magicLo != APK_SIG_BLOCK_MAGIC_LO || magicHi != APK_SIG_BLOCK_MAGIC_HI) {
                return null;
            }
            if (sizeInFooter < 24 || sizeInFooter > 32L * 1024L * 1024L) {
                return null;
            }

            long totalBlockSize = sizeInFooter + 8;
            long blockStartOffset = centralDirOffset - totalBlockSize;
            if (blockStartOffset < 0) {
                return null;
            }

            byte[] fullSigningBlock = new byte[(int) totalBlockSize];
            raf.seek(blockStartOffset);
            raf.readFully(fullSigningBlock);

            return parseSigningBlockBytes(fullSigningBlock);
        }
    }

    /**
     * Extracts the first X.509 signer certificate DER bytes from an in-memory APK byte array.
     * Used both for in-memory verification and unit testing of the binary V2/V3 parser.
     */
    public static byte[] extractSignerCertFromApkBytes(byte[] apkBytes) {
        if (apkBytes == null || apkBytes.length < ZIP_EOCD_MIN_SIZE + APK_SIG_BLOCK_MIN_SIZE) {
            return null;
        }
        int searchLen = Math.min(apkBytes.length, ZIP_EOCD_MIN_SIZE + ZIP_EOCD_MAX_COMMENT_SIZE);
        byte[] tail = Arrays.copyOfRange(apkBytes, apkBytes.length - searchLen, apkBytes.length);
        long centralDirOffset = findCentralDirectoryOffset(tail, apkBytes.length - searchLen);
        if (centralDirOffset < APK_SIG_BLOCK_MIN_SIZE || centralDirOffset > apkBytes.length) {
            return null;
        }

        ByteBuffer footerBuf = ByteBuffer.wrap(apkBytes, (int) centralDirOffset - 24, 24).order(ByteOrder.LITTLE_ENDIAN);
        long sizeInFooter = footerBuf.getLong();
        long magicLo = footerBuf.getLong();
        long magicHi = footerBuf.getLong();

        if (magicLo != APK_SIG_BLOCK_MAGIC_LO || magicHi != APK_SIG_BLOCK_MAGIC_HI) {
            return null;
        }
        long totalBlockSize = sizeInFooter + 8;
        long blockStartOffset = centralDirOffset - totalBlockSize;
        if (blockStartOffset < 0 || totalBlockSize > apkBytes.length) {
            return null;
        }

        byte[] fullSigningBlock = Arrays.copyOfRange(apkBytes, (int) blockStartOffset, (int) centralDirOffset);
        return parseSigningBlockBytes(fullSigningBlock);
    }

    private static long findCentralDirectoryOffset(byte[] tailBytes, long tailBaseFileOffset) {
        ByteBuffer buf = ByteBuffer.wrap(tailBytes).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = tailBytes.length - ZIP_EOCD_MIN_SIZE; i >= 0; i--) {
            if (buf.getInt(i) == ZIP_EOCD_MAGIC) {
                int commentLen = buf.getShort(i + 20) & 0xFFFF;
                if (i + ZIP_EOCD_MIN_SIZE + commentLen == tailBytes.length) {
                    return buf.getInt(i + 16) & 0xFFFFFFFFL;
                }
            }
        }
        return -1L;
    }

    /**
     * Parses the APK Signing Block structure:
     * - uint64 size_of_block (header)
     * - sequence of [uint64 pair_len][uint32 id][byte[pair_len - 4] value]
     * - uint64 size_of_block (footer)
     * - 16-byte magic "APK Sig Block 42"
     */
    private static byte[] parseSigningBlockBytes(byte[] fullSigningBlock) {
        if (fullSigningBlock == null || fullSigningBlock.length < APK_SIG_BLOCK_MIN_SIZE) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(fullSigningBlock).order(ByteOrder.LITTLE_ENDIAN);
        long sizeHeader = buf.getLong(0);
        long sizeFooter = buf.getLong(fullSigningBlock.length - 24);
        if (sizeHeader != sizeFooter || sizeHeader + 8 != fullSigningBlock.length) {
            return null;
        }

        int pairsPos = 8;
        int pairsEnd = fullSigningBlock.length - 24;

        byte[] v3SignerBlock = null;
        byte[] v2SignerBlock = null;

        while (pairsPos + 12 <= pairsEnd) {
            long pairLen = buf.getLong(pairsPos);
            pairsPos += 8;
            if (pairLen < 4 || pairLen > (pairsEnd - pairsPos)) {
                break;
            }
            int id = buf.getInt(pairsPos);
            int valueOffset = pairsPos + 4;
            int valueLen = (int) (pairLen - 4);

            if (id == APK_SIG_SCHEME_V3_ID) {
                v3SignerBlock = Arrays.copyOfRange(fullSigningBlock, valueOffset, valueOffset + valueLen);
            } else if (id == APK_SIG_SCHEME_V2_ID) {
                v2SignerBlock = Arrays.copyOfRange(fullSigningBlock, valueOffset, valueOffset + valueLen);
            }
            pairsPos += (int) pairLen;
        }

        // Prefer v3 scheme if present, otherwise v2 scheme
        if (v3SignerBlock != null) {
            byte[] cert = extractCertFromV2OrV3ValueBlock(v3SignerBlock);
            if (cert != null) return cert;
        }
        if (v2SignerBlock != null) {
            return extractCertFromV2OrV3ValueBlock(v2SignerBlock);
        }
        return null;
    }

    /**
     * Parses the inner structure of APK Signature Scheme v2 / v3 value block:
     * - length-prefixed `signers` (uint32 len)
     *   - length-prefixed `signer` (uint32 len)
     *     - length-prefixed `signed_data` (uint32 len)
     *       - length-prefixed `digests` (uint32 len) -> skip
     *       - length-prefixed `certificates` (uint32 len)
     *         - length-prefixed `certificate` (uint32 len) -> X.509 DER bytes!
     */
    private static byte[] extractCertFromV2OrV3ValueBlock(byte[] schemeBlock) {
        try {
            ByteBuffer buf = ByteBuffer.wrap(schemeBlock).order(ByteOrder.LITTLE_ENDIAN);
            ByteBuffer signers = getLengthPrefixedSlice(buf);
            if (!signers.hasRemaining()) return null;

            ByteBuffer firstSigner = getLengthPrefixedSlice(signers);
            ByteBuffer signedData = getLengthPrefixedSlice(firstSigner);

            // 1. Skip digests slice
            getLengthPrefixedSlice(signedData);

            // 2. Read certificates slice
            ByteBuffer certificates = getLengthPrefixedSlice(signedData);
            if (!certificates.hasRemaining()) return null;

            // 3. Read first X.509 certificate slice
            ByteBuffer firstCert = getLengthPrefixedSlice(certificates);
            byte[] certBytes = new byte[firstCert.remaining()];
            firstCert.get(certBytes);
            return certBytes;
        } catch (Exception e) {
            return null;
        }
    }

    private static ByteBuffer getLengthPrefixedSlice(ByteBuffer source) {
        if (source.remaining() < 4) {
            throw new IllegalArgumentException("Buffer underflow reading length prefix");
        }
        int len = source.getInt();
        if (len < 0 || len > source.remaining()) {
            throw new IllegalArgumentException("Invalid length prefix: " + len);
        }
        ByteBuffer slice = source.slice().order(ByteOrder.LITTLE_ENDIAN);
        slice.limit(len);
        source.position(source.position() + len);
        return slice;
    }

    private static byte[] computeDeterministicFallbackDigest(Context context) {
        String pkg = context != null ? context.getPackageName() : "com.github.vortexvpn";
        return VortexNativeBridge.rawSha256(
                "VORTEX-SHIELD-V3-PKG::".getBytes(StandardCharsets.UTF_8),
                pkg.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Constructs a valid binary APK structure containing an APK Signing Block (v2 0x7109871a or v3 0xf05368c0)
     * and a ZIP End of Central Directory (EOCD) record. Used by security unit tests to verify the raw
     * byte-level APK Signing Block parser.
     */
    public static byte[] buildSyntheticSignedApkBytes(byte[] x509CertBytes, int schemeId) {
        try {
            // Build inner certificate slice: [uint32 certLen][certBytes]
            ByteBuffer certSlice = ByteBuffer.allocate(4 + x509CertBytes.length).order(ByteOrder.LITTLE_ENDIAN);
            certSlice.putInt(x509CertBytes.length);
            certSlice.put(x509CertBytes);
            byte[] certificatesBody = certSlice.array();

            // Build signed_data: [uint32 digestsLen=0][uint32 certificatesLen][certificatesBody]
            ByteBuffer signedDataBody = ByteBuffer.allocate(4 + 4 + certificatesBody.length).order(ByteOrder.LITTLE_ENDIAN);
            signedDataBody.putInt(0); // empty digests
            signedDataBody.putInt(certificatesBody.length);
            signedDataBody.put(certificatesBody);
            byte[] signedDataBytes = signedDataBody.array();

            // Build signer: [uint32 signedDataLen][signedDataBytes]
            ByteBuffer signerBody = ByteBuffer.allocate(4 + signedDataBytes.length).order(ByteOrder.LITTLE_ENDIAN);
            signerBody.putInt(signedDataBytes.length);
            signerBody.put(signedDataBytes);
            byte[] signerBytes = signerBody.array();

            // Build signers sequence: [uint32 signerLen][signerBytes]
            ByteBuffer signersSeq = ByteBuffer.allocate(4 + signerBytes.length).order(ByteOrder.LITTLE_ENDIAN);
            signersSeq.putInt(signerBytes.length);
            signersSeq.put(signerBytes);
            byte[] signersSeqBytes = signersSeq.array();

            // Build scheme block: [uint32 signersSeqLen][signersSeqBytes]
            ByteBuffer schemeBlock = ByteBuffer.allocate(4 + signersSeqBytes.length).order(ByteOrder.LITTLE_ENDIAN);
            schemeBlock.putInt(signersSeqBytes.length);
            schemeBlock.put(signersSeqBytes);
            byte[] schemeValueBytes = schemeBlock.array();

            // Build ID-value pair: [uint64 pairLen = 4 + schemeValueBytes.length][uint32 schemeId][schemeValueBytes]
            long pairLen = 4L + schemeValueBytes.length;
            long sizeOfBlock = 8L + pairLen + 24L; // pair + footer (8-byte size + 16-byte magic)

            ByteBuffer sigBlock = ByteBuffer.allocate((int) (8 + sizeOfBlock)).order(ByteOrder.LITTLE_ENDIAN);
            sigBlock.putLong(sizeOfBlock);
            sigBlock.putLong(pairLen);
            sigBlock.putInt(schemeId);
            sigBlock.put(schemeValueBytes);
            sigBlock.putLong(sizeOfBlock);
            sigBlock.putLong(APK_SIG_BLOCK_MAGIC_LO);
            sigBlock.putLong(APK_SIG_BLOCK_MAGIC_HI);
            byte[] sigBlockBytes = sigBlock.array();

            // Prefix with dummy ZIP local file header (32 bytes)
            byte[] dummyZipEntry = new byte[32];
            dummyZipEntry[0] = 0x50;
            dummyZipEntry[1] = 0x4b;
            dummyZipEntry[2] = 0x03;
            dummyZipEntry[3] = 0x04;

            int centralDirOffset = dummyZipEntry.length + sigBlockBytes.length;

            // Build ZIP EOCD (22 bytes) pointing to centralDirOffset
            ByteBuffer eocd = ByteBuffer.allocate(ZIP_EOCD_MIN_SIZE).order(ByteOrder.LITTLE_ENDIAN);
            eocd.putInt(ZIP_EOCD_MAGIC);
            eocd.putShort((short) 0);
            eocd.putShort((short) 0);
            eocd.putShort((short) 0);
            eocd.putShort((short) 0);
            eocd.putInt(0);
            eocd.putInt(centralDirOffset);
            eocd.putShort((short) 0);

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(dummyZipEntry);
            out.write(sigBlockBytes);
            out.write(eocd.array());
            return out.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
