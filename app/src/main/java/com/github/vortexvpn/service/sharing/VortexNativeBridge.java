package com.github.vortexvpn.service.sharing;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Vortex Shield V4 (Zero-Source-Trust & Anti-Frida Native Hardening) —
 * Native C++ JNI & Zero-`javax.crypto` AEAD Cryptographic Bridge.
 *
 * Security Guarantees:
 * 1. Polymorphic Build-Time Secret & Mixed Boolean-Arithmetic (MBA) Seed:
 *    Uses build-time generated `VortexPolymorphicGenerated` / `vortex_generated_polymorphic.h`
 *    derived from `VORTEX_BUILD_SECRET_HEX`.
 * 2. Zero `javax.crypto.Cipher` / `SecretKeySpec` Exposure:
 *    Executes AES-256-GCM (NIST SP 800-38D), HMAC-SHA256, HKDF-SHA256, and PBKDF2-HMAC-SHA512
 *    directly via `libvortex_shield.so` C++ JNI (and bit-identical raw register arithmetic when
 *    running in a host JVM without JNI), never instantiating `javax.crypto.Cipher` or `SecretKeySpec`.
 * 3. Native Syscall & RAM Integrity Entanglement:
 *    Mixes `/proc/self/status` (`TracerPid`), `/proc/self/maps` (Frida/Xposed/Zygisk detection),
 *    `.text` prologue integrity, Dual-Path APK Signing Block digest, and the Polymorphic Build Secret
 *    directly into the derived AEAD key—with ZERO `if (isHooked)` branches.
 */
public final class VortexNativeBridge {

    private static final boolean NATIVE_LOADED;

    // Test simulation hooks for verifying silent key poisoning under TracerPid / Frida / Build-Secret mismatch
    private static volatile int testSimulatedTracerPid = -1;
    private static volatile int testSimulatedIntrusionMask = -1;
    private static volatile byte[] testSimulatedBuildSeedOverride = null;
    private static volatile int testSimulatedConstantTamperMask = 0;
    private static volatile int latchedConstantTamperMask = 0;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("vortex_shield");
            loaded = true;
        } catch (Throwable ignored) {
            // Host JVM fallback if .so is not in java.library.path
        }
        NATIVE_LOADED = loaded;
    }

    private VortexNativeBridge() {
    }

    private static native boolean nativeIsLoadedAndVerified();

    private static native long nativeGetCompiledBuildTimestampMs();

    private static native boolean nativeFillWhiteBoxArxRaw(ByteBuffer directBuffer32);

    private static native void nativeZeroizeDirectBuffer(ByteBuffer directBuffer);

    private static native void nativeZeroizeByteArray(byte[] array);

    private static native byte[] nativeExtractApkSigningBlockDigest(String explicitApkPath);

    private static native long nativeExtractApkDexCrcAndVfsCheck(String explicitApkPath);

    private static native byte[] nativeUnmaskDomainKey(
            int domainTag,
            int simTracerPid,
            int simIntrusionMask
    );

    private static native byte[] nativeComputeEntangledIntegrityKey(
            byte[] apkDualPathDigest,
            int simTracerPid,
            int simIntrusionMask,
            byte[] simBuildSeedOverride
    );

    private static native byte[] nativeAeadSeal(
            byte[] key32,
            byte[] iv12,
            byte[] aad,
            byte[] plaintext
    );

    private static native byte[] nativeAeadOpen(
            byte[] key32,
            byte[] iv12,
            byte[] aad,
            byte[] ciphertextWithTag
    );

    private static native byte[] nativeSplitKey4WayAndWipe(
            byte[] key32,
            byte[] maskNonce12
    );

    private static native byte[] nativeReconstructKey4Way(
            byte[] shares128,
            byte[] maskNonce12
    );

    private static native byte[] nativeCloakStealthEnvelope(
            byte[] rawEnvelopeBytes,
            byte[] nonce12
    );

    private static native byte[] nativeUncloakStealthEnvelope(
            byte[] cloakedBytes
    );

    private static native byte[] nativeTransformWhiteBoxFeistel32(
            byte[] input32,
            byte[] contextBytes,
            int domainTag,
            int simTracerPid,
            int simIntrusionMask
    );

    public static boolean isNativeLibraryLoaded() {
        if (!NATIVE_LOADED) return false;
        try {
            return nativeIsLoadedAndVerified();
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Returns the immutable build timestamp floor compiled into the binary (`VORTEX_BUILD_TIMESTAMP_MS`).
     * Used by {@link SecureTimeKeeper} to defeat `pm clear` (Clear App Data) + clock rollback attacks.
     */
    public static long getCompiledBuildTimestampMillis() {
        if (NATIVE_LOADED) {
            try {
                long ts = nativeGetCompiledBuildTimestampMs();
                if (ts > 0L) return ts;
            } catch (Throwable ignored) {
            }
        }
        return VortexPolymorphicGenerated.BUILD_TIMESTAMP_MS;
    }

    /**
     * Computes the live 32-bit runtime tamper syndrome (`0` in an untampered build; non-zero
     * when any debugger, Frida/Xposed/Zygisk memory map, injected thread, constant-tamper latch,
     * or simulated tamper state is active).
     */
    public static int computeLiveTamperSyndrome() {
        int liveTracer = (testSimulatedTracerPid >= 0) ? testSimulatedTracerPid : readProcStatusTracerPidFallback();
        int liveIntrusion = (testSimulatedIntrusionMask >= 0)
                ? testSimulatedIntrusionMask
                : (scanProcMapsIntrusionFallback() | scanProcTaskThreadsFallback());
        int constantTamper = (latchedConstantTamperMask | testSimulatedConstantTamperMask) & 0xFF;
        return liveTracer ^ (liveIntrusion << 16) ^ (constantTamper << 8);
    }

    private static int getEffectiveNativeIntrusionArg() {
        int constantTamper = (latchedConstantTamperMask | testSimulatedConstantTamperMask) & 0xFF;
        if (constantTamper == 0) {
            return testSimulatedIntrusionMask;
        }
        int base = (testSimulatedIntrusionMask >= 0)
                ? testSimulatedIntrusionMask
                : (scanProcMapsIntrusionFallback() | scanProcTaskThreadsFallback());
        return base | (constantTamper << 4);
    }

    private static byte[] unmaskCompiledDomainKey(byte[] maskedTable32, int domainTag) {
        if (NATIVE_LOADED) {
            try {
                byte[] res = nativeUnmaskDomainKey(domainTag, testSimulatedTracerPid, getEffectiveNativeIntrusionArg());
                if (res != null && res.length == 32) {
                    return res;
                }
            } catch (Throwable ignored) {
            }
        }
        int syndrome = computeLiveTamperSyndrome();
        return VortexPolymorphicGenerated.unmaskDomainKey32(maskedTable32, domainTag, syndrome);
    }

    /**
     * Returns a copy of the White-Box masked 32-byte table stored in bytecode for the given domain tag (`1..6`).
     */
    public static byte[] getCompiledMaskedDomainKeySnapshot(int domainTag) {
        switch (domainTag) {
            case VortexPolymorphicGenerated.TAG_BUILD_SECRET_DIGEST:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_BUILD_SECRET_DIGEST, 32);
            case VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_DOMAIN_INNER_STREAM_KEY, 32);
            case VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_DOMAIN_OUTER_AEAD_KEY, 32);
            case VortexPolymorphicGenerated.TAG_APK_BINDING_KEY:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_DOMAIN_APK_BINDING_KEY, 32);
            case VortexPolymorphicGenerated.TAG_FILE_CONTEXT_KEY:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_DOMAIN_FILE_CONTEXT_KEY, 32);
            case VortexPolymorphicGenerated.TAG_CONFIG_CONTEXT_KEY:
                return Arrays.copyOf(VortexPolymorphicGenerated.MASKED_DOMAIN_CONFIG_CONTEXT_KEY, 32);
            default:
                throw new IllegalArgumentException("Unknown domainTag: " + domainTag);
        }
    }

    /**
     * Returns a copy of the 32-byte build-time polymorphic secret digest unmasked at runtime
     * with live tamper-syndrome entanglement.
     */
    public static byte[] getCompiledBuildSecretDigest() {
        if (testSimulatedBuildSeedOverride != null && testSimulatedBuildSeedOverride.length >= 32) {
            int syndrome = computeLiveTamperSyndrome();
            byte[] copy = Arrays.copyOf(testSimulatedBuildSeedOverride, 32);
            for (int i = 0; i < 8; i++) {
                int poison = VortexPolymorphicGenerated.branchlessPoisonMix32(syndrome, i, VortexPolymorphicGenerated.TAG_BUILD_SECRET_DIGEST);
                copy[i * 4] ^= (byte) (poison >>> 24);
                copy[i * 4 + 1] ^= (byte) (poison >>> 16);
                copy[i * 4 + 2] ^= (byte) (poison >>> 8);
                copy[i * 4 + 3] ^= (byte) poison;
            }
            return copy;
        }
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_BUILD_SECRET_DIGEST,
                VortexPolymorphicGenerated.TAG_BUILD_SECRET_DIGEST
        );
    }

    public static byte[] getCompiledBuildMarker() {
        return Arrays.copyOf(VortexPolymorphicGenerated.BUILD_MARKER, VortexPolymorphicGenerated.BUILD_MARKER.length);
    }

    public static byte[] getCompiledInnerStreamDomainKey() {
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_DOMAIN_INNER_STREAM_KEY,
                VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY
        );
    }

    public static byte[] getCompiledOuterAeadDomainKey() {
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_DOMAIN_OUTER_AEAD_KEY,
                VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY
        );
    }

    public static byte[] getCompiledApkBindingDomainKey() {
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_DOMAIN_APK_BINDING_KEY,
                VortexPolymorphicGenerated.TAG_APK_BINDING_KEY
        );
    }

    public static byte[] getCompiledFileContextDomainKey() {
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_DOMAIN_FILE_CONTEXT_KEY,
                VortexPolymorphicGenerated.TAG_FILE_CONTEXT_KEY
        );
    }

    public static byte[] getCompiledConfigContextDomainKey() {
        return unmaskCompiledDomainKey(
                VortexPolymorphicGenerated.MASKED_DOMAIN_CONFIG_CONTEXT_KEY,
                VortexPolymorphicGenerated.TAG_CONFIG_CONTEXT_KEY
        );
    }

    public static int[] getCompiledMbaOddConstants() {
        return Arrays.copyOf(VortexPolymorphicGenerated.POLYMORPHIC_MBA_CONSTANTS, 8);
    }

    public static int[] getCompiledPolymorphicArxA() {
        return Arrays.copyOf(VortexPolymorphicGenerated.POLYMORPHIC_ARX_A, 8);
    }

    public static int[] getCompiledPolymorphicArxB() {
        return Arrays.copyOf(VortexPolymorphicGenerated.POLYMORPHIC_ARX_B, 8);
    }

    public static byte[] getCompiledPolymorphicSbox() {
        return Arrays.copyOf(VortexPolymorphicGenerated.POLYMORPHIC_SBOX, 256);
    }

    public static byte[] getCompiledPolymorphicInvSbox() {
        return Arrays.copyOf(VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX, 256);
    }

    public static void setSimulatedRuntimeIntegrityStateForTest(
            int simulatedTracerPid,
            int simulatedIntrusionMask,
            byte[] simulatedBuildSeedOverride
    ) {
        testSimulatedTracerPid = simulatedTracerPid;
        testSimulatedIntrusionMask = simulatedIntrusionMask;
        testSimulatedBuildSeedOverride = simulatedBuildSeedOverride != null
                ? Arrays.copyOf(simulatedBuildSeedOverride, 32)
                : null;
    }

    public static void setSimulatedConstantTamperMaskForTest(int simulatedConstantAnomalyMask) {
        testSimulatedConstantTamperMask = simulatedConstantAnomalyMask & 0xFF;
    }

    public static void clearSimulatedRuntimeIntegrityStateForTest() {
        testSimulatedTracerPid = -1;
        testSimulatedIntrusionMask = -1;
        testSimulatedConstantTamperMask = 0;
        latchedConstantTamperMask = 0;
        if (testSimulatedBuildSeedOverride != null) {
            Arrays.fill(testSimulatedBuildSeedOverride, (byte) 0);
            testSimulatedBuildSeedOverride = null;
        }
    }

    /**
     * Immutable, non-sensitive diagnostic report produced during application startup to verify
     * that the polymorphic shield and all `VORTEX_BUILD_SECRET_HEX` derived constants initialized
     * properly without exposing any secret or key material.
     */
    public static final class PolymorphicShieldVerificationReport {
        public final boolean verified;
        public final boolean constantsPresentAndValid;
        public final boolean sboxBijectionValid;
        public final boolean mbaAndArxValid;
        public final int verifiedDomainCount;
        public final boolean whiteBoxSelfTestPassed;
        public final boolean nativeLibraryLoaded;
        public final int constantAnomalyMask;
        public final int liveTamperSyndrome;
        public final String publicMarkerId;
        public final long buildTimestampMs;

        public PolymorphicShieldVerificationReport(
                boolean verified,
                boolean constantsPresentAndValid,
                boolean sboxBijectionValid,
                boolean mbaAndArxValid,
                int verifiedDomainCount,
                boolean whiteBoxSelfTestPassed,
                boolean nativeLibraryLoaded,
                int constantAnomalyMask,
                int liveTamperSyndrome,
                String publicMarkerId,
                long buildTimestampMs
        ) {
            this.verified = verified;
            this.constantsPresentAndValid = constantsPresentAndValid;
            this.sboxBijectionValid = sboxBijectionValid;
            this.mbaAndArxValid = mbaAndArxValid;
            this.verifiedDomainCount = verifiedDomainCount;
            this.whiteBoxSelfTestPassed = whiteBoxSelfTestPassed;
            this.nativeLibraryLoaded = nativeLibraryLoaded;
            this.constantAnomalyMask = constantAnomalyMask;
            this.liveTamperSyndrome = liveTamperSyndrome;
            this.publicMarkerId = publicMarkerId != null ? publicMarkerId : "UNKNOWN";
            this.buildTimestampMs = buildTimestampMs;
        }

        public boolean isVerified() {
            return verified;
        }

        public String toSafeDiagnosticLogLine() {
            return String.format(
                    java.util.Locale.US,
                    "PolymorphicShield init: status=%s markerId=%s constants=%s domains=%d/6 sboxBijection=%s mbaArx=%s wbSelfTest=%s engine=%s syndrome=0x%08X",
                    verified ? "VERIFIED" : "TAMPER_DETECTED",
                    publicMarkerId,
                    constantsPresentAndValid ? "VALID" : String.format(java.util.Locale.US, "TAMPERED(0x%02X)", constantAnomalyMask),
                    verifiedDomainCount,
                    sboxBijectionValid ? "OK" : "FAIL",
                    mbaAndArxValid ? "OK" : "FAIL",
                    whiteBoxSelfTestPassed ? "OK" : "FAIL",
                    nativeLibraryLoaded ? "NATIVE_JNI" : "JVM_REGISTER",
                    liveTamperSyndrome
            );
        }
    }

    // A definite invalid compiled parameter (marker, mixing constants, S-box or domain tables).
    // Do not turn generic debugger/OS signals or the absence of a report into a sharing lockout.
    static boolean hasConfirmedShareParameterFailure() {
        return (latchedConstantTamperMask & 0x1f) != 0;
    }

    private static int countDistinctBytes(byte[] arr) {
        if (arr == null || arr.length == 0) return 0;
        boolean[] seen = new boolean[256];
        int count = 0;
        for (byte b : arr) {
            int idx = b & 0xFF;
            if (!seen[idx]) {
                seen[idx] = true;
                count++;
            }
        }
        return count;
    }

    private static int countDistinctInts(int[] arr) {
        if (arr == null || arr.length == 0) return 0;
        int count = 0;
        for (int i = 0; i < arr.length; i++) {
            boolean duplicate = false;
            for (int j = 0; j < i; j++) {
                if (arr[i] == arr[j]) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                count++;
            }
        }
        return count;
    }

    /**
     * Validates at runtime that all `VORTEX_BUILD_SECRET_HEX` derived constants (public build marker,
     * MBA odd multipliers, ARX tables, 256-byte S-Box/Inverse-S-Box mathematical bijection, and all 6
     * White-Box masked domain tables) are present, non-degenerate, and pass a round-trip White-Box
     * unmask + off-heap DirectByteBuffer self-test.
     *
     * If any constant anomaly or runtime tamper syndrome is detected:
     * 1. Latches `latchedConstantTamperMask` so unauthorized attempts to zero or patch constants
     *    poison all derived keys rather than bypassing the polymorphic shield.
     * 2. Emits a controlled, non-sensitive diagnostic log via `VortexLogManager` so initialization
     *    or tampering never fails silently.
     */
    public static PolymorphicShieldVerificationReport verifyPolymorphicShieldStartupIntegrity() {
        int anomalyMask = 0;
        String markerId = "INVALID";

        // 1. Validate public BUILD_MARKER and compiled build timestamp floor (bit 0x01)
        byte[] marker = VortexPolymorphicGenerated.BUILD_MARKER;
        long buildTs = getCompiledBuildTimestampMillis();
        if (marker == null || marker.length != 16 || countDistinctBytes(marker) < 4 || buildTs < 1761955200000L) {
            anomalyMask |= 0x01;
        } else {
            markerId = String.format(
                    java.util.Locale.US,
                    "%02X%02X%02X%02X",
                    marker[0] & 0xFF,
                    marker[1] & 0xFF,
                    marker[2] & 0xFF,
                    marker[3] & 0xFF
            );
        }

        // 2. Validate MBA odd constants & non-degenerate MBA combiner (bit 0x02)
        int[] mba = VortexPolymorphicGenerated.POLYMORPHIC_MBA_CONSTANTS;
        boolean mbaValid = (mba != null && mba.length == 8 && countDistinctInts(mba) >= 4);
        if (mbaValid) {
            for (int v : mba) {
                if ((v & 1) == 0) {
                    mbaValid = false;
                    break;
                }
            }
            if (mba[0] != VortexPolymorphicGenerated.MBA_KEY_1
                    || mba[1] != VortexPolymorphicGenerated.MBA_KEY_2
                    || (mba[2] | 1) != VortexPolymorphicGenerated.MBA_XOR_MASK) {
                mbaValid = false;
            }
            int probe1 = VortexPolymorphicGenerated.mbaCombine(0x13579BDF, 0x2468ACE0, 1);
            int probe2 = VortexPolymorphicGenerated.mbaCombine(0x13579BDF, 0x2468ACE0, 2);
            if (probe1 == probe2 || probe1 == 0) {
                mbaValid = false;
            }
        }
        if (!mbaValid) {
            anomalyMask |= 0x02;
        }

        // 3. Validate ARX_A & ARX_B tables (bit 0x04)
        int[] arxA = VortexPolymorphicGenerated.POLYMORPHIC_ARX_A;
        int[] arxB = VortexPolymorphicGenerated.POLYMORPHIC_ARX_B;
        boolean arxValid = (arxA != null && arxA.length == 8
                && arxB != null && arxB.length == 8
                && countDistinctInts(arxA) >= 4
                && countDistinctInts(arxB) >= 4
                && !Arrays.equals(arxA, arxB));
        if (!arxValid) {
            anomalyMask |= 0x04;
        }

        // 4. Validate 256-byte S-Box & Inverse S-Box bijection (bit 0x08)
        byte[] sbox = VortexPolymorphicGenerated.POLYMORPHIC_SBOX;
        byte[] invSbox = VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX;
        boolean sboxValid = (sbox != null && sbox.length == 256 && invSbox != null && invSbox.length == 256);
        if (sboxValid) {
            if ((sbox[0] & 0xFF) == 0) {
                sboxValid = false;
            } else {
                boolean[] seenSbox = new boolean[256];
                for (int i = 0; i < 256; i++) {
                    int s = sbox[i] & 0xFF;
                    int inv = invSbox[s] & 0xFF;
                    int rev = sbox[invSbox[i] & 0xFF] & 0xFF;
                    if (seenSbox[s] || inv != i || rev != i) {
                        sboxValid = false;
                        break;
                    }
                    seenSbox[s] = true;
                }
            }
        }
        if (!sboxValid) {
            anomalyMask |= 0x08;
        }

        // 5. Validate all 6 White-Box Masked Domain Key tables (bit 0x10)
        byte[][] maskedTables = new byte[][]{
                VortexPolymorphicGenerated.MASKED_BUILD_SECRET_DIGEST,
                VortexPolymorphicGenerated.MASKED_DOMAIN_INNER_STREAM_KEY,
                VortexPolymorphicGenerated.MASKED_DOMAIN_OUTER_AEAD_KEY,
                VortexPolymorphicGenerated.MASKED_DOMAIN_APK_BINDING_KEY,
                VortexPolymorphicGenerated.MASKED_DOMAIN_FILE_CONTEXT_KEY,
                VortexPolymorphicGenerated.MASKED_DOMAIN_CONFIG_CONTEXT_KEY
        };
        int validDomainTables = 0;
        for (int i = 0; i < maskedTables.length; i++) {
            byte[] t = maskedTables[i];
            if (t != null && t.length == 32 && countDistinctBytes(t) >= 8) {
                boolean unique = true;
                for (int j = 0; j < i; j++) {
                    if (Arrays.equals(t, maskedTables[j])) {
                        unique = false;
                        break;
                    }
                }
                if (unique) {
                    validDomainTables++;
                }
            }
        }
        if (validDomainTables != 6) {
            anomalyMask |= 0x10;
        }

        // 6. Round-trip White-Box unmask & off-heap ARX self-test (bit 0x20)
        boolean wbSelfTestOk = false;
        ByteBuffer directBuf = ByteBuffer.allocateDirect(32);
        byte[] arxProbe = new byte[32];
        byte[][] unmaskedProbes = new byte[6][];
        try {
            if (sboxValid && mbaValid && arxValid && validDomainTables == 6) {
                boolean allUnmaskedValid = true;
                for (int tag = 1; tag <= 6; tag++) {
                    byte[] unmasked = unmaskCompiledDomainKey(maskedTables[tag - 1], tag);
                    unmaskedProbes[tag - 1] = unmasked;
                    if (unmasked == null || unmasked.length != 32
                            || countDistinctBytes(unmasked) < 8
                            || Arrays.equals(unmasked, maskedTables[tag - 1])) {
                        allUnmaskedValid = false;
                        break;
                    }
                }
                if (allUnmaskedValid) {
                    // Tag 1 (BUILD_SECRET_DIGEST) and Tag 4 (APK_BINDING_KEY) are masked with distinct
                    // White-Box masks (!Arrays.equals(maskedTables[0], maskedTables[3])) and must unmask
                    // to the same 32-byte APK-binding seed, while all 5 domain keys (tags 2..6) must be pairwise distinct.
                    if (!Arrays.equals(unmaskedProbes[0], unmaskedProbes[3])) {
                        allUnmaskedValid = false;
                    }
                    for (int tagA = 2; tagA <= 6 && allUnmaskedValid; tagA++) {
                        for (int tagB = tagA + 1; tagB <= 6; tagB++) {
                            if (Arrays.equals(unmaskedProbes[tagA - 1], unmaskedProbes[tagB - 1])) {
                                allUnmaskedValid = false;
                                break;
                            }
                        }
                    }
                }
                fillWhiteBoxArxDirect(directBuf);
                directBuf.get(arxProbe);
                byte[] feistelProbe = transformThroughWhiteBoxFeistel32(
                        arxProbe,
                        marker,
                        VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY
                );
                try {
                    if (allUnmaskedValid
                            && countDistinctBytes(arxProbe) >= 8
                            && feistelProbe != null
                            && feistelProbe.length == 32
                            && countDistinctBytes(feistelProbe) >= 8
                            && !Arrays.equals(arxProbe, feistelProbe)) {
                        wbSelfTestOk = true;
                    }
                } finally {
                    zeroizeByteArray(feistelProbe);
                }
            }
        } catch (Throwable t) {
            wbSelfTestOk = false;
        } finally {
            for (int i = 0; i < unmaskedProbes.length; i++) {
                if (unmaskedProbes[i] != null) {
                    zeroizeByteArray(unmaskedProbes[i]);
                }
            }
            zeroizeByteArray(arxProbe);
            zeroizeBuffer(directBuf);
        }
        if (!wbSelfTestOk) {
            anomalyMask |= 0x20;
        }

        // 7. Honor test-simulated constant tamper state (bit 0x40)
        if (testSimulatedConstantTamperMask != 0) {
            anomalyMask |= (testSimulatedConstantTamperMask & 0xFF);
        }

        if (anomalyMask != 0) {
            latchedConstantTamperMask |= (anomalyMask & 0xFF);
        }

        int liveSyndrome = computeLiveTamperSyndrome();
        boolean nativeLoaded = isNativeLibraryLoaded();
        boolean constantsOk = (anomalyMask == 0);
        boolean fullyVerified = constantsOk && (liveSyndrome == 0);

        PolymorphicShieldVerificationReport report = new PolymorphicShieldVerificationReport(
                fullyVerified,
                constantsOk,
                sboxValid && (anomalyMask & 0x08) == 0,
                mbaValid && arxValid && (anomalyMask & 0x06) == 0,
                 (anomalyMask & 0x10) == 0 ? validDomainTables : 0,
                wbSelfTestOk && (anomalyMask & 0x20) == 0,
                nativeLoaded,
                anomalyMask,
                liveSyndrome,
                markerId,
                buildTs
        );

        com.github.vortexvpn.tunnel.VortexLogManager.log("Shield", report.toSafeDiagnosticLogLine());
        if (!fullyVerified) {
            com.github.vortexvpn.tunnel.VortexLogManager.log(
                    "Shield",
                    String.format(
                            java.util.Locale.US,
                            "ALERT: Polymorphic shield tamper/anomaly detected (anomaly=0x%02X syndrome=0x%08X) — domain key schedule poisoned",
                            anomalyMask,
                            liveSyndrome
                    )
            );
        }
        return report;
    }

    /**
     * Populates a 32-byte off-heap {@link ByteBuffer#allocateDirect(int)} with the polymorphic
     * MBA + Non-linear S-Box + ARX White-Box seed.
     */
    public static void fillWhiteBoxArxDirect(ByteBuffer directBuf32) {
        if (directBuf32 == null || directBuf32.capacity() < 32) {
            throw new IllegalArgumentException("Direct buffer must have capacity >= 32");
        }
        directBuf32.clear();
        if (NATIVE_LOADED && directBuf32.isDirect()
                && testSimulatedBuildSeedOverride == null
                && testSimulatedTracerPid < 0
                && testSimulatedIntrusionMask < 0
                && latchedConstantTamperMask == 0
                && testSimulatedConstantTamperMask == 0) {
            try {
                if (nativeFillWhiteBoxArxRaw(directBuf32)) {
                    directBuf32.position(0).limit(32);
                    return;
                }
            } catch (Throwable ignored) {
            }
        }
        byte[] buildSecret = getCompiledBuildSecretDigest();
        try {
            for (int i = 0; i < 8; i++) {
                int a = VortexPolymorphicGenerated.POLYMORPHIC_ARX_A[i];
                int b = VortexPolymorphicGenerated.POLYMORPHIC_ARX_B[7 - i];
                int mba = VortexPolymorphicGenerated.mbaCombine(a, b, i);
                int mixed = Integer.rotateLeft(a ^ mba, (i * 5) + 3)
                        + Integer.rotateRight(b ^ mba, (i * 3) + 1);
                byte b0 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mixed >>> 24) & 0xFF];
                byte b1 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mixed >>> 16) & 0xFF];
                byte b2 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mixed >>> 8) & 0xFF];
                byte b3 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[mixed & 0xFF];
                directBuf32.put((byte) (b0 ^ buildSecret[i * 4]));
                directBuf32.put((byte) (b1 ^ buildSecret[i * 4 + 1]));
                directBuf32.put((byte) (b2 ^ buildSecret[i * 4 + 2]));
                directBuf32.put((byte) (b3 ^ buildSecret[i * 4 + 3]));
            }
            directBuf32.flip();
        } finally {
            zeroizeByteArray(buildSecret);
        }
    }

    /**
     * Extracts the APK Signing Block (v2/v3) X.509 certificate SHA-256 directly in C++ from `/proc/self/maps`
     * or the specified APK path.
     */
    public static byte[] extractApkSigningBlockDigestNative(String explicitApkPath) {
        if (NATIVE_LOADED) {
            try {
                byte[] res = nativeExtractApkSigningBlockDigest(explicitApkPath);
                if (res != null && res.length == 32) {
                    return res;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    /**
     * Extracts the packed 64-bit `(vfs_tamper_mask << 32) | classes_dex_crc32` directly in C++ from
     * `/proc/self/maps` or the specified APK path.
     */
    public static long extractApkDexCrcAndVfsCheckNative(String explicitApkPath) {
        if (NATIVE_LOADED) {
            try {
                return nativeExtractApkDexCrcAndVfsCheck(explicitApkPath);
            } catch (Throwable ignored) {
            }
        }
        return 0L;
    }

    /**
     * Computes the 32-byte V4 Entangled Runtime Integrity & Build-Secret Key.
     * Silently mixes:
     * - Polymorphic build secret (`MASKED_BUILD_SECRET_DIGEST` unmasked with live syndrome)
     * - Dual-Path APK Signing Block & PackageManager digest
     * - Live `/proc/self/status` `TracerPid` (0 in normal execution)
     * - Live `/proc/self/maps` & `/proc/self/task` Frida/Xposed/Zygisk intrusion bitmask (0 in normal execution)
     * - Live `.text` prologue inline-hook verification (0 in normal execution)
     *
     * Contains ZERO `if (isHooked)` branches: any debugger, Frida injection, or build-secret
     * mismatch silently changes the returned 32-byte key, causing AEAD decryption to fail with
     * tag mismatch.
     */
    public static byte[] computeEntangledIntegrityKey(byte[] apkDualPathDigest32) {
        byte[] apkDigest = (apkDualPathDigest32 != null && apkDualPathDigest32.length >= 32)
                ? Arrays.copyOf(apkDualPathDigest32, 32)
                : new byte[32];
        if (NATIVE_LOADED) {
            try {
                byte[] nativeKey = nativeComputeEntangledIntegrityKey(
                        apkDigest,
                        testSimulatedTracerPid,
                        getEffectiveNativeIntrusionArg(),
                        testSimulatedBuildSeedOverride
                );
                if (nativeKey != null && nativeKey.length == 32) {
                    zeroizeByteArray(apkDigest);
                    return nativeKey;
                }
            } catch (Throwable ignored) {
            }
        }

        byte[] buildSeed = getCompiledBuildSecretDigest();
        byte[] stateBuf = new byte[72];
        try {
            int liveTracer = (testSimulatedTracerPid >= 0) ? testSimulatedTracerPid : readProcStatusTracerPidFallback();
            int liveIntrusion = (testSimulatedIntrusionMask >= 0)
                    ? testSimulatedIntrusionMask
                    : (scanProcMapsIntrusionFallback() | scanProcTaskThreadsFallback());
            int liveTextHook = 0;

            int telemetryWord = VortexPolymorphicGenerated.mbaCombine(
                    liveTracer ^ (liveIntrusion << 16) ^ (liveTextHook << 24),
                    0x56545834, // "VTX4"
                    0
            );

            System.arraycopy(buildSeed, 0, stateBuf, 0, 32);
            System.arraycopy(apkDigest, 0, stateBuf, 32, 32);
            writeBe32(stateBuf, 64, telemetryWord);
            writeBe32(stateBuf, 68, liveTracer | (liveIntrusion << 8) | (liveTextHook << 16));

            return rawHmacSha256(buildSeed, stateBuf);
        } finally {
            zeroizeByteArray(apkDigest);
            zeroizeByteArray(buildSeed);
            zeroizeByteArray(stateBuf);
        }
    }

    /**
     * Native-Only AEAD AES-256-GCM Seal (Encryption + 128-bit GHASH Authentication Tag).
     * Never instantiates `javax.crypto.Cipher` or `javax.crypto.spec.SecretKeySpec`.
     */
    public static byte[] aeadSealAes256Gcm(byte[] key32, byte[] iv12, byte[] aad, byte[] plaintext) {
        if (key32 == null || key32.length != 32 || iv12 == null || iv12.length != 12 || plaintext == null) {
            throw new IllegalArgumentException("Invalid AES-256-GCM parameters");
        }
        if (NATIVE_LOADED) {
            try {
                byte[] out = nativeAeadSeal(key32, iv12, aad, plaintext);
                if (out != null) {
                    return out;
                }
            } catch (Throwable ignored) {
            }
        }
        return rawAes256GcmSeal(key32, iv12, aad, plaintext);
    }

    /**
     * Native-Only AEAD AES-256-GCM Open (Constant-Time 128-bit GHASH Tag Verification + Decryption).
     * Never instantiates `javax.crypto.Cipher` or `javax.crypto.spec.SecretKeySpec`.
     * Returns `null` if the 128-bit authentication tag fails verification.
     */
    public static byte[] aeadOpenAes256Gcm(byte[] key32, byte[] iv12, byte[] aad, byte[] ciphertextWithTag) {
        if (key32 == null || key32.length != 32 || iv12 == null || iv12.length != 12
                || ciphertextWithTag == null || ciphertextWithTag.length < 16) {
            return null;
        }
        if (NATIVE_LOADED) {
            try {
                return nativeAeadOpen(key32, iv12, aad, ciphertextWithTag);
            } catch (Throwable ignored) {
            }
        }
        return rawAes256GcmOpen(key32, iv12, aad, ciphertextWithTag);
    }

    /**
     * Deterministically overwrites a `ByteBuffer` (both Direct off-heap and heap-backed) with zeros.
     */
    public static void zeroizeBuffer(ByteBuffer buffer) {
        if (buffer == null) return;
        if (NATIVE_LOADED && buffer.isDirect()) {
            try {
                nativeZeroizeDirectBuffer(buffer);
                buffer.clear();
                return;
            } catch (Throwable ignored) {
            }
        }
        int cap = buffer.capacity();
        buffer.clear();
        for (int i = 0; i < cap; i++) {
            buffer.put(i, (byte) 0);
        }
        buffer.clear();
    }

    /**
     * Deterministically overwrites a `byte[]` with zeros using native compiler memory barrier when loaded.
     */
    public static void zeroizeByteArray(byte[] array) {
        if (array == null || array.length == 0) return;
        if (NATIVE_LOADED) {
            try {
                nativeZeroizeByteArray(array);
                return;
            } catch (Throwable ignored) {
            }
        }
        Arrays.fill(array, (byte) 0);
    }

    // =========================================================================
    // Pure Register/Byte-Array Cryptographic Engine (Zero javax.crypto.* usage)
    // =========================================================================

    private static final int[] SHA256_K = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private static final byte[] AES_SBOX = {
            (byte)0x63,(byte)0x7c,(byte)0x77,(byte)0x7b,(byte)0xf2,(byte)0x6b,(byte)0x6f,(byte)0xc5,(byte)0x30,(byte)0x01,(byte)0x67,(byte)0x2b,(byte)0xfe,(byte)0xd7,(byte)0xab,(byte)0x76,
            (byte)0xca,(byte)0x82,(byte)0xc9,(byte)0x7d,(byte)0xfa,(byte)0x59,(byte)0x47,(byte)0xf0,(byte)0xad,(byte)0xd4,(byte)0xa2,(byte)0xaf,(byte)0x9c,(byte)0xa4,(byte)0x72,(byte)0xc0,
            (byte)0xb7,(byte)0xfd,(byte)0x93,(byte)0x26,(byte)0x36,(byte)0x3f,(byte)0xf7,(byte)0xcc,(byte)0x34,(byte)0xa5,(byte)0xe5,(byte)0xf1,(byte)0x71,(byte)0xd8,(byte)0x31,(byte)0x15,
            (byte)0x04,(byte)0xc7,(byte)0x23,(byte)0xc3,(byte)0x18,(byte)0x96,(byte)0x05,(byte)0x9a,(byte)0x07,(byte)0x12,(byte)0x80,(byte)0xe2,(byte)0xeb,(byte)0x27,(byte)0xb2,(byte)0x75,
            (byte)0x09,(byte)0x83,(byte)0x2c,(byte)0x1a,(byte)0x1b,(byte)0x6e,(byte)0x5a,(byte)0xa0,(byte)0x52,(byte)0x3b,(byte)0xd6,(byte)0xb3,(byte)0x29,(byte)0xe3,(byte)0x2f,(byte)0x84,
            (byte)0x53,(byte)0xd1,(byte)0x00,(byte)0xed,(byte)0x20,(byte)0xfc,(byte)0xb1,(byte)0x5b,(byte)0x6a,(byte)0xcb,(byte)0xbe,(byte)0x39,(byte)0x4a,(byte)0x4c,(byte)0x58,(byte)0xcf,
            (byte)0xd0,(byte)0xef,(byte)0xaa,(byte)0xfb,(byte)0x43,(byte)0x4d,(byte)0x33,(byte)0x85,(byte)0x45,(byte)0xf9,(byte)0x02,(byte)0x7f,(byte)0x50,(byte)0x3c,(byte)0x9f,(byte)0xa8,
            (byte)0x51,(byte)0xa3,(byte)0x40,(byte)0x8f,(byte)0x92,(byte)0x9d,(byte)0x38,(byte)0xf5,(byte)0xbc,(byte)0xb6,(byte)0xda,(byte)0x21,(byte)0x10,(byte)0xff,(byte)0xf3,(byte)0xd2,
            (byte)0xcd,(byte)0x0c,(byte)0x13,(byte)0xec,(byte)0x5f,(byte)0x97,(byte)0x44,(byte)0x17,(byte)0xc4,(byte)0xa7,(byte)0x7e,(byte)0x3d,(byte)0x64,(byte)0x5d,(byte)0x19,(byte)0x73,
            (byte)0x60,(byte)0x81,(byte)0x4f,(byte)0xdc,(byte)0x22,(byte)0x2a,(byte)0x90,(byte)0x88,(byte)0x46,(byte)0xee,(byte)0xb8,(byte)0x14,(byte)0xde,(byte)0x5e,(byte)0x0b,(byte)0xdb,
            (byte)0xe0,(byte)0x32,(byte)0x3a,(byte)0x0a,(byte)0x49,(byte)0x06,(byte)0x24,(byte)0x5c,(byte)0xc2,(byte)0xd3,(byte)0xac,(byte)0x62,(byte)0x91,(byte)0x95,(byte)0xe4,(byte)0x79,
            (byte)0xe7,(byte)0xc8,(byte)0x37,(byte)0x6d,(byte)0x8d,(byte)0xd5,(byte)0x4e,(byte)0xa9,(byte)0x6c,(byte)0x56,(byte)0xf4,(byte)0xea,(byte)0x65,(byte)0x7a,(byte)0xae,(byte)0x08,
            (byte)0xba,(byte)0x78,(byte)0x25,(byte)0x2e,(byte)0x1c,(byte)0xa6,(byte)0xb4,(byte)0xc6,(byte)0xe8,(byte)0xdd,(byte)0x74,(byte)0x1f,(byte)0x4b,(byte)0xbd,(byte)0x8b,(byte)0x8a,
            (byte)0x70,(byte)0x3e,(byte)0xb5,(byte)0x66,(byte)0x48,(byte)0x03,(byte)0xf6,(byte)0x0e,(byte)0x61,(byte)0x35,(byte)0x57,(byte)0xb9,(byte)0x86,(byte)0xc1,(byte)0x1d,(byte)0x9e,
            (byte)0xe1,(byte)0xf8,(byte)0x98,(byte)0x11,(byte)0x69,(byte)0xd9,(byte)0x8e,(byte)0x94,(byte)0x9b,(byte)0x1e,(byte)0x87,(byte)0xe9,(byte)0xce,(byte)0x55,(byte)0x28,(byte)0xdf,
            (byte)0x8c,(byte)0xa1,(byte)0x89,(byte)0x0d,(byte)0xbf,(byte)0xe6,(byte)0x42,(byte)0x68,(byte)0x41,(byte)0x99,(byte)0x2d,(byte)0x0f,(byte)0xb0,(byte)0x54,(byte)0xbb,(byte)0x16
    };

    private static final byte[] AES_RCON = {
            0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, (byte) 0x80, 0x1B, 0x36, 0x6C, (byte) 0xD8, (byte) 0xAB, 0x4D
    };

    public static byte[] rawSha256(byte[]... chunks) {
        int totalLen = 0;
        for (byte[] c : chunks) {
            if (c != null) totalLen += c.length;
        }
        int padLen = (56 - ((totalLen + 1) % 64) + 64) % 64;
        byte[] msg = new byte[totalLen + 1 + padLen + 8];
        int pos = 0;
        for (byte[] c : chunks) {
            if (c != null && c.length > 0) {
                System.arraycopy(c, 0, msg, pos, c.length);
                pos += c.length;
            }
        }
        msg[pos] = (byte) 0x80;
        long bitLen = ((long) totalLen) << 3;
        writeBe32(msg, msg.length - 8, (int) (bitLen >>> 32));
        writeBe32(msg, msg.length - 4, (int) bitLen);

        int h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        int h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        int[] w = new int[64];

        try {
            for (int off = 0; off < msg.length; off += 64) {
                for (int i = 0; i < 16; i++) {
                    w[i] = readBe32(msg, off + i * 4);
                }
                for (int i = 16; i < 64; i++) {
                    int s0 = Integer.rotateRight(w[i - 15], 7) ^ Integer.rotateRight(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                    int s1 = Integer.rotateRight(w[i - 2], 17) ^ Integer.rotateRight(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                int a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
                for (int i = 0; i < 64; i++) {
                    int S1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
                    int ch = (e & f) ^ ((~e) & g);
                    int temp1 = h + S1 + ch + SHA256_K[i] + w[i];
                    int S0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
                    int maj = (a & b) ^ (a & c) ^ (b & c);
                    int temp2 = S0 + maj;
                    h = g; g = f; f = e; e = d + temp1;
                    d = c; c = b; b = a; a = temp1 + temp2;
                }
                h0 += a; h1 += b; h2 += c; h3 += d;
                h4 += e; h5 += f; h6 += g; h7 += h;
            }
            byte[] out = new byte[32];
            writeBe32(out, 0, h0); writeBe32(out, 4, h1); writeBe32(out, 8, h2); writeBe32(out, 12, h3);
            writeBe32(out, 16, h4); writeBe32(out, 20, h5); writeBe32(out, 24, h6); writeBe32(out, 28, h7);
            return out;
        } finally {
            Arrays.fill(w, 0);
            Arrays.fill(msg, (byte) 0);
        }
    }

    public static byte[] rawHmacSha256(byte[] key, byte[]... dataChunks) {
        byte[] k = key != null ? key : new byte[0];
        byte[] tk = null;
        if (k.length > 64) {
            tk = rawSha256(k);
            k = tk;
        }
        byte[] ipad = new byte[64];
        byte[] opad = new byte[64];
        Arrays.fill(ipad, (byte) 0x36);
        Arrays.fill(opad, (byte) 0x5C);
        for (int i = 0; i < k.length; i++) {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        byte[][] innerChunks = new byte[dataChunks.length + 1][];
        innerChunks[0] = ipad;
        System.arraycopy(dataChunks, 0, innerChunks, 1, dataChunks.length);
        byte[] innerHash = rawSha256(innerChunks);
        try {
            return rawSha256(opad, innerHash);
        } finally {
            Arrays.fill(ipad, (byte) 0);
            Arrays.fill(opad, (byte) 0);
            Arrays.fill(innerHash, (byte) 0);
            if (tk != null) Arrays.fill(tk, (byte) 0);
        }
    }

    public static byte[] rawHkdfExpandSha256(byte[] prk, byte[] info, int outLen) {
        byte[] result = new byte[outLen];
        byte[] prev = new byte[0];
        int offset = 0;
        byte counter = 1;
        byte[] ctrArr = new byte[1];
        try {
            while (offset < outLen) {
                ctrArr[0] = counter++;
                byte[] next = rawHmacSha256(prk, prev, info != null ? info : new byte[0], ctrArr);
                Arrays.fill(prev, (byte) 0);
                prev = next;
                int toCopy = Math.min(prev.length, outLen - offset);
                System.arraycopy(prev, 0, result, offset, toCopy);
                offset += toCopy;
            }
            return result;
        } finally {
            Arrays.fill(prev, (byte) 0);
        }
    }

    public static byte[] rawPbkdf2HmacSha256(byte[] passwordBytes, byte[] salt, int iterations, int outBytes) {
        int blocks = (outBytes + 31) / 32;
        byte[] out = new byte[outBytes];
        byte[] blockIndexBytes = new byte[4];
        try {
            for (int b = 1; b <= blocks; b++) {
                writeBe32(blockIndexBytes, 0, b);
                byte[] u = rawHmacSha256(passwordBytes, salt, blockIndexBytes);
                byte[] t = Arrays.copyOf(u, 32);
                for (int i = 2; i <= iterations; i++) {
                    byte[] nextU = rawHmacSha256(passwordBytes, u);
                    Arrays.fill(u, (byte) 0);
                    u = nextU;
                    for (int j = 0; j < 32; j++) {
                        t[j] ^= u[j];
                    }
                }
                Arrays.fill(u, (byte) 0);
                int destOff = (b - 1) * 32;
                int toCopy = Math.min(32, outBytes - destOff);
                System.arraycopy(t, 0, out, destOff, toCopy);
                Arrays.fill(t, (byte) 0);
            }
            return out;
        } finally {
            Arrays.fill(blockIndexBytes, (byte) 0);
        }
    }

    private static byte[] expandAes256Key(byte[] key32) {
        byte[] rk = new byte[240];
        System.arraycopy(key32, 0, rk, 0, 32);
        byte[] temp = new byte[4];
        for (int i = 8; i < 60; i++) {
            System.arraycopy(rk, (i - 1) * 4, temp, 0, 4);
            if (i % 8 == 0) {
                byte t = temp[0];
                temp[0] = (byte) (AES_SBOX[temp[1] & 0xFF] ^ AES_RCON[i / 8]);
                temp[1] = AES_SBOX[temp[2] & 0xFF];
                temp[2] = AES_SBOX[temp[3] & 0xFF];
                temp[3] = AES_SBOX[t & 0xFF];
            } else if (i % 8 == 4) {
                temp[0] = AES_SBOX[temp[0] & 0xFF];
                temp[1] = AES_SBOX[temp[1] & 0xFF];
                temp[2] = AES_SBOX[temp[2] & 0xFF];
                temp[3] = AES_SBOX[temp[3] & 0xFF];
            }
            for (int j = 0; j < 4; j++) {
                rk[i * 4 + j] = (byte) (rk[(i - 8) * 4 + j] ^ temp[j]);
            }
        }
        Arrays.fill(temp, (byte) 0);
        return rk;
    }

    private static byte gfXtime(byte x) {
        int v = x & 0xFF;
        return (byte) ((v << 1) ^ (((v >>> 7) & 1) * 0x1B));
    }

    private static void aes256EncryptBlock(byte[] rk, byte[] in16, byte[] out16) {
        byte[] state = new byte[16];
        for (int i = 0; i < 16; i++) {
            state[i] = (byte) (in16[i] ^ rk[i]);
        }
        for (int round = 1; round <= 14; round++) {
            for (int i = 0; i < 16; i++) {
                state[i] = AES_SBOX[state[i] & 0xFF];
            }
            byte t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
            t = state[2]; state[2] = state[10]; state[10] = t;
            t = state[6]; state[6] = state[14]; state[14] = t;
            t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;

            if (round < 14) {
                for (int c = 0; c < 4; c++) {
                    int base = c * 4;
                    byte a0 = state[base], a1 = state[base + 1], a2 = state[base + 2], a3 = state[base + 3];
                    byte xorAll = (byte) (a0 ^ a1 ^ a2 ^ a3);
                    state[base] ^= (byte) (xorAll ^ gfXtime((byte) (a0 ^ a1)));
                    state[base + 1] ^= (byte) (xorAll ^ gfXtime((byte) (a1 ^ a2)));
                    state[base + 2] ^= (byte) (xorAll ^ gfXtime((byte) (a2 ^ a3)));
                    state[base + 3] ^= (byte) (xorAll ^ gfXtime((byte) (a3 ^ a0)));
                }
            }
            int rkOff = round * 16;
            for (int i = 0; i < 16; i++) {
                state[i] ^= rk[rkOff + i];
            }
        }
        System.arraycopy(state, 0, out16, 0, 16);
        Arrays.fill(state, (byte) 0);
    }

    private static void gcmGf128Mul(byte[] x16, byte[] h16) {
        long zHi = 0L, zLo = 0L;
        long vHi = ((long) readBe32(h16, 0) << 32) | (readBe32(h16, 4) & 0xFFFFFFFFL);
        long vLo = ((long) readBe32(h16, 8) << 32) | (readBe32(h16, 12) & 0xFFFFFFFFL);
        for (int i = 0; i < 16; i++) {
            int b = x16[i] & 0xFF;
            for (int bit = 7; bit >= 0; bit--) {
                long mask = -((long) ((b >>> bit) & 1));
                zHi ^= (vHi & mask);
                zLo ^= (vLo & mask);
                long lsb = vLo & 1L;
                vLo = (vLo >>> 1) | (vHi << 63);
                vHi = (vHi >>> 1) ^ (lsb * 0xE100000000000000L);
            }
        }
        writeBe32(x16, 0, (int) (zHi >>> 32));
        writeBe32(x16, 4, (int) zHi);
        writeBe32(x16, 8, (int) (zLo >>> 32));
        writeBe32(x16, 12, (int) zLo);
    }

    private static void gcmGhashUpdate(byte[] y16, byte[] h16, byte[] data, int len) {
        int offset = 0;
        while (offset + 16 <= len) {
            for (int i = 0; i < 16; i++) {
                y16[i] ^= data[offset + i];
            }
            gcmGf128Mul(y16, h16);
            offset += 16;
        }
        if (offset < len) {
            for (int i = 0; i < len - offset; i++) {
                y16[i] ^= data[offset + i];
            }
            gcmGf128Mul(y16, h16);
        }
    }

    private static byte[] rawAes256GcmSeal(byte[] key32, byte[] iv12, byte[] aad, byte[] plaintext) {
        byte[] rk = expandAes256Key(key32);
        byte[] h = new byte[16];
        byte[] j0 = new byte[16];
        byte[] eJ0 = new byte[16];
        byte[] ghashY = new byte[16];
        byte[] ctrBlock = new byte[16];
        byte[] keystream = new byte[16];
        try {
            aes256EncryptBlock(rk, h, h);
            System.arraycopy(iv12, 0, j0, 0, 12);
            writeBe32(j0, 12, 1);
            aes256EncryptBlock(rk, j0, eJ0);

            int aadLen = aad != null ? aad.length : 0;
            if (aadLen > 0) {
                gcmGhashUpdate(ghashY, h, aad, aadLen);
            }

            byte[] out = new byte[plaintext.length + 16];
            System.arraycopy(iv12, 0, ctrBlock, 0, 12);
            int counter = 2;
            int offset = 0;
            while (offset < plaintext.length) {
                writeBe32(ctrBlock, 12, counter++);
                aes256EncryptBlock(rk, ctrBlock, keystream);
                int chunk = Math.min(16, plaintext.length - offset);
                for (int i = 0; i < chunk; i++) {
                    out[offset + i] = (byte) (plaintext[offset + i] ^ keystream[i]);
                }
                offset += chunk;
            }

            if (plaintext.length > 0) {
                gcmGhashUpdate(ghashY, h, out, plaintext.length);
            }

            byte[] lenBlock = new byte[16];
            long aadBits = ((long) aadLen) << 3;
            long ptBits = ((long) plaintext.length) << 3;
            writeBe32(lenBlock, 0, (int) (aadBits >>> 32));
            writeBe32(lenBlock, 4, (int) aadBits);
            writeBe32(lenBlock, 8, (int) (ptBits >>> 32));
            writeBe32(lenBlock, 12, (int) ptBits);
            gcmGhashUpdate(ghashY, h, lenBlock, 16);

            for (int i = 0; i < 16; i++) {
                out[plaintext.length + i] = (byte) (ghashY[i] ^ eJ0[i]);
            }
            return out;
        } finally {
            Arrays.fill(rk, (byte) 0);
            Arrays.fill(h, (byte) 0);
            Arrays.fill(j0, (byte) 0);
            Arrays.fill(eJ0, (byte) 0);
            Arrays.fill(ghashY, (byte) 0);
            Arrays.fill(ctrBlock, (byte) 0);
            Arrays.fill(keystream, (byte) 0);
        }
    }

    private static byte[] rawAes256GcmOpen(byte[] key32, byte[] iv12, byte[] aad, byte[] ciphertextWithTag) {
        int ctLen = ciphertextWithTag.length - 16;
        byte[] rk = expandAes256Key(key32);
        byte[] h = new byte[16];
        byte[] j0 = new byte[16];
        byte[] eJ0 = new byte[16];
        byte[] ghashY = new byte[16];
        byte[] ctrBlock = new byte[16];
        byte[] keystream = new byte[16];
        byte[] pt = new byte[ctLen];
        try {
            aes256EncryptBlock(rk, h, h);
            System.arraycopy(iv12, 0, j0, 0, 12);
            writeBe32(j0, 12, 1);
            aes256EncryptBlock(rk, j0, eJ0);

            int aadLen = aad != null ? aad.length : 0;
            if (aadLen > 0) {
                gcmGhashUpdate(ghashY, h, aad, aadLen);
            }
            if (ctLen > 0) {
                gcmGhashUpdate(ghashY, h, ciphertextWithTag, ctLen);
            }

            byte[] lenBlock = new byte[16];
            long aadBits = ((long) aadLen) << 3;
            long ctBits = ((long) ctLen) << 3;
            writeBe32(lenBlock, 0, (int) (aadBits >>> 32));
            writeBe32(lenBlock, 4, (int) aadBits);
            writeBe32(lenBlock, 8, (int) (ctBits >>> 32));
            writeBe32(lenBlock, 12, (int) ctBits);
            gcmGhashUpdate(ghashY, h, lenBlock, 16);

            int diff = 0;
            for (int i = 0; i < 16; i++) {
                byte expectedTagByte = (byte) (ghashY[i] ^ eJ0[i]);
                diff |= (expectedTagByte ^ ciphertextWithTag[ctLen + i]) & 0xFF;
            }
            if (diff != 0) {
                return null;
            }

            System.arraycopy(iv12, 0, ctrBlock, 0, 12);
            int counter = 2;
            int offset = 0;
            while (offset < ctLen) {
                writeBe32(ctrBlock, 12, counter++);
                aes256EncryptBlock(rk, ctrBlock, keystream);
                int chunk = Math.min(16, ctLen - offset);
                for (int i = 0; i < chunk; i++) {
                    pt[offset + i] = (byte) (ciphertextWithTag[offset + i] ^ keystream[i]);
                }
                offset += chunk;
            }
            return pt;
        } finally {
            Arrays.fill(rk, (byte) 0);
            Arrays.fill(h, (byte) 0);
            Arrays.fill(j0, (byte) 0);
            Arrays.fill(eJ0, (byte) 0);
            Arrays.fill(ghashY, (byte) 0);
            Arrays.fill(ctrBlock, (byte) 0);
            Arrays.fill(keystream, (byte) 0);
        }
    }

    private static int readProcStatusTracerPidFallback() {
        File f = new File("/proc/self/status");
        if (!f.isFile() || !f.canRead()) return 0;
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("TracerPid:")) {
                    String val = line.substring(10).trim();
                    int pid = Integer.parseInt(val);
                    return Math.max(0, pid);
                }
            }
        } catch (Exception ignored) {
        }
        return 0;
    }

    private static int scanProcMapsIntrusionFallback() {
        File f = new File("/proc/self/maps");
        if (!f.isFile() || !f.canRead()) return 0;
        int mask = 0;
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains("frida-agent") || line.contains("frida-gadget") || line.contains("gum-js-loop")) {
                    mask |= 0x01;
                }
                if (line.contains("libxposed") || line.contains("lsposed") || line.contains("sandhook")
                        || line.contains("pine") || line.contains("substrate") || line.contains("dobby")) {
                    mask |= 0x02;
                }
                if (line.contains("linjector")) {
                    mask |= 0x04;
                }
            }
        } catch (Exception ignored) {
        }
        return mask;
    }

    private static int scanProcTaskThreadsFallback() {
        File taskDir = new File("/proc/self/task");
        if (!taskDir.isDirectory() || !taskDir.canRead()) return 0;
        File[] children = taskDir.listFiles();
        if (children == null) return 0;
        int mask = 0;
        for (File tidDir : children) {
            File commFile = new File(tidDir, "comm");
            if (!commFile.isFile() || !commFile.canRead()) continue;
            try (BufferedReader br = new BufferedReader(new FileReader(commFile))) {
                String comm = br.readLine();
                if (comm != null) {
                    if (comm.contains("gum-js-loop") || comm.contains("pool-frida") || comm.contains("frida")) {
                        mask |= 0x08;
                    }
                    if (comm.contains("linjector")) {
                        mask |= 0x10;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return mask;
    }

    private static int readBe32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static void writeBe32(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    /**
     * Zero-String-Allocation `Reader` that streams UTF-8 bytes from a wipeable `byte[]` (and off-heap
     * `DirectByteBuffer`) directly into `Gson.fromJson(Reader, Type)` without creating any `String`
     * containing the full decrypted configuration JSON.
     *
     * When {@link #close()} is called in `finally`, the underlying `byte[]`, off-heap `DirectByteBuffer`,
     * and internal `char[]` decode window are immediately overwritten with zeros.
     */
    public static final class WipeableUtf8Reader extends Reader {
        private final byte[] sourceBytes;
        private final ByteBuffer directByteWindow;
        private final char[] decodeWindowChars;
        private final CharBuffer decodeWindow;
        private final CharsetDecoder utf8Decoder;
        private boolean endOfInputReached = false;
        private boolean closed = false;

        public WipeableUtf8Reader(byte[] wipeableUtf8Bytes) {
            this.sourceBytes = wipeableUtf8Bytes != null ? wipeableUtf8Bytes : new byte[0];
            this.directByteWindow = ByteBuffer.allocateDirect(this.sourceBytes.length);
            this.directByteWindow.put(this.sourceBytes);
            this.directByteWindow.flip();

            this.decodeWindowChars = new char[512];
            this.decodeWindow = CharBuffer.wrap(this.decodeWindowChars);
            this.decodeWindow.flip();

            this.utf8Decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE);
        }

        @Override
        public int read(char[] cbuf, int off, int len) throws IOException {
            if (closed) {
                throw new IOException("WipeableUtf8Reader is closed");
            }
            if (len == 0) return 0;

            int totalCopied = 0;
            while (totalCopied < len) {
                if (decodeWindow.hasRemaining()) {
                    int toCopy = Math.min(len - totalCopied, decodeWindow.remaining());
                    decodeWindow.get(cbuf, off + totalCopied, toCopy);
                    totalCopied += toCopy;
                } else {
                    if (endOfInputReached) {
                        break;
                    }
                    decodeWindow.clear();
                    CoderResult res = utf8Decoder.decode(directByteWindow, decodeWindow, true);
                    if (res.isUnderflow()) {
                        utf8Decoder.flush(decodeWindow);
                        endOfInputReached = true;
                    }
                    decodeWindow.flip();
                    if (!decodeWindow.hasRemaining()) {
                        break;
                    }
                }
            }
            return totalCopied == 0 && endOfInputReached ? -1 : totalCopied;
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                zeroizeByteArray(sourceBytes);
                Arrays.fill(decodeWindowChars, '\0');
                zeroizeBuffer(directByteWindow);
            }
        }
    }

    /**
     * Splits a 32-byte key into 4 non-linear White-Box shares (128 bytes) and deterministically
     * wipes the caller's `key32` array in-place so the contiguous key never remains in memory.
     */
    public static byte[] splitKey4WayAndWipe(byte[] key32, byte[] maskNonce12) {
        if (key32 == null || key32.length != 32 || maskNonce12 == null || maskNonce12.length != 12) {
            throw new IllegalArgumentException("Requires 32-byte key and 12-byte mask nonce");
        }
        if (NATIVE_LOADED) {
            try {
                byte[] shares = nativeSplitKey4WayAndWipe(key32, maskNonce12);
                if (shares != null && shares.length == 128) {
                    zeroizeByteArray(key32);
                    return shares;
                }
            } catch (Throwable ignored) {
            }
        }
        ByteBuffer wbBuf = ByteBuffer.allocateDirect(32);
        byte[] wbKey = new byte[32];
        byte[] stream0 = null;
        byte[] stream1 = null;
        try {
            fillWhiteBoxArxDirect(wbBuf);
            wbBuf.get(wbKey);
            stream0 = rawHkdfExpandSha256(wbKey, maskNonce12, 64);
            stream1 = rawHkdfExpandSha256(stream0, maskNonce12, 64);
            byte[] shares = new byte[128];
            System.arraycopy(stream0, 0, shares, 0, 32);
            System.arraycopy(stream0, 32, shares, 32, 32);
            System.arraycopy(stream1, 0, shares, 64, 32);
            for (int i = 0; i < 32; i++) {
                int shift = (i % 7) + 1;
                int maskedInner = (key32[i] ^ shares[i] ^ stream1[32 + i]) & 0xFF;
                int sboxVal = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[maskedInner] & 0xFF;
                int rotSbox = ((sboxVal << shift) | (sboxVal >>> (8 - shift))) & 0xFF;
                int s2Val = shares[64 + i] & 0xFF;
                int rotS2 = ((s2Val << shift) | (s2Val >>> (8 - shift))) & 0xFF;
                shares[96 + i] = (byte) (rotSbox ^ (shares[32 + i] & 0xFF) ^ rotS2);
            }
            return shares;
        } finally {
            zeroizeByteArray(key32);
            zeroizeByteArray(wbKey);
            zeroizeByteArray(stream0);
            zeroizeByteArray(stream1);
            zeroizeBuffer(wbBuf);
        }
    }

    /**
     * Reconstructs a 32-byte key from 4 non-linear White-Box shares (128 bytes).
     */
    public static byte[] reconstructKey4Way(byte[] shares128, byte[] maskNonce12) {
        if (shares128 == null || shares128.length != 128 || maskNonce12 == null || maskNonce12.length != 12) {
            throw new IllegalArgumentException("Requires 128-byte shares and 12-byte mask nonce");
        }
        if (NATIVE_LOADED) {
            try {
                byte[] key = nativeReconstructKey4Way(shares128, maskNonce12);
                if (key != null && key.length == 32) {
                    return key;
                }
            } catch (Throwable ignored) {
            }
        }
        ByteBuffer wbBuf = ByteBuffer.allocateDirect(32);
        byte[] wbKey = new byte[32];
        byte[] stream0 = null;
        byte[] stream1 = null;
        try {
            fillWhiteBoxArxDirect(wbBuf);
            wbBuf.get(wbKey);
            stream0 = rawHkdfExpandSha256(wbKey, maskNonce12, 64);
            stream1 = rawHkdfExpandSha256(stream0, maskNonce12, 64);
            byte[] outKey = new byte[32];
            for (int i = 0; i < 32; i++) {
                int shift = (i % 7) + 1;
                int s2Val = shares128[64 + i] & 0xFF;
                int rotS2 = ((s2Val << shift) | (s2Val >>> (8 - shift))) & 0xFF;
                int unmixed = (shares128[96 + i] & 0xFF) ^ (shares128[32 + i] & 0xFF) ^ rotS2;
                int sboxVal = ((unmixed >>> shift) | (unmixed << (8 - shift))) & 0xFF;
                int maskedInner = VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX[sboxVal] & 0xFF;
                outKey[i] = (byte) (maskedInner ^ (shares128[i] & 0xFF) ^ (stream1[32 + i] & 0xFF));
            }
            return outKey;
        } finally {
            zeroizeByteArray(wbKey);
            zeroizeByteArray(stream0);
            zeroizeByteArray(stream1);
            zeroizeBuffer(wbBuf);
        }
    }

    /**
     * Auto-closeable 4-Way Split-Key session that immediately splits and wipes any 32-byte key
     * on construction, reconstructing it only transiently for AEAD operations.
     */
    public static final class SplitKeySession implements AutoCloseable {
        private final byte[] shares128;
        private final byte[] maskNonce12;
        private boolean closed = false;

        public SplitKeySession(byte[] key32AndWipe) {
            this.maskNonce12 = new byte[12];
            new java.security.SecureRandom().nextBytes(this.maskNonce12);
            this.shares128 = splitKey4WayAndWipe(key32AndWipe, this.maskNonce12);
        }

        public byte[] getSharesSnapshotForTest() {
            return Arrays.copyOf(shares128, shares128.length);
        }

        public byte[] seal(byte[] iv12, byte[] aad, byte[] plaintext) {
            if (closed) throw new IllegalStateException("SplitKeySession is closed");
            byte[] transientKey = null;
            try {
                transientKey = reconstructKey4Way(shares128, maskNonce12);
                return aeadSealAes256Gcm(transientKey, iv12, aad, plaintext);
            } finally {
                zeroizeByteArray(transientKey);
            }
        }

        public byte[] open(byte[] iv12, byte[] aad, byte[] ciphertextWithTag) {
            if (closed) throw new IllegalStateException("SplitKeySession is closed");
            byte[] transientKey = null;
            try {
                transientKey = reconstructKey4Way(shares128, maskNonce12);
                return aeadOpenAes256Gcm(transientKey, iv12, aad, ciphertextWithTag);
            } finally {
                zeroizeByteArray(transientKey);
            }
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                zeroizeByteArray(shares128);
                zeroizeByteArray(maskNonce12);
            }
        }
    }

    /**
     * 12-Round Data-Dependent White-Box Feistel-ARX-MBA Key Schedule Sponge (V5 Anti-Reverse-Engineering):
     * Defeats static SHA-256 HMAC mid-state extraction (such as `V4_IPAD_STATE`/`V4_OPAD_STATE` in
     * `HttpCustomAllversion.py`) by transforming 32-byte key material through 12 rounds of non-linear
     * Mixed Boolean-Arithmetic (MBA), build-specific 256-byte S-Box substitutions, data-dependent
     * rotations, and Davies-Meyer feed-forward entangled with live runtime tamper syndrome.
     */
    public static byte[] transformThroughWhiteBoxFeistel32(
            byte[] input32,
            byte[] contextBytes,
            int domainTag
    ) {
        if (input32 == null || input32.length != 32) {
            throw new IllegalArgumentException("input32 must be 32 bytes");
        }
        byte[] ctx = (contextBytes != null) ? contextBytes : new byte[0];
        if (NATIVE_LOADED) {
            try {
                byte[] nativeOut = nativeTransformWhiteBoxFeistel32(
                        input32,
                        ctx,
                        domainTag,
                        testSimulatedTracerPid,
                        getEffectiveNativeIntrusionArg()
                );
                if (nativeOut != null && nativeOut.length == 32) {
                    return nativeOut;
                }
            } catch (Throwable ignored) {
            }
        }
        return transformThroughWhiteBoxFeistel32PureJava(input32, ctx, domainTag);
    }

    /**
     * Bit-for-bit identical pure-register implementation of {@link #transformThroughWhiteBoxFeistel32(byte[], byte[], int)}
     * for host JVM verification and fallback when JNI is unavailable.
     */
    public static byte[] transformThroughWhiteBoxFeistel32PureJava(
            byte[] input32,
            byte[] contextBytes,
            int domainTag
    ) {
        if (input32 == null || input32.length != 32) {
            throw new IllegalArgumentException("input32 must be 32 bytes");
        }
        byte[] ctx = (contextBytes != null) ? contextBytes : new byte[0];
        int effectiveTag = domainTag;
        byte[] maskedTable;
        switch (domainTag) {
            case VortexPolymorphicGenerated.TAG_INNER_STREAM_KEY:
                maskedTable = VortexPolymorphicGenerated.MASKED_DOMAIN_INNER_STREAM_KEY;
                break;
            case VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY:
                maskedTable = VortexPolymorphicGenerated.MASKED_DOMAIN_OUTER_AEAD_KEY;
                break;
            case VortexPolymorphicGenerated.TAG_APK_BINDING_KEY:
                maskedTable = VortexPolymorphicGenerated.MASKED_DOMAIN_APK_BINDING_KEY;
                break;
            case VortexPolymorphicGenerated.TAG_FILE_CONTEXT_KEY:
                maskedTable = VortexPolymorphicGenerated.MASKED_DOMAIN_FILE_CONTEXT_KEY;
                break;
            case VortexPolymorphicGenerated.TAG_CONFIG_CONTEXT_KEY:
                maskedTable = VortexPolymorphicGenerated.MASKED_DOMAIN_CONFIG_CONTEXT_KEY;
                break;
            default:
                effectiveTag = VortexPolymorphicGenerated.TAG_BUILD_SECRET_DIGEST;
                maskedTable = VortexPolymorphicGenerated.MASKED_BUILD_SECRET_DIGEST;
                break;
        }

        int syndrome = computeLiveTamperSyndrome();
        byte[] domainKey = VortexPolymorphicGenerated.unmaskDomainKey32(maskedTable, effectiveTag, syndrome);
        byte[] ctxDigest = rawHmacSha256(input32, ctx);
        int[] st = new int[8];
        try {
            for (int w = 0; w < 8; w++) {
                st[w] = readBe32(input32, w * 4)
                        ^ readBe32(domainKey, w * 4)
                        ^ readBe32(ctxDigest, (7 - w) * 4);
            }

            for (int round = 0; round < 12; round++) {
                for (int i = 0; i < 4; i++) {
                    int rWord = st[i + 4];
                    int arxW = (round + i) & 7;
                    int poison = VortexPolymorphicGenerated.branchlessPoisonMix32(syndrome, arxW, effectiveTag ^ round);
                    int ka = (VortexPolymorphicGenerated.POLYMORPHIC_ARX_A[arxW] ^ (effectiveTag * 0x045D9F3B)) ^ poison;
                    int kb = (VortexPolymorphicGenerated.POLYMORPHIC_ARX_B[7 - arxW] + (round * 0x119DE1F3)) ^ Integer.rotateLeft(poison, 13);
                    int mba = VortexPolymorphicGenerated.mbaCombine(rWord ^ ka, kb, (round << 3) ^ i ^ (effectiveTag << 5));

                    int sb0 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mba >>> 24) & 0xFF] & 0xFF;
                    int sb1 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mba >>> 16) & 0xFF] & 0xFF;
                    int sb2 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(mba >>> 8) & 0xFF] & 0xFF;
                    int sb3 = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[mba & 0xFF] & 0xFF;
                    int sboxWord = (sb0 << 24) | (sb1 << 16) | (sb2 << 8) | sb3;

                    int dataRot = ((rWord >>> 27) ^ (mba >>> 19) ^ round ^ i) & 31;
                    if (dataRot == 0) dataRot = 17;

                    int fOut = Integer.rotateLeft(sboxWord + mba, dataRot) ^ VortexPolymorphicGenerated.POLYMORPHIC_MBA_CONSTANTS[arxW];
                    int newR = st[i] ^ fOut;
                    int newL = Integer.rotateLeft(rWord, ((i * 7) + round + 3) & 31) + (fOut ^ ka);
                    st[i] = newL;
                    st[i + 4] = newR;
                }
                int tmp = st[0];
                st[0] = st[1];
                st[1] = st[2];
                st[2] = st[3];
                st[3] = tmp;
            }

            byte[] out32 = new byte[32];
            for (int w = 0; w < 8; w++) {
                int feed = st[w]
                        ^ readBe32(input32, w * 4)
                        ^ readBe32(domainKey, ((w + 3) & 7) * 4);
                out32[w * 4] = (byte) ((VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(feed >>> 24) & 0xFF] & 0xFF) ^ (ctxDigest[w * 4] & 0xFF));
                out32[w * 4 + 1] = (byte) ((VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(feed >>> 16) & 0xFF] & 0xFF) ^ (ctxDigest[w * 4 + 1] & 0xFF));
                out32[w * 4 + 2] = (byte) ((VortexPolymorphicGenerated.POLYMORPHIC_SBOX[(feed >>> 8) & 0xFF] & 0xFF) ^ (ctxDigest[w * 4 + 2] & 0xFF));
                out32[w * 4 + 3] = (byte) ((VortexPolymorphicGenerated.POLYMORPHIC_SBOX[feed & 0xFF] & 0xFF) ^ (ctxDigest[w * 4 + 3] & 0xFF));
            }
            return out32;
        } finally {
            Arrays.fill(st, 0);
            zeroizeByteArray(domainKey);
            zeroizeByteArray(ctxDigest);
        }
    }

    private static final byte[] OBF_LBL_ENV_STREAM = new byte[]{
            0x0C, 0x0E, 0x02, 0x6F, 0x77, 0x1F, 0x14, 0x0C, 0x1F, 0x16, 0x15, 0x0A, 0x1F, 0x77,
            0x19, 0x16, 0x15, 0x1B, 0x11, 0x77, 0x09, 0x0E, 0x08, 0x1F, 0x1B, 0x17
    };
    private static final byte[] OBF_LBL_ENV_MAC = new byte[]{
            0x0C, 0x0E, 0x02, 0x6F, 0x77, 0x1F, 0x14, 0x0C, 0x1F, 0x16, 0x15, 0x0A, 0x1F, 0x77,
            0x19, 0x16, 0x15, 0x1B, 0x11, 0x77, 0x17, 0x1B, 0x19
    };

    private static byte[] deriveObfuscatedEnvelopeSubkeyFallback(byte[] wbArx32, byte[] obfLabel, byte[] nonce12) {
        byte[] msg = new byte[obfLabel.length + 1 + 12];
        byte[] hmacStage = null;
        try {
            for (int i = 0; i < obfLabel.length; i++) {
                msg[i] = (byte) ((obfLabel[i] & 0xFF) ^ 0x5A);
            }
            msg[obfLabel.length] = (byte) '|';
            System.arraycopy(nonce12, 0, msg, obfLabel.length + 1, 12);
            hmacStage = rawHmacSha256(wbArx32, msg);
            return transformThroughWhiteBoxFeistel32PureJava(
                    hmacStage,
                    msg,
                    VortexPolymorphicGenerated.TAG_OUTER_AEAD_KEY
            );
        } finally {
            zeroizeByteArray(msg);
            zeroizeByteArray(hmacStage);
        }
    }

    /**
     * Cloaks an `EncryptedEnvelope` JSON payload into a stealth binary blob ("VX5E") so that
     * `v1e` links and `.vtx` archives hide all JSON metadata (`cipherSuite`, `saltB64`, `ivOuterB64`).
     */
    public static byte[] cloakStealthEnvelopeBytes(byte[] rawEnvelopeBytes) {
        if (rawEnvelopeBytes == null || rawEnvelopeBytes.length == 0) {
            return rawEnvelopeBytes;
        }
        byte[] nonce12 = new byte[12];
        new java.security.SecureRandom().nextBytes(nonce12);
        try {
            if (NATIVE_LOADED) {
                try {
                    byte[] cloaked = nativeCloakStealthEnvelope(rawEnvelopeBytes, nonce12);
                    if (cloaked != null && cloaked.length == rawEnvelopeBytes.length + 32) {
                        return cloaked;
                    }
                } catch (Throwable ignored) {
                }
            }
            ByteBuffer wbBuf = ByteBuffer.allocateDirect(32);
            byte[] wbArx = new byte[32];
            byte[] cloakKey = null;
            byte[] macKey = null;
            byte[] keystream = null;
            byte[] fullMac = null;
            try {
                fillWhiteBoxArxDirect(wbBuf);
                wbBuf.get(wbArx);
                cloakKey = deriveObfuscatedEnvelopeSubkeyFallback(wbArx, OBF_LBL_ENV_STREAM, nonce12);
                macKey = deriveObfuscatedEnvelopeSubkeyFallback(wbArx, OBF_LBL_ENV_MAC, nonce12);
                keystream = rawHkdfExpandSha256(cloakKey, nonce12, rawEnvelopeBytes.length);

                byte[] out = new byte[4 + 12 + rawEnvelopeBytes.length + 16];
                out[0] = 0x56; // 'V'
                out[1] = 0x58; // 'X'
                out[2] = 0x35; // '5'
                out[3] = 0x45; // 'E'
                System.arraycopy(nonce12, 0, out, 4, 12);

                int baseRot = (((cloakKey[0] ^ nonce12[0]) & 0xFF) % 7) + 1;
                for (int i = 0; i < rawEnvelopeBytes.length; i++) {
                    int rot = ((baseRot + (i & 3)) % 7) + 1;
                    int s = VortexPolymorphicGenerated.POLYMORPHIC_SBOX[rawEnvelopeBytes[i] & 0xFF] & 0xFF;
                    int rotated = ((s << rot) | (s >>> (8 - rot))) & 0xFF;
                    out[16 + i] = (byte) (rotated ^ (keystream[i] & 0xFF));
                }

                byte[] macInput = Arrays.copyOf(out, 16 + rawEnvelopeBytes.length);
                fullMac = rawHmacSha256(macKey, macInput);
                zeroizeByteArray(macInput);
                System.arraycopy(fullMac, 0, out, 16 + rawEnvelopeBytes.length, 16);
                return out;
            } finally {
                zeroizeByteArray(wbArx);
                zeroizeByteArray(cloakKey);
                zeroizeByteArray(macKey);
                zeroizeByteArray(keystream);
                zeroizeByteArray(fullMac);
                zeroizeBuffer(wbBuf);
            }
        } finally {
            zeroizeByteArray(nonce12);
        }
    }

    /**
     * Uncloaks a stealth-cloaked "VX5E" envelope back into JSON bytes, or returns legacy JSON
     * bytes unchanged if not cloaked. Returns `null` if a "VX5E" stealth blob was tampered with.
     */
    public static byte[] uncloakStealthEnvelopeBytes(byte[] cloakedBytes) {
        if (cloakedBytes == null || cloakedBytes.length == 0) {
            return cloakedBytes;
        }
        if (cloakedBytes.length >= 4
                && cloakedBytes[0] == 0x56
                && cloakedBytes[1] == 0x58
                && cloakedBytes[2] == 0x35
                && cloakedBytes[3] == 0x45) {
            if (cloakedBytes.length < 32) {
                return null;
            }
            if (NATIVE_LOADED) {
                try {
                    return nativeUncloakStealthEnvelope(cloakedBytes);
                } catch (Throwable ignored) {
                }
            }
            int bodyLen = cloakedBytes.length - 32;
            byte[] nonce12 = Arrays.copyOfRange(cloakedBytes, 4, 16);
            ByteBuffer wbBuf = ByteBuffer.allocateDirect(32);
            byte[] wbArx = new byte[32];
            byte[] cloakKey = null;
            byte[] macKey = null;
            byte[] keystream = null;
            byte[] fullMac = null;
            try {
                fillWhiteBoxArxDirect(wbBuf);
                wbBuf.get(wbArx);
                cloakKey = deriveObfuscatedEnvelopeSubkeyFallback(wbArx, OBF_LBL_ENV_STREAM, nonce12);
                macKey = deriveObfuscatedEnvelopeSubkeyFallback(wbArx, OBF_LBL_ENV_MAC, nonce12);

                byte[] macInput = Arrays.copyOf(cloakedBytes, 16 + bodyLen);
                fullMac = rawHmacSha256(macKey, macInput);
                zeroizeByteArray(macInput);

                int diff = 0;
                for (int i = 0; i < 16; i++) {
                    diff |= (fullMac[i] ^ cloakedBytes[16 + bodyLen + i]) & 0xFF;
                }
                if (diff != 0) {
                    return null;
                }

                keystream = rawHkdfExpandSha256(cloakKey, nonce12, bodyLen);
                byte[] out = new byte[bodyLen];
                int baseRot = (((cloakKey[0] ^ nonce12[0]) & 0xFF) % 7) + 1;
                for (int i = 0; i < bodyLen; i++) {
                    int rot = ((baseRot + (i & 3)) % 7) + 1;
                    int r = (cloakedBytes[16 + i] & 0xFF) ^ (keystream[i] & 0xFF);
                    int s = ((r >>> rot) | (r << (8 - rot))) & 0xFF;
                    out[i] = VortexPolymorphicGenerated.POLYMORPHIC_INV_SBOX[s];
                }
                return out;
            } finally {
                zeroizeByteArray(nonce12);
                zeroizeByteArray(wbArx);
                zeroizeByteArray(cloakKey);
                zeroizeByteArray(macKey);
                zeroizeByteArray(keystream);
                zeroizeByteArray(fullMac);
                zeroizeBuffer(wbBuf);
            }
        }
        return cloakedBytes;
    }

    /**
     * Securely overwrites an ephemeral file (such as `config.json` after `libvortexcore.so` reads it)
     * with random noise + zeros before unlinking it from the filesystem, ensuring no plaintext
     * proxy credentials, UUIDs, or keys remain on disk during the active VPN session.
     */
    public static void secureWipeAndDeleteFile(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        long len = file.length();
        if (len > 0 && len <= 4 * 1024 * 1024) {
            byte[] wipeBuf = new byte[(int) Math.min(8192L, len)];
            java.security.SecureRandom rng = new java.security.SecureRandom();
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(file, "rws")) {
                // Pass 1: Overwrite with cryptographic random bytes
                long rem = len;
                raf.seek(0L);
                while (rem > 0) {
                    int chunk = (int) Math.min(wipeBuf.length, rem);
                    rng.nextBytes(wipeBuf);
                    raf.write(wipeBuf, 0, chunk);
                    rem -= chunk;
                }
                // Pass 2: Overwrite with deterministic zeros
                Arrays.fill(wipeBuf, (byte) 0);
                rem = len;
                raf.seek(0L);
                while (rem > 0) {
                    int chunk = (int) Math.min(wipeBuf.length, rem);
                    raf.write(wipeBuf, 0, chunk);
                    rem -= chunk;
                }
                raf.setLength(0L);
            } catch (Exception ignored) {
            } finally {
                zeroizeByteArray(wipeBuf);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        file.delete();
    }
}
