package com.github.vortexvpn.service.sharing;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Deterministic build-time and test-time cryptographic material deriver for {@code VORTEX_BUILD_SECRET_HEX}.
 *
 * Enforces strict hexadecimal validation and RFC 5869 HKDF-SHA256 (Extract + Expand) with explicit
 * cryptographic domain separation across all 10 Vortex Shield domains.
 */
public final class VortexBuildSecretDeriver {

    public static final int MIN_HEX_LENGTH = 64;   // 32 bytes (256 bits) minimum
    public static final int MAX_HEX_LENGTH = 256;  // 128 bytes (1024 bits) maximum
    public static final int MIN_DISTINCT_BYTES = 4;

    public static final String HKDF_EXTRACT_SALT_LABEL = "VORTEX-SHIELD-HKDF-SALT-V4";
    public static final String HKDF_INFO_VERSION_PREFIX = "VORTEX-HKDF-V4";

    // Explicit Cryptographic Domains
    public static final String DOMAIN_BUILD_MARKER = "VORTEX/V4/BUILD-MARKER";
    public static final String DOMAIN_POLYMORPHIC_SBOX = "VORTEX/V4/POLYMORPHIC-SBOX";
    public static final String DOMAIN_ARX_TABLE_A = "VORTEX/V4/ARX-TABLE-A";
    public static final String DOMAIN_ARX_TABLE_B = "VORTEX/V4/ARX-TABLE-B";
    public static final String DOMAIN_MBA_CONSTANTS = "VORTEX/V4/MBA-CONSTANTS";
    public static final String DOMAIN_INNER_STREAM = "VORTEX/V4/INNER-STREAM";
    public static final String DOMAIN_OUTER_AEAD = "VORTEX/V4/OUTER-AEAD";
    public static final String DOMAIN_APK_BINDING = "VORTEX/V4/APK-BINDING";
    public static final String DOMAIN_FILE_CONTEXT = "VORTEX/V4/FILE-CONTEXT";
    public static final String DOMAIN_CONFIG_CONTEXT = "VORTEX/V4/CONFIG-CONTEXT";

    // Domain Tags for White-Box Key Masking (prevents cross-domain table substitution)
    public static final int TAG_BUILD_SECRET_DIGEST = 1;
    public static final int TAG_INNER_STREAM_KEY = 2;
    public static final int TAG_OUTER_AEAD_KEY = 3;
    public static final int TAG_APK_BINDING_KEY = 4;
    public static final int TAG_FILE_CONTEXT_KEY = 5;
    public static final int TAG_CONFIG_CONTEXT_KEY = 6;

    public static final String SAFE_DETECTION_LOG_MESSAGE =
            "VORTEX_BUILD_SECRET_HEX detected; deterministic build material generation enabled.";

    private VortexBuildSecretDeriver() {
    }

    /**
     * Immutable container holding the separated build-derived cryptographic constants
     * and their White-Box masked representations emitted into generated code.
     */
    public static final class DerivedBuildMaterial {
        public final byte[] buildMarker16;
        public final byte[] sboxStream512;
        public final byte[] polymorphicSbox256;
        public final byte[] polymorphicInvSbox256;
        public final byte[] arxTableABytes32;
        public final byte[] arxTableBBytes32;
        public final int[] arxTableA8;
        public final int[] arxTableB8;
        public final byte[] mbaConstantsBytes32;
        public final int[] mbaOddConstants8;
        public final int mbaKey1;
        public final int mbaKey2;
        public final int mbaXorMask;
        public final byte[] innerStreamDomainKey32;
        public final byte[] outerAeadDomainKey32;
        public final byte[] apkBindingDomainKey32;
        public final byte[] fileContextDomainKey32;
        public final byte[] configContextDomainKey32;

        // White-Box Masked Domain Keys (stored in .rodata / bytecode instead of raw keys)
        public final byte[] maskedBuildSecretDigest32;
        public final byte[] maskedInnerStreamDomainKey32;
        public final byte[] maskedOuterAeadDomainKey32;
        public final byte[] maskedApkBindingDomainKey32;
        public final byte[] maskedFileContextDomainKey32;
        public final byte[] maskedConfigContextDomainKey32;

        private DerivedBuildMaterial(
                byte[] buildMarker16,
                byte[] sboxStream512,
                byte[] polymorphicSbox256,
                byte[] polymorphicInvSbox256,
                byte[] arxTableABytes32,
                byte[] arxTableBBytes32,
                int[] arxTableA8,
                int[] arxTableB8,
                byte[] mbaConstantsBytes32,
                int[] mbaOddConstants8,
                byte[] innerStreamDomainKey32,
                byte[] outerAeadDomainKey32,
                byte[] apkBindingDomainKey32,
                byte[] fileContextDomainKey32,
                byte[] configContextDomainKey32,
                byte[] maskedBuildSecretDigest32,
                byte[] maskedInnerStreamDomainKey32,
                byte[] maskedOuterAeadDomainKey32,
                byte[] maskedApkBindingDomainKey32,
                byte[] maskedFileContextDomainKey32,
                byte[] maskedConfigContextDomainKey32
        ) {
            this.buildMarker16 = buildMarker16;
            this.sboxStream512 = sboxStream512;
            this.polymorphicSbox256 = polymorphicSbox256;
            this.polymorphicInvSbox256 = polymorphicInvSbox256;
            this.arxTableABytes32 = arxTableABytes32;
            this.arxTableBBytes32 = arxTableBBytes32;
            this.arxTableA8 = arxTableA8;
            this.arxTableB8 = arxTableB8;
            this.mbaConstantsBytes32 = mbaConstantsBytes32;
            this.mbaOddConstants8 = mbaOddConstants8;
            this.mbaKey1 = mbaOddConstants8[0];
            this.mbaKey2 = mbaOddConstants8[1];
            this.mbaXorMask = mbaOddConstants8[2] | 1;
            this.innerStreamDomainKey32 = innerStreamDomainKey32;
            this.outerAeadDomainKey32 = outerAeadDomainKey32;
            this.apkBindingDomainKey32 = apkBindingDomainKey32;
            this.fileContextDomainKey32 = fileContextDomainKey32;
            this.configContextDomainKey32 = configContextDomainKey32;
            this.maskedBuildSecretDigest32 = maskedBuildSecretDigest32;
            this.maskedInnerStreamDomainKey32 = maskedInnerStreamDomainKey32;
            this.maskedOuterAeadDomainKey32 = maskedOuterAeadDomainKey32;
            this.maskedApkBindingDomainKey32 = maskedApkBindingDomainKey32;
            this.maskedFileContextDomainKey32 = maskedFileContextDomainKey32;
            this.maskedConfigContextDomainKey32 = maskedConfigContextDomainKey32;
        }

        public Map<String, byte[]> getAllDomainRawOutputs() {
            Map<String, byte[]> map = new LinkedHashMap<>();
            map.put(DOMAIN_BUILD_MARKER, Arrays.copyOf(buildMarker16, buildMarker16.length));
            map.put(DOMAIN_POLYMORPHIC_SBOX, Arrays.copyOf(sboxStream512, 32));
            map.put(DOMAIN_ARX_TABLE_A, Arrays.copyOf(arxTableABytes32, arxTableABytes32.length));
            map.put(DOMAIN_ARX_TABLE_B, Arrays.copyOf(arxTableBBytes32, arxTableBBytes32.length));
            map.put(DOMAIN_MBA_CONSTANTS, Arrays.copyOf(mbaConstantsBytes32, mbaConstantsBytes32.length));
            map.put(DOMAIN_INNER_STREAM, Arrays.copyOf(innerStreamDomainKey32, innerStreamDomainKey32.length));
            map.put(DOMAIN_OUTER_AEAD, Arrays.copyOf(outerAeadDomainKey32, outerAeadDomainKey32.length));
            map.put(DOMAIN_APK_BINDING, Arrays.copyOf(apkBindingDomainKey32, apkBindingDomainKey32.length));
            map.put(DOMAIN_FILE_CONTEXT, Arrays.copyOf(fileContextDomainKey32, fileContextDomainKey32.length));
            map.put(DOMAIN_CONFIG_CONTEXT, Arrays.copyOf(configContextDomainKey32, configContextDomainKey32.length));
            return Collections.unmodifiableMap(map);
        }

        public byte[] unmaskDomainKey(byte[] maskedKey32, int domainTag, int integritySyndrome) {
            return VortexBuildSecretDeriver.unmaskDomainKey32(
                    maskedKey32,
                    domainTag,
                    integritySyndrome,
                    polymorphicInvSbox256,
                    arxTableA8,
                    arxTableB8,
                    mbaKey1,
                    mbaKey2,
                    mbaXorMask
            );
        }
    }

    /**
     * Branchless 32-bit bijection fixing 0:
     * - If {@code syndrome == 0}, returns {@code 0} with zero conditional branches.
     * - If {@code syndrome != 0}, returns a guaranteed non-zero high-avalanche 32-bit word
     *   unique to {@code (syndrome, wordIdx, domainTag)}.
     */
    public static int branchlessPoisonMix32(int syndrome, int wordIdx, int domainTag) {
        int oddFactor = (((wordIdx & 7) << 1) + 1) ^ ((domainTag & 0xFF) << 4) | 1;
        int h = syndrome * oddFactor;
        h ^= (h >>> 16);
        h *= 0x85EBCA6B;
        h ^= (h >>> 13);
        h *= 0xC2B2AE35;
        h ^= (h >>> 16);
        return h;
    }

    public static int mbaCombineWithConstants(int x, int y, int roundIdx, int mbaKey1, int mbaKey2, int mbaXorMask) {
        int k1 = mbaKey1 ^ (roundIdx * 0x9E3779B9);
        int k2 = mbaKey2 + (roundIdx * 0x85EBCA6B);
        int xorXy = (x | y) - (x & y);
        int sumXk1 = (xorXy ^ k1) + ((xorXy & k1) << 1);
        return ((sumXk1 | k2) - (sumXk1 & ~k2)) ^ mbaXorMask;
    }

    /**
     * Encodes a raw 32-byte domain key into its White-Box masked form using the build's
     * nonlinear S-Box, ARX word tables, and MBA combiner.
     */
    public static byte[] maskDomainKey32(
            byte[] rawKey32,
            int domainTag,
            byte[] sbox256,
            int[] arxA8,
            int[] arxB8,
            int mbaKey1,
            int mbaKey2,
            int mbaXorMask
    ) {
        if (rawKey32 == null || rawKey32.length != 32) {
            throw new IllegalArgumentException("Domain key must be 32 bytes");
        }
        byte[] masked = new byte[32];
        for (int i = 0; i < 32; i++) {
            int w = i >>> 2;
            int laneShift = (3 - (i & 3)) << 3;
            int a = arxA8[w] ^ (domainTag * 0x045D9F3B);
            int b = arxB8[7 - w] + (domainTag * 0x119DE1F3);
            int mba = mbaCombineWithConstants(a, b, w ^ (domainTag << 4), mbaKey1, mbaKey2, mbaXorMask);
            int mixedWord = Integer.rotateLeft(a ^ mba, (w * 5) + 3)
                    + Integer.rotateRight(b ^ mba, (w * 3) + 1);
            int preMask = (mixedWord >>> laneShift) & 0xFF;
            int postMask = (mba >>> laneShift) & 0xFF;
            int rot = ((i + domainTag) % 7) + 1;

            int x0 = (rawKey32[i] & 0xFF) ^ preMask;
            int s = sbox256[x0] & 0xFF;
            int r = ((s << rot) | (s >>> (8 - rot))) & 0xFF;
            masked[i] = (byte) (r ^ postMask);
        }
        return masked;
    }

    /**
     * Reconstructs a 32-byte domain key from its White-Box masked representation while
     * branchlessly entangling {@code integritySyndrome}:
     * - When {@code integritySyndrome == 0}, recovers the exact original 32-byte domain key.
     * - When {@code integritySyndrome != 0}, every word is perturbed prior to MBA and Inverse S-Box
     *   evaluation, producing a completely different 32-byte key with zero conditional branches.
     */
    public static byte[] unmaskDomainKey32(
            byte[] maskedKey32,
            int domainTag,
            int integritySyndrome,
            byte[] invSbox256,
            int[] arxA8,
            int[] arxB8,
            int mbaKey1,
            int mbaKey2,
            int mbaXorMask
    ) {
        if (maskedKey32 == null || maskedKey32.length != 32) {
            throw new IllegalArgumentException("Masked domain key must be 32 bytes");
        }
        byte[] unmasked = new byte[32];
        for (int i = 0; i < 32; i++) {
            int w = i >>> 2;
            int laneShift = (3 - (i & 3)) << 3;
            int poisonWord = branchlessPoisonMix32(integritySyndrome, w, domainTag);
            int a = (arxA8[w] ^ (domainTag * 0x045D9F3B)) ^ poisonWord;
            int b = (arxB8[7 - w] + (domainTag * 0x119DE1F3)) ^ Integer.rotateLeft(poisonWord, 13);
            int mba = mbaCombineWithConstants(a, b, w ^ (domainTag << 4), mbaKey1, mbaKey2, mbaXorMask);
            int mixedWord = Integer.rotateLeft(a ^ mba, (w * 5) + 3)
                    + Integer.rotateRight(b ^ mba, (w * 3) + 1);
            int preMask = (mixedWord >>> laneShift) & 0xFF;
            int postMask = (mba >>> laneShift) & 0xFF;
            int rot = ((i + domainTag) % 7) + 1;

            int r = (maskedKey32[i] & 0xFF) ^ postMask;
            int s = ((r >>> rot) | (r << (8 - rot))) & 0xFF;
            int x0 = invSbox256[s] & 0xFF;
            unmasked[i] = (byte) (x0 ^ preMask);
        }
        return unmasked;
    }

    /**
     * Validates and decodes {@code VORTEX_BUILD_SECRET_HEX} into a raw {@code byte[]} without
     * ever logging or exposing the secret value, its hash, or its exact length in exception messages.
     */
    public static byte[] validateAndDecodeHexSecret(String rawSecret) {
        if (rawSecret == null) {
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX is missing. Provide a valid hexadecimal secret (64 to 256 hex chars)."
            );
        }
        String trimmed = rawSecret.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX is empty after trimming whitespace."
            );
        }
        if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX must not start with a 0x prefix; use raw hexadecimal digits only."
            );
        }
        int len = trimmed.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX has an odd number of characters; hexadecimal secrets must have even length."
            );
        }
        for (int i = 0; i < len; i++) {
            char c = trimmed.charAt(i);
            boolean isHex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!isHex) {
                throw new IllegalArgumentException(
                        "VORTEX_BUILD_SECRET_HEX contains non-hexadecimal characters."
                );
            }
        }
        if (len < MIN_HEX_LENGTH || len > MAX_HEX_LENGTH) {
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX length is outside the required range of 64 to 256 hex characters (32 to 128 bytes)."
            );
        }

        int byteLen = len / 2;
        byte[] decoded = new byte[byteLen];
        boolean[] seenByteValues = new boolean[256];
        int distinctBytes = 0;

        for (int i = 0; i < byteLen; i++) {
            int hi = Character.digit(trimmed.charAt(i * 2), 16);
            int lo = Character.digit(trimmed.charAt(i * 2 + 1), 16);
            int val = ((hi << 4) | lo) & 0xFF;
            decoded[i] = (byte) val;
            if (!seenByteValues[val]) {
                seenByteValues[val] = true;
                distinctBytes++;
            }
        }

        if (distinctBytes < MIN_DISTINCT_BYTES) {
            Arrays.fill(decoded, (byte) 0);
            throw new IllegalArgumentException(
                    "VORTEX_BUILD_SECRET_HEX rejected: trivial or low-entropy repeating byte pattern."
            );
        }

        return decoded;
    }

    /**
     * Performs RFC 5869 HKDF-Extract using HMAC-SHA256.
     */
    public static byte[] hkdfExtractSha256(byte[] salt, byte[] ikm) {
        byte[] effectiveSalt = (salt != null && salt.length > 0) ? salt : new byte[32];
        return VortexNativeBridge.rawHmacSha256(effectiveSalt, ikm);
    }

    /**
     * Performs RFC 5869 HKDF-Expand with a structured domain-separated info label:
     * {@code VORTEX-HKDF-V4|<domainLabel>|<context>|len=<outLen>}.
     */
    public static byte[] hkdfExpandDomain(byte[] prk, String domainLabel, String context, int outLen) {
        if (prk == null || prk.length != 32) {
            throw new IllegalArgumentException("HKDF PRK must be 32 bytes");
        }
        if (domainLabel == null || domainLabel.trim().isEmpty()) {
            throw new IllegalArgumentException("Domain label must not be empty");
        }
        if (outLen <= 0 || outLen > 255 * 32) {
            throw new IllegalArgumentException("Invalid HKDF output length");
        }
        String ctx = (context != null && !context.isEmpty()) ? context : "default";
        String infoStr = HKDF_INFO_VERSION_PREFIX + "|" + domainLabel + "|" + ctx + "|len=" + outLen;
        byte[] infoBytes = infoStr.getBytes(StandardCharsets.UTF_8);
        try {
            return VortexNativeBridge.rawHkdfExpandSha256(prk, infoBytes, outLen);
        } finally {
            Arrays.fill(infoBytes, (byte) 0);
        }
    }

    /**
     * Derives all 10 domain-separated cryptographic materials from {@code VORTEX_BUILD_SECRET_HEX},
     * computes their White-Box masked representations, and wipes the decoded IKM and intermediate PRK.
     */
    public static DerivedBuildMaterial deriveAllFromHexSecret(String rawSecretHex) {
        byte[] ikm = validateAndDecodeHexSecret(rawSecretHex);
        byte[] salt = HKDF_EXTRACT_SALT_LABEL.getBytes(StandardCharsets.UTF_8);
        byte[] prk = null;
        try {
            prk = hkdfExtractSha256(salt, ikm);
            Arrays.fill(ikm, (byte) 0);

            byte[] buildMarker16 = hkdfExpandDomain(prk, DOMAIN_BUILD_MARKER, "public-build-marker", 16);
            byte[] sboxStream512 = hkdfExpandDomain(prk, DOMAIN_POLYMORPHIC_SBOX, "sbox-bijection-stream", 512);
            byte[] arxABytes32 = hkdfExpandDomain(prk, DOMAIN_ARX_TABLE_A, "arx-words-a", 32);
            byte[] arxBBytes32 = hkdfExpandDomain(prk, DOMAIN_ARX_TABLE_B, "arx-words-b", 32);
            byte[] mbaBytes32 = hkdfExpandDomain(prk, DOMAIN_MBA_CONSTANTS, "mba-odd-multipliers", 32);
            byte[] innerStream32 = hkdfExpandDomain(prk, DOMAIN_INNER_STREAM, "inner-stream-key", 32);
            byte[] outerAead32 = hkdfExpandDomain(prk, DOMAIN_OUTER_AEAD, "outer-aead-key", 32);
            byte[] apkBinding32 = hkdfExpandDomain(prk, DOMAIN_APK_BINDING, "apk-signature-binding", 32);
            byte[] fileContext32 = hkdfExpandDomain(prk, DOMAIN_FILE_CONTEXT, "vtx-file-envelope", 32);
            byte[] configContext32 = hkdfExpandDomain(prk, DOMAIN_CONFIG_CONTEXT, "config-link-vault", 32);

            int[] arxA = new int[8];
            int[] arxB = new int[8];
            int[] mbaOdd = new int[8];
            for (int i = 0; i < 8; i++) {
                arxA[i] = readBe32(arxABytes32, i * 4);
                arxB[i] = readBe32(arxBBytes32, i * 4);
                mbaOdd[i] = readBe32(mbaBytes32, i * 4) | 1; // Ensure odd multiplier in Z_{2^32}
            }
            int mbaKey1 = mbaOdd[0];
            int mbaKey2 = mbaOdd[1];
            int mbaXorMask = mbaOdd[2] | 1;

            // Deterministic Fisher-Yates bijection over 0..255 from DOMAIN_POLYMORPHIC_SBOX
            int[] sboxInt = new int[256];
            for (int i = 0; i < 256; i++) {
                sboxInt[i] = i;
            }
            int step = 0;
            for (int i = 255; i >= 1; i--) {
                int b0 = sboxStream512[step * 2] & 0xFF;
                int b1 = sboxStream512[step * 2 + 1] & 0xFF;
                int randVal = (b0 << 8) | b1;
                int j = randVal % (i + 1);
                int tmp = sboxInt[i];
                sboxInt[i] = sboxInt[j];
                sboxInt[j] = tmp;
                step++;
            }
            if (sboxInt[0] == 0) {
                int tmp = sboxInt[0];
                sboxInt[0] = sboxInt[1];
                sboxInt[1] = tmp;
            }

            byte[] sbox256 = new byte[256];
            byte[] invSbox256 = new byte[256];
            for (int i = 0; i < 256; i++) {
                int v = sboxInt[i] & 0xFF;
                sbox256[i] = (byte) v;
                invSbox256[v] = (byte) i;
            }
            Arrays.fill(sboxInt, 0);

            byte[] maskedBuildSecretDigest32 = maskDomainKey32(
                    apkBinding32, TAG_BUILD_SECRET_DIGEST, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);
            byte[] maskedInnerStream32 = maskDomainKey32(
                    innerStream32, TAG_INNER_STREAM_KEY, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);
            byte[] maskedOuterAead32 = maskDomainKey32(
                    outerAead32, TAG_OUTER_AEAD_KEY, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);
            byte[] maskedApkBinding32 = maskDomainKey32(
                    apkBinding32, TAG_APK_BINDING_KEY, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);
            byte[] maskedFileContext32 = maskDomainKey32(
                    fileContext32, TAG_FILE_CONTEXT_KEY, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);
            byte[] maskedConfigContext32 = maskDomainKey32(
                    configContext32, TAG_CONFIG_CONTEXT_KEY, sbox256, arxA, arxB, mbaKey1, mbaKey2, mbaXorMask);

            return new DerivedBuildMaterial(
                    buildMarker16,
                    sboxStream512,
                    sbox256,
                    invSbox256,
                    arxABytes32,
                    arxBBytes32,
                    arxA,
                    arxB,
                    mbaBytes32,
                    mbaOdd,
                    innerStream32,
                    outerAead32,
                    apkBinding32,
                    fileContext32,
                    configContext32,
                    maskedBuildSecretDigest32,
                    maskedInnerStream32,
                    maskedOuterAead32,
                    maskedApkBinding32,
                    maskedFileContext32,
                    maskedConfigContext32
            );
        } finally {
            Arrays.fill(ikm, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            if (prk != null) {
                Arrays.fill(prk, (byte) 0);
            }
        }
    }

    private static int readBe32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }
}
