package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.Strictness;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Encoder and decoder for Vortex VPN self-contained URL schemes:
 * - Unencrypted: {@code vortexvpn://import/v1/<encoded-data>}
 * - Protected V6 envelopes use v1e (raw DEFLATE) or v2e (DEFLATE with schema dictionary).
 */
public class VortexLinkCodec {

    public static final String SCHEME_PREFIX = "vortexvpn://import/";
    public static final String CURRENT_VERSION_SEGMENT = "v1";
    public static final String ENCRYPTED_VERSION_SEGMENT = "v1e";
    private static final String COMPACT_VERSION_SEGMENT = "v2e";
    public static final String V2_ENCRYPTED_PREFIX = SCHEME_PREFIX + COMPACT_VERSION_SEGMENT + "/";
    public static final String V1_PREFIX = SCHEME_PREFIX + CURRENT_VERSION_SEGMENT + "/";
    public static final String V1_ENCRYPTED_PREFIX = SCHEME_PREFIX + ENCRYPTED_VERSION_SEGMENT + "/";

    /**
     * Practical limit for QR code generation so phone cameras can scan reliably.
     */
    public static final int MAX_QR_PAYLOAD_LENGTH = 2400;

    /**
     * Practical limit for URL sharing in messaging apps / clipboard before recommending .vtx file.
     */
    public static final int MAX_PRACTICAL_URL_LENGTH = 8192;
    // Leave room for chat clients that split longer messages around 4096 characters.
    public static final int MAX_ENCRYPTED_MESSAGE_LENGTH = 4000;

    /**
     * Hard maximum URL length accepted on import.
     */
    public static final int MAX_IMPORT_URL_LENGTH = 32768;

    /**
     * Hard maximum decompressed JSON byte size from a URL payload (256 KB).
     */
    public static final int MAX_URL_DECOMPRESSED_BYTES = 256 * 1024;

    public static boolean isEncryptedLink(String link) {
        return link != null && (link.regionMatches(true, 0, V1_ENCRYPTED_PREFIX, 0, V1_ENCRYPTED_PREFIX.length())
                || link.regionMatches(true, 0, V2_ENCRYPTED_PREFIX, 0, V2_ENCRYPTED_PREFIX.length()));
    }

    public static class EncodedLinkResult {
        public final String url;
        public final int rawJsonBytes;
        public final int compressedBytes;
        public final int urlLength;

        public EncodedLinkResult(String url, int rawJsonBytes, int compressedBytes) {
            this.url = url;
            this.rawJsonBytes = rawJsonBytes;
            this.compressedBytes = compressedBytes;
            this.urlLength = url.length();
        }

        public boolean fitsInQrCode() {
            return urlLength <= MAX_QR_PAYLOAD_LENGTH;
        }

        public boolean fitsInPracticalUrl() {
            return urlLength <= (isEncryptedLink(url) ? MAX_ENCRYPTED_MESSAGE_LENGTH : MAX_PRACTICAL_URL_LENGTH);
        }
    }

    public static EncodedLinkResult encodeWithStats(SharePayload payload) throws ShareException {
        return encodeWithStats(null, payload, null);
    }

    public static EncodedLinkResult encodeWithStats(
            Context context,
            SharePayload payload,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        if (policy != null && policy.isEncryptionRequired()) {
            return encodeEncryptedWithStats(context, payload, policy);
        }
        SharePayload.requireExportable(payload);
        ShareValidator.validatePayload(payload);
        if (payload.checksumSha256 == null || payload.checksumSha256.isEmpty()) {
            payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        }

        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().disableHtmlEscaping().create();
        String json = gson.toJson(payload);
        byte[] utf8Bytes = json.getBytes(StandardCharsets.UTF_8);

        byte[] compressed = deflateRaw(utf8Bytes);
        String b64Url = Base64.encodeToString(
                compressed,
                Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING
        );

        String fullUrl = V1_PREFIX + b64Url;
        return new EncodedLinkResult(fullUrl, utf8Bytes.length, compressed.length);
    }

    public static EncodedLinkResult encodeEncryptedWithStats(
            Context context,
            SharePayload payload,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        if (policy == null) {
            policy = new VortexCryptoEngine.SecurityPolicy();
            policy.encrypt = true;
        }
        EncryptedPayload encrypted = encryptPayload(context, payload, policy, VortexCryptoEngine.CONTEXT_CONFIG);
        byte[] wire = encrypted.envelope().toBytes();
        try {
            String prefix = encrypted.compact() ? V2_ENCRYPTED_PREFIX : V1_ENCRYPTED_PREFIX;
            String fullUrl = prefix + Base64.encodeToString(wire,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            return new EncodedLinkResult(fullUrl, encrypted.rawJsonBytes(), encrypted.compressedBytes());
        } finally {
            VortexCryptoEngine.zeroize(wire);
        }
    }

    record EncryptedPayload(VortexCryptoEngine.EncryptedEnvelope envelope, int rawJsonBytes,
                            int compressedBytes, boolean compact) {}

    private static final class WipeableOutput extends ByteArrayOutputStream {
        WipeableOutput(int size) {
            super(size);
        }

        @Override
        public void close() {
            VortexCryptoEngine.zeroize(buf);
            reset();
        }
    }

    static EncryptedPayload encryptPayload(Context context, SharePayload payload,
            VortexCryptoEngine.SecurityPolicy policy, String purpose) throws ShareException {
        ProtectedBuild.requireTrusted(context);
        SharePayload.requireExportable(payload);
        ShareValidator.validatePayload(payload);
        SharePayload snapshot = payload.forProtectedExport(context, policy);
        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().disableHtmlEscaping().create();
        boolean link = VortexCryptoEngine.CONTEXT_CONFIG.equals(purpose);
        long limit = link ? MAX_URL_DECOMPRESSED_BYTES : VortexFileCodec.MAX_TOTAL_UNCOMPRESSED_BYTES;
        Deflater original = new Deflater(Deflater.BEST_COMPRESSION, true);
        Deflater preset = link ? new Deflater(Deflater.BEST_COMPRESSION, true) : null;
        byte[] compressed = null;
        try (WipeableOutput ordinary = new WipeableOutput(4096);
             WipeableOutput packed = new WipeableOutput(link ? 1024 : 0)) {
            DeflaterOutputStream classic = new DeflaterOutputStream(ordinary, original);
            DeflaterOutputStream compact;
            if (link) {
                // Inside the authenticated envelope. 'V' starts with a reserved DEFLATE block type.
                packed.write('V');
                packed.write('2');
                LinkDictionary.configure(preset);
                compact = new DeflaterOutputStream(packed, preset);
            } else {
                compact = null;
            }
            // Stream the same snapshot into both candidates without retaining a cleartext JSON copy.
            Writer writer = new OutputStreamWriter(new OutputStream() {
                @Override public void write(int value) throws IOException {
                    write(new byte[]{(byte) value}, 0, 1);
                }

                @Override public void write(byte[] bytes, int off, int len) throws IOException {
                    if (original.getBytesRead() > limit - len) throw new SizeLimitException();
                    classic.write(bytes, off, len);
                    if (compact != null) compact.write(bytes, off, len);
                }
            }, StandardCharsets.UTF_8);
            gson.toJson(snapshot, writer);
            writer.flush();
            classic.finish();
            if (compact != null) compact.finish();
            boolean usePreset = compact != null && packed.size() < ordinary.size();
            WipeableOutput chosen = usePreset ? packed : ordinary;
            if (chosen.size() > VortexFileCodec.MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES) {
                throw new SizeLimitException();
            }
            compressed = chosen.toByteArray();
            return new EncryptedPayload(VortexCryptoEngine.encrypt(context, compressed, policy, purpose,
                    snapshot.createdAt, snapshot.expiresAtMillis), original.getTotalIn(), compressed.length, usePreset);
        } catch (SizeLimitException e) {
            throw new ShareException(ShareException.Code.SIZE_LIMIT_EXCEEDED, "Protected data exceeds the limit.");
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not compress share payload", e);
        } finally {
            original.end();
            if (preset != null) preset.end();
            VortexCryptoEngine.zeroize(compressed);
        }
    }

    // Gson wraps checked IOExceptions. Preserve the size error so the UI can offer a protected file.
    private static final class SizeLimitException extends RuntimeException {}

    public static String encode(SharePayload payload) throws ShareException {
        return encodeWithStats(payload).url;
    }

    public static SharePayload decode(String url) throws ShareException {
        return decode(null, url, null);
    }

    public static SharePayload decode(Context context, String url, String password) throws ShareException {
        char[] chars = password == null ? null : password.toCharArray();
        try {
            return decodeWithPassword(context, url, chars);
        } finally {
            VortexCryptoEngine.zeroize(chars);
        }
    }

    static SharePayload decodeWithPassword(Context context, String url, char[] password) throws ShareException {
        if (url == null || url.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Empty Vortex share link");
        }
        String trimmed = url.trim();
        if (trimmed.length() > MAX_IMPORT_URL_LENGTH) {
            throw new ShareException(
                    ShareException.Code.SIZE_LIMIT_EXCEEDED,
                    "Vortex share link exceeds maximum allowed length (" + trimmed.length() + " > " + MAX_IMPORT_URL_LENGTH + ")"
            );
        }

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (!lower.startsWith(SCHEME_PREFIX)) {
            throw new ShareException(
                    ShareException.Code.UNSUPPORTED_FORMAT,
                    "Not a valid vortexvpn://import/ link"
            );
        }

        String remainder = trimmed.substring(SCHEME_PREFIX.length());
        int slashIdx = remainder.indexOf('/');
        if (slashIdx <= 0 || slashIdx == remainder.length() - 1) {
            throw new ShareException(
                    ShareException.Code.CORRUPT_PAYLOAD,
                    "Malformed Vortex share link (missing version or payload)"
            );
        }

        String versionSegment = remainder.substring(0, slashIdx).trim();
        boolean compact = COMPACT_VERSION_SEGMENT.equalsIgnoreCase(versionSegment);
        boolean encrypted = compact || ENCRYPTED_VERSION_SEGMENT.equalsIgnoreCase(versionSegment);
        if (!CURRENT_VERSION_SEGMENT.equalsIgnoreCase(versionSegment) && !encrypted) {
            throw new ShareException(
                    ShareException.Code.UNSUPPORTED_VERSION,
                    "Unsupported Vortex share link version '" + versionSegment + "'. Please update Vortex VPN."
            );
        }

        String encodedPayload = remainder.substring(slashIdx + 1).trim();
        int fragmentIdx = encodedPayload.indexOf('#');
        if (fragmentIdx >= 0) {
            encodedPayload = encodedPayload.substring(0, fragmentIdx).trim();
        }
        if (encodedPayload.isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Empty encoded data in Vortex link");
        }

        byte[] decodedOuterBytes;
        try {
            decodedOuterBytes = Base64.decode(encodedPayload, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } catch (IllegalArgumentException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid Base64URL encoding in Vortex link", e);
        }

        if (encrypted) {
            // Android's Base64 parser ignores some non-alphabet characters.
            if (!encodedPayload.equals(Base64.encodeToString(decodedOuterBytes,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING))) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid encrypted link.");
            }
            return decryptPayload(context, decodedOuterBytes, password,
                    VortexCryptoEngine.CONTEXT_CONFIG, MAX_URL_DECOMPRESSED_BYTES, compact);
        }

        byte[] utf8Bytes = inflateBounded(decodedOuterBytes, MAX_URL_DECOMPRESSED_BYTES);
        String json = new String(utf8Bytes, StandardCharsets.UTF_8);

        SharePayload payload;
        try {
            Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
            payload = gson.fromJson(json, SharePayload.class);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed JSON inside Vortex link", e);
        }

        ShareValidator.validatePayload(payload);
        if (payload.lockedReadOnly || payload.expiresAtMillis != 0L) {
            throw VortexCryptoEngine.unsupportedProtection();
        }
        return payload;
    }

    static SharePayload decryptPayload(Context context, byte[] wire, char[] password,
            String purpose, int maxBytes) throws ShareException {
        return decryptPayload(context, wire, password, purpose, maxBytes, false);
    }

    private static SharePayload decryptPayload(Context context, byte[] wire, char[] password,
            String purpose, int maxBytes, boolean compact) throws ShareException {
        var env = VortexCryptoEngine.EncryptedEnvelope.fromBytes(wire, purpose);
        byte[] compressed = null;
        byte[] utf8 = null;
        try {
            compressed = VortexCryptoEngine.decryptWithCharPassword(context, env, password);
            utf8 = inflateBounded(compressed, maxBytes, compact);
            SharePayload payload;
            Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation()
                    .setStrictness(Strictness.STRICT).create();
            try (var reader = new VortexNativeBridge.WipeableUtf8Reader(utf8)) {
                payload = gson.fromJson(reader, SharePayload.class);
            } catch (Exception malformed) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid protected payload.");
            }
            if (payload == null || payload.lockedReadOnly != env.lockedReadOnly
                    || payload.expiresAtMillis != env.expiresAtMillis || payload.createdAt != env.createdAtMillis) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Inconsistent protection policy.");
            }
            payload.protectedImport = true;
            ShareValidator.validatePayload(payload);
            return payload;
        } finally {
            VortexCryptoEngine.zeroize(compressed);
            VortexCryptoEngine.zeroize(utf8);
        }
    }

    public static byte[] deflateRaw(byte[] input) throws ShareException {
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, true);
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.max(128, input.length / 2));
             DeflaterOutputStream dos = new DeflaterOutputStream(baos, deflater)) {
            dos.write(input);
            dos.finish();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Compression failed", e);
        } finally {
            deflater.end();
        }
    }

    public static byte[] inflateBounded(byte[] compressed, int maxBytes) throws ShareException {
        return inflateBounded(compressed, maxBytes, false);
    }

    private static byte[] inflateBounded(byte[] compressed, int maxBytes, boolean compact) throws ShareException {
        if (compact && (compressed.length <= 2 || compressed[0] != 'V' || compressed[1] != '2')) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid compact link.");
        }
        int offset = compact ? 2 : 0;
        Inflater inflater = new Inflater(true);
        byte[] buf = new byte[4096];
        try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(compressed,
                     offset, compressed.length - offset), inflater);
             WipeableOutput out = new WipeableOutput(Math.min(4096, maxBytes))) {
            if (compact) LinkDictionary.configure(inflater);
            int total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new ShareException(
                            ShareException.Code.ZIP_BOMB_DETECTED,
                            "Decompressed Vortex link payload exceeds safety limit (" + maxBytes + " bytes)"
                    );
                }
                out.write(buf, 0, n);
            }
            if (compact && (!inflater.finished() || inflater.getBytesRead() != compressed.length - offset)) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Incomplete or trailing link data.");
            }
            return out.toByteArray();
        } catch (ShareException e) {
            throw e;
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Decompression failed: corrupted DEFLATE stream", e);
        } finally {
            inflater.end();
            VortexCryptoEngine.zeroize(buf);
        }
    }
}
