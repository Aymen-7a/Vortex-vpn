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
 * - Encrypted (Vortex Shield V6): {@code vortexvpn://import/v1e/<encoded-envelope>}
 */
public class VortexLinkCodec {

    public static final String SCHEME_PREFIX = "vortexvpn://import/";
    public static final String CURRENT_VERSION_SEGMENT = "v1";
    public static final String ENCRYPTED_VERSION_SEGMENT = "v1e";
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

    /**
     * Hard maximum URL length accepted on import.
     */
    public static final int MAX_IMPORT_URL_LENGTH = 32768;

    /**
     * Hard maximum decompressed JSON byte size from a URL payload (256 KB).
     */
    public static final int MAX_URL_DECOMPRESSED_BYTES = 256 * 1024;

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
            return urlLength <= MAX_PRACTICAL_URL_LENGTH;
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
            String fullUrl = V1_ENCRYPTED_PREFIX + Base64.encodeToString(wire,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            return new EncodedLinkResult(fullUrl, encrypted.rawJsonBytes(), encrypted.compressedBytes());
        } finally {
            VortexCryptoEngine.zeroize(wire);
        }
    }

    record EncryptedPayload(VortexCryptoEngine.EncryptedEnvelope envelope, int rawJsonBytes, int compressedBytes) {}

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
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, true);
        byte[] compressed = null;
        try (WipeableOutput buffer = new WipeableOutput(4096)) {
            DeflaterOutputStream stream = new DeflaterOutputStream(buffer, deflater);
            // Closing the writer must not close the wipeable buffer before encryption.
            Writer writer = new OutputStreamWriter(stream, StandardCharsets.UTF_8);
            gson.toJson(snapshot, writer);
            writer.flush();
            stream.finish();
            long limit = VortexCryptoEngine.CONTEXT_FILE.equals(purpose)
                    ? VortexFileCodec.MAX_TOTAL_UNCOMPRESSED_BYTES : MAX_URL_DECOMPRESSED_BYTES;
            if (deflater.getBytesRead() > limit || buffer.size() > VortexFileCodec.MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES) {
                throw new ShareException(ShareException.Code.SIZE_LIMIT_EXCEEDED, "Protected data exceeds the limit.");
            }
            compressed = buffer.toByteArray();
            return new EncryptedPayload(VortexCryptoEngine.encrypt(context, compressed, policy, purpose,
                    snapshot.createdAt, snapshot.expiresAtMillis), deflater.getTotalIn(), compressed.length);
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not compress share payload", e);
        } finally {
            deflater.end();
            VortexCryptoEngine.zeroize(compressed);
        }
    }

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
        boolean isEncryptedV1e = ENCRYPTED_VERSION_SEGMENT.equalsIgnoreCase(versionSegment);
        if (!CURRENT_VERSION_SEGMENT.equalsIgnoreCase(versionSegment) && !isEncryptedV1e) {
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

        if (isEncryptedV1e) {
            // Android's Base64 parser ignores some non-alphabet characters.
            if (!encodedPayload.equals(Base64.encodeToString(decodedOuterBytes,
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING))) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid encrypted link.");
            }
            return decryptPayload(context, decodedOuterBytes, password,
                    VortexCryptoEngine.CONTEXT_CONFIG, MAX_URL_DECOMPRESSED_BYTES);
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
        var env = VortexCryptoEngine.EncryptedEnvelope.fromBytes(wire, purpose);
        byte[] compressed = null;
        byte[] utf8 = null;
        try {
            compressed = VortexCryptoEngine.decryptWithCharPassword(context, env, password);
            utf8 = inflateBounded(compressed, maxBytes);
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
        Inflater inflater = new Inflater(true);
        byte[] buf = new byte[4096];
        try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(compressed), inflater);
             WipeableOutput out = new WipeableOutput(Math.min(4096, maxBytes))) {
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
