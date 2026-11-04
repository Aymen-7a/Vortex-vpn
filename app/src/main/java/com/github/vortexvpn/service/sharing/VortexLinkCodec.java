package com.github.vortexvpn.service.sharing;

import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Encoder and decoder for Vortex VPN self-contained URL scheme:
 * {@code vortexvpn://import/v1/<encoded-data>}
 *
 * Pipeline (Encoding):
 * 1. Serialize {@link SharePayload} to UTF-8 JSON (with SHA-256 integrity checksum).
 * 2. Compress UTF-8 bytes using raw DEFLATE (RFC 1951, nowrap=true, level=BEST_COMPRESSION).
 * 3. Encode compressed bytes using Base64URL without padding (RFC 4648 Section 5).
 * 4. Prefix with "vortexvpn://import/v1/".
 */
public class VortexLinkCodec {

    public static final String SCHEME_PREFIX = "vortexvpn://import/";
    public static final String CURRENT_VERSION_SEGMENT = "v1";
    public static final String V1_PREFIX = SCHEME_PREFIX + CURRENT_VERSION_SEGMENT + "/";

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

    public static String encode(SharePayload payload) throws ShareException {
        return encodeWithStats(payload).url;
    }

    public static SharePayload decode(String url) throws ShareException {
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
        if (!CURRENT_VERSION_SEGMENT.equalsIgnoreCase(versionSegment)) {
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

        byte[] compressedBytes;
        try {
            compressedBytes = Base64.decode(encodedPayload, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        } catch (IllegalArgumentException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid Base64URL encoding in Vortex link", e);
        }

        byte[] utf8Bytes = inflateBounded(compressedBytes, MAX_URL_DECOMPRESSED_BYTES);
        String json = new String(utf8Bytes, StandardCharsets.UTF_8);

        SharePayload payload;
        try {
            Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
            payload = gson.fromJson(json, SharePayload.class);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed JSON inside Vortex link", e);
        }

        ShareValidator.validatePayload(payload);
        return payload;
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
        try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(compressed), inflater);
             ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(4096, maxBytes))) {
            byte[] buf = new byte[4096];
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
        }
    }
}
