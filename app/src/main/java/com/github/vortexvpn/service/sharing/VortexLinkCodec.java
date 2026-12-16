package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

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
 * - Encrypted (Vortex Shield V2): {@code vortexvpn://import/v1e/<encoded-envelope>}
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
        if (policy.domainContext == null || VortexCryptoEngine.CONTEXT_DEFAULT.equals(policy.domainContext)) {
            policy.domainContext = VortexCryptoEngine.CONTEXT_CONFIG;
        }
        VortexCryptoEngine.resolvePolicyPresetExpiry(context, policy);
        payload.lockedReadOnly = policy.lockConfigReadOnly;
        payload.expiresAtMillis = Math.max(0L, policy.expiresAtMillis);
        payload.createdAt = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);

        ShareValidator.validatePayload(payload);
        if (payload.checksumSha256 == null || payload.checksumSha256.isEmpty()) {
            payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        }

        EncryptedPayload encrypted = encryptPayload(context, payload, policy);
        byte[] rawEnvBytes = VortexCryptoEngine.envelopeToJson(encrypted.envelope()).getBytes(StandardCharsets.UTF_8);
        byte[] compressedEnv = deflateRaw(rawEnvBytes);
        VortexCryptoEngine.zeroize(rawEnvBytes);
        byte[] cloakedEnv = VortexNativeBridge.cloakStealthEnvelopeBytes(compressedEnv);
        VortexCryptoEngine.zeroize(compressedEnv);

        String b64Url = Base64.encodeToString(
                cloakedEnv,
                Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING
        );
        VortexCryptoEngine.zeroize(cloakedEnv);
        String fullUrl = V1_ENCRYPTED_PREFIX + b64Url;
        return new EncodedLinkResult(fullUrl, encrypted.rawJsonBytes(), encrypted.compressedBytes());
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
                                            VortexCryptoEngine.SecurityPolicy policy) throws ShareException {
        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().disableHtmlEscaping().create();
        Deflater deflater = new Deflater(Deflater.BEST_COMPRESSION, true);
        byte[] compressed = null;
        try (WipeableOutput buffer = new WipeableOutput(4096)) {
            DeflaterOutputStream stream = new DeflaterOutputStream(buffer, deflater);
            // Closing the writer must not close the wipeable buffer before encryption.
            Writer writer = new OutputStreamWriter(stream, StandardCharsets.UTF_8);
            gson.toJson(payload, writer);
            writer.flush();
            stream.finish();
            compressed = buffer.toByteArray();
            return new EncryptedPayload(VortexCryptoEngine.encrypt(context, compressed, policy),
                    deflater.getTotalIn(), compressed.length);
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
            byte[] uncloakedCompressed = VortexNativeBridge.uncloakStealthEnvelopeBytes(decodedOuterBytes);
            if (uncloakedCompressed == null) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Stealth envelope integrity verification failed");
            }
            byte[] envJsonBytes = inflateBounded(uncloakedCompressed, MAX_URL_DECOMPRESSED_BYTES);
            byte[] maybeUncloakedInner = VortexNativeBridge.uncloakStealthEnvelopeBytes(envJsonBytes);
            if (maybeUncloakedInner == null) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Stealth envelope inner integrity verification failed");
            }
            String envJson = new String(maybeUncloakedInner, StandardCharsets.UTF_8);
            VortexCryptoEngine.EncryptedEnvelope env = VortexCryptoEngine.envelopeFromJson(envJson);
            byte[] decryptedCompressed = null;
            byte[] utf8Bytes = null;
            try {
                decryptedCompressed = VortexCryptoEngine.decrypt(context, env, password);
                utf8Bytes = inflateBounded(decryptedCompressed, MAX_URL_DECOMPRESSED_BYTES);

                SharePayload payload;
                Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
                try (VortexNativeBridge.WipeableUtf8Reader reader = new VortexNativeBridge.WipeableUtf8Reader(utf8Bytes)) {
                    payload = gson.fromJson(reader, SharePayload.class);
                } catch (Exception e) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed JSON inside encrypted Vortex link", e);
                }
                if (payload != null) {
                    payload.lockedReadOnly = env.lockedReadOnly || payload.lockedReadOnly;
                    if (env.expiresAtMillis > 0L) {
                        payload.expiresAtMillis = payload.expiresAtMillis > 0L
                                ? Math.min(env.expiresAtMillis, payload.expiresAtMillis)
                                : env.expiresAtMillis;
                    }
                    SecureTimeKeeper.observeAuthenticatedTimestamp(context, payload.createdAt);
                }
                ShareValidator.validatePayload(payload);
                return payload;
            } finally {
                VortexCryptoEngine.zeroize(decryptedCompressed);
                VortexCryptoEngine.zeroize(utf8Bytes);
            }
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
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Protection requires an encrypted Vortex link");
        }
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
