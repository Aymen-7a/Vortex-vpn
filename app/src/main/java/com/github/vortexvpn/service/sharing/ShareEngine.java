package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Color;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.EncodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.multi.qrcode.QRCodeMultiReader;
import com.google.zxing.qrcode.QRCodeReader;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharelink.BadShareLinkException;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.service.sharelink.WireguardConfigParser;
import com.github.vortexvpn.tunnel.OpenVpnHttpProxy;
import com.github.vortexvpn.tunnel.OvpnParser;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

/**
 * Central Universal Share Engine for Vortex VPN.
 * Coordinates lossless encoding/decoding across:
 * 1. Standard protocol links (vless://, vmess://, trojan://, ss://) when 100% lossless
 * 2. Vortex universal URLs (vortexvpn://import/v1/<encoded-data> and vortexvpn://import/v2e/<encrypted>)
 * 3. QR Codes (encode & decode with automatic size enforcement)
 * 4. Standalone .ovpn files (when OpenVPN config has no extra Vortex tunnel options)
 * 5. Vortex ".vtx" archives (unencrypted or Vortex Shield V6 encrypted) and legacy ".zip" backups
 */
public class ShareEngine {

    public static class SmartShareLinkResult {
        public final String link;
        public final boolean isStandardProtocolUri;
        public final boolean fitsInQrCode;
        public final boolean fitsInPracticalUrl;
        public final int rawBytes;
        public final int encodedLength;

        public SmartShareLinkResult(
                String link,
                boolean isStandardProtocolUri,
                boolean fitsInQrCode,
                boolean fitsInPracticalUrl,
                int rawBytes,
                int encodedLength
        ) {
            this.link = link;
            this.isStandardProtocolUri = isStandardProtocolUri;
            this.fitsInQrCode = fitsInQrCode;
            this.fitsInPracticalUrl = fitsInPracticalUrl;
            this.rawBytes = rawBytes;
            this.encodedLength = encodedLength;
        }
    }

    private static void ensureNotLocked(Proxy proxy) throws ShareException {
        if (proxy != null && LockedProfileVault.isLockedConfig(proxy.config)) {
            throw new ShareException(
                    ShareException.Code.PROFILE_LOCKED,
                    "هذا الإعداد مقفول للقراءة فقط ولا يمكن إعادة تصديره أو مشاركته."
            );
        }
    }

    /**
     * Generates the optimal lossless share link for a single Proxy:
     * - Uses standard URI (vless://, vmess://, trojan://, ss://) ONLY when 100% of active and disabled fields are preserved,
     *   includeCredentials is true, and encryption/locking is not enabled.
     * - Automatically switches to "vortexvpn://import/v1/" or a protected v1e/v2e URL whenever any Vortex option,
     *   SSH, OpenVPN, disabled draft field, Mux, credential stripping, or Vortex Shield V6 security policy is active.
     */
    public static SmartShareLinkResult exportSmartLink(Proxy proxy, boolean includeCredentials) throws ShareException {
        return exportSmartLink(null, proxy, includeCredentials, null);
    }

    public static SmartShareLinkResult exportSmartLink(
            Context context,
            Proxy proxy,
            boolean includeCredentials,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        if (proxy == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Proxy is null");
        }
        ensureNotLocked(proxy);

        boolean encryptionRequested = policy != null && policy.isEncryptionRequired();
        if (!encryptionRequested && includeCredentials && ShareFormatDetector.canExportAsStandardUri(proxy)) {
            try {
                String stdUri = ShareFormatDetector.marshalStandardOnly(proxy);
                int len = stdUri.length();
                return new SmartShareLinkResult(
                        stdUri,
                        true,
                        len <= VortexLinkCodec.MAX_QR_PAYLOAD_LENGTH,
                        len <= VortexLinkCodec.MAX_PRACTICAL_URL_LENGTH,
                        proxy.config != null ? proxy.config.length() : len,
                        len
                );
            } catch (Exception ignored) {
                // Fall through to Vortex link
            }
        }

        SharePayload payload = SharePayload.fromSingleProxy(proxy, includeCredentials);
        VortexLinkCodec.EncodedLinkResult encoded = VortexLinkCodec.encodeWithStats(context, payload, policy);
        return new SmartShareLinkResult(
                encoded.url,
                false,
                encoded.fitsInQrCode(),
                encoded.fitsInPracticalUrl(),
                encoded.rawJsonBytes,
                encoded.urlLength
        );
    }

    public static String marshalBestLink(Proxy proxy, boolean includeCredentials) throws ShareException {
        return exportSmartLink(proxy, includeCredentials).link;
    }

    /**
     * Always exports a Proxy using the Vortex universal URL scheme: vortexvpn://import/v1/, v1e/ or v2e/.
     */
    public static VortexLinkCodec.EncodedLinkResult exportVortexLink(Proxy proxy, boolean includeCredentials) throws ShareException {
        return exportVortexLink(null, proxy, includeCredentials, null);
    }

    public static VortexLinkCodec.EncodedLinkResult exportVortexLink(
            Context context,
            Proxy proxy,
            boolean includeCredentials,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        ensureNotLocked(proxy);
        SharePayload payload = SharePayload.fromSingleProxy(proxy, includeCredentials);
        return VortexLinkCodec.encodeWithStats(context, payload, policy);
    }

    /**
     * Exports multiple proxies into a single vortexvpn://import/v1/, v1e/ or v2e/ link.
     */
    public static VortexLinkCodec.EncodedLinkResult exportVortexCollectionLink(List<Proxy> proxies, boolean includeCredentials) throws ShareException {
        return exportVortexCollectionLink(null, proxies, includeCredentials, null);
    }

    public static VortexLinkCodec.EncodedLinkResult exportVortexCollectionLink(
            Context context,
            List<Proxy> proxies,
            boolean includeCredentials,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        if (proxies != null) {
            for (Proxy p : proxies) {
                ensureNotLocked(p);
            }
        }
        SharePayload payload = SharePayload.fromProxies(proxies, includeCredentials, SharePayload.KIND_COLLECTION);
        return VortexLinkCodec.encodeWithStats(context, payload, policy);
    }

    /**
     * Exports a standalone .ovpn text from an OpenVPN Proxy.
     */
    public static String exportOvpnFileContent(Proxy proxy, boolean includeCredentials) throws ShareException {
        if (proxy == null || !"openvpn".equalsIgnoreCase(proxy.protocol) || proxy.config == null) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_FORMAT, "Profile is not an OpenVPN configuration");
        }
        ensureNotLocked(proxy);
        try {
            JsonObject root = JsonParser.parseString(proxy.config).getAsJsonObject();
            JsonObject settings = root.has("settings") && root.get("settings").isJsonObject()
                    ? root.getAsJsonObject("settings") : new JsonObject();
            String rawOvpn = settings.has("ovpnConfig") && !settings.get("ovpnConfig").isJsonNull()
                    ? settings.get("ovpnConfig").getAsString() : "";
            if (rawOvpn.trim().isEmpty()) {
                String remote = settings.has("remoteHostPort") && !settings.get("remoteHostPort").isJsonNull()
                        ? settings.get("remoteHostPort").getAsString() : "";
                String proto = settings.has("proto") && !settings.get("proto").isJsonNull()
                        ? settings.get("proto").getAsString() : "tcp";
                OvpnParser.PairHostPort hp = OvpnParser.splitHostPort(remote, 1194);
                rawOvpn = "client\ndev tun\nproto " + proto.toLowerCase(Locale.ROOT)
                        + "\nremote " + hp.host + " " + hp.port + "\nresolv-retry infinite\nnobind\n";
            }
            boolean disabled = settings.has("ignoreFileProxy") && settings.get("ignoreFileProxy").getAsBoolean();
            var tunnel = new GsonBuilder().create().fromJson(root.get("vortexTunnel"), VortexTunnelSettings.class);
            String effective = OpenVpnHttpProxy.forExport(rawOvpn, disabled, tunnel);
            return SharePayload.sanitizeOvpnExternalPaths(effective, includeCredentials);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to export .ovpn content: " + e.getMessage(), e);
        }
    }

    /**
     * Exports one or more profiles to a ".vtx" byte array.
     */
    public static byte[] exportVtxBytes(List<Proxy> proxies, boolean includeCredentials) throws ShareException {
        return exportVtxBytes(null, proxies, includeCredentials, null);
    }

    public static byte[] exportVtxBytes(
            Context context,
            List<Proxy> proxies,
            boolean includeCredentials,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        if (proxies != null) {
            for (Proxy p : proxies) {
                ensureNotLocked(p);
            }
        }
        String kind = (proxies != null && proxies.size() == 1) ? SharePayload.KIND_PROFILE : SharePayload.KIND_COLLECTION;
        SharePayload payload = SharePayload.fromProxies(proxies, includeCredentials, kind);
        return VortexFileCodec.encodeToBytes(context, payload, policy);
    }

    /**
     * Parses any supported URL or raw text (vortexvpn://, vless://, vmess://, trojan://, ss://, darktunnel://,
     * multi-line share links, or raw .ovpn config) into a validated {@link SharePayload}.
     */
    public static SharePayload parseAnyText(String inputText) throws ShareException {
        return parseAnyText(null, inputText, null);
    }

    public static SharePayload parseAnyText(Context context, String inputText, String password) throws ShareException {
        char[] chars = password == null ? null : password.toCharArray();
        try {
            return parseAnyTextWithPassword(context, inputText, chars);
        } finally {
            VortexCryptoEngine.zeroize(chars);
        }
    }

    private static SharePayload parseAnyTextWithPassword(Context context, String inputText, char[] password) throws ShareException {
        if (inputText == null || inputText.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Input text is empty");
        }
        String trimmed = inputText.trim();
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(trimmed);

        switch (format) {
            case VORTEX_URL: {
                List<String> extracted = ShareLinkRegistry.extractShareUrisFromText(trimmed);
                String targetUri = !extracted.isEmpty() ? extracted.get(0) : ShareLinkRegistry.sanitizeShareUri(trimmed);
                return VortexLinkCodec.decodeWithPassword(context, targetUri, password);
            }

            case WIREGUARD_CONFIG: {
                try {
                    return SharePayload.fromSingleProxy(WireguardConfigParser.parse(trimmed), true);
                } catch (BadShareLinkException e) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, e.getMessage(), e);
                }
            }
            case OVPN_RAW: {
                OvpnParser.ParsedOvpn parsed = OvpnParser.parse(trimmed);
                if (parsed.invalidProxy || (!parsed.getHttpProxy().isEmpty() && !"tcp".equals(parsed.proto))) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid OpenVPN HTTP proxy. Use http-proxy HOST PORT with TCP.");
                }
                Outbound<OpenVpnSettings> ovpnOutbound = new Outbound<>();
                ovpnOutbound.protocol = "openvpn";
                ovpnOutbound.settings = new OpenVpnSettings();
                OvpnParser.applyToSettings(parsed, ovpnOutbound.settings);
                ovpnOutbound.vortexTunnel = parsed.importedTunnel();
                ovpnOutbound.settings.ovpnConfig = SharePayload.sanitizeOvpnExternalPaths(trimmed, true);

                Proxy proxy = new Proxy();
                proxy.protocol = "openvpn";
                proxy.subscription = "none";
                proxy.label = !parsed.remoteHost.isEmpty()
                        ? "OpenVPN (" + parsed.proto.toUpperCase(Locale.ROOT) + ") " + parsed.remoteHost
                        : "OpenVPN (" + parsed.proto.toUpperCase(Locale.ROOT) + ")";
                proxy.config = new GsonBuilder().setPrettyPrinting().create().toJson(ovpnOutbound);
                return SharePayload.fromSingleProxy(proxy, true);
            }

            case MULTI_LINE_LINKS: {
                List<String> extractedUris = ShareLinkRegistry.extractShareUrisFromText(trimmed);
                List<Proxy> proxies = new ArrayList<>();
                boolean anyLocked = false;
                boolean anyProtected = false;
                long minExpiry = 0L;
                for (String l : extractedUris) {
                    if (l == null || l.isEmpty()) continue;
                    if (l.toLowerCase(Locale.ROOT).startsWith("vortexvpn://")) {
                        SharePayload subPayload = VortexLinkCodec.decodeWithPassword(context, l, password);
                        anyProtected |= subPayload.protectedImport;
                        if (subPayload.lockedReadOnly) anyLocked = true;
                        if (subPayload.expiresAtMillis > 0L) {
                            minExpiry = minExpiry == 0L ? subPayload.expiresAtMillis : Math.min(minExpiry, subPayload.expiresAtMillis);
                        }
                        for (SharePayload.ProfileEntry pe : subPayload.profiles) {
                            proxies.add(SharePayload.entryToProxy(pe));
                        }
                    } else {
                        try {
                            Proxy p = ShareLinkRegistry.parse(l);
                            if (p != null) {
                                proxies.add(p);
                            }
                        } catch (BadShareLinkException e) {
                            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Invalid link in list: " + e.getMessage(), e);
                        }
                    }
                }
                if (proxies.isEmpty()) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "No valid share links found");
                }
                SharePayload multiPayload = SharePayload.fromProxies(proxies, true, SharePayload.KIND_COLLECTION);
                multiPayload.lockedReadOnly = anyLocked;
                multiPayload.protectedImport = anyProtected;
                multiPayload.expiresAtMillis = minExpiry;
                return multiPayload;
            }

            case STANDARD_VLESS:
            case STANDARD_VMESS:
            case STANDARD_TROJAN:
            case STANDARD_SHADOWSOCKS:
            case STANDARD_WIREGUARD:
            case STANDARD_HYSTERIA2:
            case DARKTUNNEL_URL: {
                try {
                    List<String> extracted = ShareLinkRegistry.extractShareUrisFromText(trimmed);
                    String targetUri = !extracted.isEmpty() ? extracted.get(0) : trimmed;
                    Proxy proxy = ShareLinkRegistry.parse(targetUri);
                    if (proxy == null) {
                        throw new ShareException(ShareException.Code.UNSUPPORTED_FORMAT, "Unsupported share link");
                    }
                    return SharePayload.fromSingleProxy(proxy, true);
                } catch (BadShareLinkException e) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, e.getMessage(), e);
                }
            }

            default:
                throw new ShareException(
                        ShareException.Code.UNSUPPORTED_FORMAT,
                        "Unrecognized share link or configuration format"
                );
        }
    }

    /**
     * Inspects any text (URL, QR content, clipboard, .ovpn) and builds an {@link ImportPreview}
     * without modifying existing user configurations.
     */
    public static ImportPreview inspectText(String inputText, List<Proxy> existingProxies) throws ShareException {
        return inspectText(null, inputText, null, existingProxies);
    }

    public static ImportPreview inspectText(
            Context context,
            String inputText,
            String password,
            List<Proxy> existingProxies
    ) throws ShareException {
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(inputText);
        SharePayload payload = parseAnyText(context, inputText, password);
        return ImportManager.buildPreview(context, payload, format, existingProxies);
    }

    /** The caller owns and clears the password array, including on cancellation. */
    public static ImportPreview inspectWithPassword(Context context, String inputText,
            InputStream archive, char[] password) throws ShareException {
        if (archive != null) {
            SharePayload payload = VortexFileCodec.decodeFromStreamWithPassword(context, archive, password);
            return ImportManager.buildPreviewFromDatabase(context, payload, ShareFormatDetector.FormatType.VORTEX_FILE_VTX);
        }
        SharePayload payload = parseAnyTextWithPassword(context, inputText, password);
        return ImportManager.buildPreviewFromDatabase(context, payload, ShareFormatDetector.detectTextFormat(inputText));
    }

    public static ImportPreview inspectTextAgainstDatabase(String inputText) throws ShareException {
        return inspectTextAgainstDatabase(null, inputText, null);
    }

    public static ImportPreview inspectTextAgainstDatabase(
            Context context,
            String inputText,
            String password
    ) throws ShareException {
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(inputText);
        SharePayload payload = parseAnyText(context, inputText, password);
        return ImportManager.buildPreviewFromDatabase(context, payload, format);
    }

    /**
     * Inspects a ".vtx" or legacy ".zip" archive stream and builds an {@link ImportPreview}
     * without modifying existing user configurations.
     */
    public static ImportPreview inspectArchiveStream(InputStream inputStream, List<Proxy> existingProxies) throws ShareException {
        return inspectArchiveStream(null, inputStream, null, existingProxies);
    }

    public static ImportPreview inspectArchiveStream(
            Context context,
            InputStream inputStream,
            String password,
            List<Proxy> existingProxies
    ) throws ShareException {
        SharePayload payload = VortexFileCodec.decodeFromStream(context, inputStream, password);
        return ImportManager.buildPreview(context, payload, ShareFormatDetector.FormatType.VORTEX_FILE_VTX, existingProxies);
    }

    public static ImportPreview inspectArchiveStreamAgainstDatabase(InputStream inputStream) throws ShareException {
        return inspectArchiveStreamAgainstDatabase(null, inputStream, null);
    }

    public static ImportPreview inspectArchiveStreamAgainstDatabase(
            Context context,
            InputStream inputStream,
            String password
    ) throws ShareException {
        SharePayload payload = VortexFileCodec.decodeFromStream(context, inputStream, password);
        return ImportManager.buildPreviewFromDatabase(context, payload, ShareFormatDetector.FormatType.VORTEX_FILE_VTX);
    }

    /**
     * Encodes a share link into a QR Code Bitmap if within practical length limits.
     */
    public static Bitmap generateQrCodeBitmap(String content, int sizePx) throws ShareException {
        if (content == null || content.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "QR content is empty");
        }
        if (content.length() > VortexLinkCodec.MAX_QR_PAYLOAD_LENGTH) {
            throw new ShareException(
                    ShareException.Code.QR_PAYLOAD_TOO_LARGE,
                    "Configuration is too large for a scannable QR code (" + content.length() + " chars). Please export as a .vtx file instead."
            );
        }
        try {
            int targetSize = Math.max(sizePx, 256);
            QRCodeWriter writer = new QRCodeWriter();
            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.CHARACTER_SET, StandardCharsets.UTF_8.name());
            hints.put(EncodeHintType.MARGIN, 2);
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);

            BitMatrix matrix;
            try {
                matrix = writer.encode(content, BarcodeFormat.QR_CODE, targetSize, targetSize, hints);
            } catch (WriterException fallbackToLevelL) {
                hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.L);
                matrix = writer.encode(content, BarcodeFormat.QR_CODE, targetSize, targetSize, hints);
            }

            int width = matrix.getWidth();
            int height = matrix.getHeight();
            int[] pixels = new int[width * height];
            for (int y = 0; y < height; y++) {
                int offset = y * width;
                for (int x = 0; x < width; x++) {
                    pixels[offset + x] = matrix.get(x, y) ? Color.BLACK : Color.WHITE;
                }
            }
            Bitmap bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
            bitmap.setPixels(pixels, 0, width, 0, 0, width, height);
            return bitmap;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to generate QR code: " + e.getMessage(), e);
        }
    }

    /**
     * Decodes a QR Code Bitmap back into its text payload.
     */
    public static String decodeQrCodeBitmap(Bitmap bitmap) throws ShareException {
        if (bitmap == null) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "QR bitmap is null");
        }
        try {
            int width = bitmap.getWidth();
            int height = bitmap.getHeight();
            int[] pixels = new int[width * height];
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height);
            RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);

            Map<DecodeHintType, Object> pureHints = new EnumMap<>(DecodeHintType.class);
            pureHints.put(DecodeHintType.CHARACTER_SET, StandardCharsets.UTF_8.name());
            pureHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
            pureHints.put(DecodeHintType.PURE_BARCODE, Boolean.TRUE);

            Map<DecodeHintType, Object> standardHints = new EnumMap<>(DecodeHintType.class);
            standardHints.put(DecodeHintType.CHARACTER_SET, StandardCharsets.UTF_8.name());
            standardHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

            QRCodeReader reader = new QRCodeReader();
            Exception lastException = null;

            // 1. Deterministic pure-barcode grid extraction (immune to alignment-pattern false positives on generated bitmaps)
            try {
                Result res = reader.decode(new BinaryBitmap(new GlobalHistogramBinarizer(source)), pureHints);
                if (res != null && res.getText() != null) return res.getText();
            } catch (Exception e) {
                lastException = e;
                reader.reset();
            }

            try {
                Result res = reader.decode(new BinaryBitmap(new HybridBinarizer(source)), pureHints);
                if (res != null && res.getText() != null) return res.getText();
            } catch (Exception e) {
                lastException = e;
                reader.reset();
            }

            // 2. Full perspective detector with TRY_HARDER for real-world/camera/cropped bitmaps
            try {
                Result res = reader.decode(new BinaryBitmap(new HybridBinarizer(source)), standardHints);
                if (res != null && res.getText() != null) return res.getText();
            } catch (Exception e) {
                lastException = e;
                reader.reset();
            }

            try {
                Result res = reader.decode(new BinaryBitmap(new GlobalHistogramBinarizer(source)), standardHints);
                if (res != null && res.getText() != null) return res.getText();
            } catch (Exception e) {
                lastException = e;
                reader.reset();
            }

            try {
                Result res = new QRCodeMultiReader().decode(new BinaryBitmap(new HybridBinarizer(source)), standardHints);
                if (res != null && res.getText() != null) return res.getText();
            } catch (Exception e) {
                lastException = e;
            }

            throw lastException != null ? lastException : new IllegalStateException("QR code not found");
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not decode QR code: " + e.getMessage(), e);
        }
    }
}
