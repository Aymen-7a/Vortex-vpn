package com.github.vortexvpn.service.sharing;

import android.graphics.Bitmap;
import android.graphics.Color;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharelink.BadShareLinkException;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.tunnel.OvpnParser;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

/**
 * Central Universal Share Engine for Vortex VPN.
 * Coordinates lossless encoding/decoding across:
 * 1. Standard protocol links (vless://, vmess://, trojan://, ss://) when 100% lossless
 * 2. Vortex universal URLs (vortexvpn://import/v1/<encoded-data>)
 * 3. QR Codes (encode & decode with automatic size enforcement)
 * 4. Standalone .ovpn files (when OpenVPN config has no extra Vortex tunnel options)
 * 5. Vortex ".vtx" archives and legacy ".zip" backups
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

    /**
     * Generates the optimal lossless share link for a single Proxy:
     * - Uses standard URI (vless://, vmess://, trojan://, ss://) ONLY when 100% of active and disabled fields are preserved
     *   and includeCredentials is true.
     * - Automatically switches to "vortexvpn://import/v1/<encoded-data>" whenever any Vortex option, SSH, OpenVPN,
     *   disabled draft field, Mux, or credential stripping is present.
     */
    public static SmartShareLinkResult exportSmartLink(Proxy proxy, boolean includeCredentials) throws ShareException {
        if (proxy == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Proxy is null");
        }

        if (includeCredentials && ShareFormatDetector.canExportAsStandardUri(proxy)) {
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
        VortexLinkCodec.EncodedLinkResult encoded = VortexLinkCodec.encodeWithStats(payload);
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
     * Always exports a Proxy using the Vortex universal URL scheme: vortexvpn://import/v1/<encoded-data>.
     */
    public static VortexLinkCodec.EncodedLinkResult exportVortexLink(Proxy proxy, boolean includeCredentials) throws ShareException {
        SharePayload payload = SharePayload.fromSingleProxy(proxy, includeCredentials);
        return VortexLinkCodec.encodeWithStats(payload);
    }

    /**
     * Exports multiple proxies into a single vortexvpn://import/v1/<encoded-data> link.
     */
    public static VortexLinkCodec.EncodedLinkResult exportVortexCollectionLink(List<Proxy> proxies, boolean includeCredentials) throws ShareException {
        SharePayload payload = SharePayload.fromProxies(proxies, includeCredentials, SharePayload.KIND_COLLECTION);
        return VortexLinkCodec.encodeWithStats(payload);
    }

    /**
     * Exports a standalone .ovpn text from an OpenVPN Proxy.
     */
    public static String exportOvpnFileContent(Proxy proxy, boolean includeCredentials) throws ShareException {
        if (proxy == null || !"openvpn".equalsIgnoreCase(proxy.protocol) || proxy.config == null) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_FORMAT, "Profile is not an OpenVPN configuration");
        }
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
            return SharePayload.sanitizeOvpnExternalPaths(rawOvpn, includeCredentials);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to export .ovpn content: " + e.getMessage(), e);
        }
    }

    /**
     * Exports one or more profiles to a ".vtx" byte array.
     */
    public static byte[] exportVtxBytes(List<Proxy> proxies, boolean includeCredentials) throws ShareException {
        String kind = (proxies != null && proxies.size() == 1) ? SharePayload.KIND_PROFILE : SharePayload.KIND_COLLECTION;
        SharePayload payload = SharePayload.fromProxies(proxies, includeCredentials, kind);
        return VortexFileCodec.encodeToBytes(payload);
    }

    /**
     * Parses any supported URL or raw text (vortexvpn://, vless://, vmess://, trojan://, ss://, darktunnel://,
     * multi-line share links, or raw .ovpn config) into a validated {@link SharePayload}.
     */
    public static SharePayload parseAnyText(String inputText) throws ShareException {
        if (inputText == null || inputText.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Input text is empty");
        }
        String trimmed = inputText.trim();
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(trimmed);

        switch (format) {
            case VORTEX_URL:
                return VortexLinkCodec.decode(trimmed);

            case OVPN_RAW: {
                OvpnParser.ParsedOvpn parsed = OvpnParser.parse(trimmed);
                Outbound<OpenVpnSettings> ovpnOutbound = new Outbound<>();
                ovpnOutbound.protocol = "openvpn";
                ovpnOutbound.settings = new OpenVpnSettings();
                OvpnParser.applyToSettings(parsed, ovpnOutbound.settings);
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
                String[] lines = trimmed.split("\\r?\\n");
                List<Proxy> proxies = new ArrayList<>();
                for (String line : lines) {
                    String l = line.trim();
                    if (l.isEmpty()) continue;
                    if (l.toLowerCase(Locale.ROOT).startsWith("vortexvpn://")) {
                        SharePayload subPayload = VortexLinkCodec.decode(l);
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
                return SharePayload.fromProxies(proxies, true, SharePayload.KIND_COLLECTION);
            }

            case STANDARD_VLESS:
            case STANDARD_VMESS:
            case STANDARD_TROJAN:
            case STANDARD_SHADOWSOCKS:
            case DARKTUNNEL_URL: {
                try {
                    Proxy proxy = ShareLinkRegistry.parse(trimmed);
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
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(inputText);
        SharePayload payload = parseAnyText(inputText);
        return ImportManager.buildPreview(payload, format, existingProxies);
    }

    public static ImportPreview inspectTextAgainstDatabase(String inputText) throws ShareException {
        ShareFormatDetector.FormatType format = ShareFormatDetector.detectTextFormat(inputText);
        SharePayload payload = parseAnyText(inputText);
        return ImportManager.buildPreviewFromDatabase(payload, format);
    }

    /**
     * Inspects a ".vtx" or legacy ".zip" archive stream and builds an {@link ImportPreview}
     * without modifying existing user configurations.
     */
    public static ImportPreview inspectArchiveStream(InputStream inputStream, List<Proxy> existingProxies) throws ShareException {
        SharePayload payload = VortexFileCodec.decodeFromStream(inputStream);
        return ImportManager.buildPreview(payload, ShareFormatDetector.FormatType.VORTEX_FILE_VTX, existingProxies);
    }

    public static ImportPreview inspectArchiveStreamAgainstDatabase(InputStream inputStream) throws ShareException {
        SharePayload payload = VortexFileCodec.decodeFromStream(inputStream);
        return ImportManager.buildPreviewFromDatabase(payload, ShareFormatDetector.FormatType.VORTEX_FILE_VTX);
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
            QRCodeWriter writer = new QRCodeWriter();
            BitMatrix matrix = writer.encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx);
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
            BinaryBitmap binaryBitmap = new BinaryBitmap(new HybridBinarizer(source));
            Result result = new com.google.zxing.qrcode.QRCodeReader().decode(binaryBitmap);
            return result.getText();
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not decode QR code: " + e.getMessage(), e);
        }
    }
}
