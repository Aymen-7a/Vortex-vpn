package com.github.vortexvpn.service.sharing;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.List;
import java.util.Locale;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.service.sharelink.ShadowsocksShareLinkParser;
import com.github.vortexvpn.service.sharelink.TrojanShareLinkParser;
import com.github.vortexvpn.service.sharelink.VLessShareLinkParser;
import com.github.vortexvpn.service.sharelink.VMessShareLinkParser;
import com.github.vortexvpn.service.sharelink.WireguardConfigParser;
import com.github.vortexvpn.service.sharelink.WireguardShareLinkParser;
import com.github.vortexvpn.tunnel.OvpnParser;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;

/**
 * Automatically detects the share/import format of URLs, raw texts, or archive streams,
 * and determines whether a Proxy can be represented 100% losslessly by a standard URI or .ovpn file.
 */
public class ShareFormatDetector {

    public enum FormatType {
        VORTEX_URL,
        STANDARD_VLESS,
        STANDARD_VMESS,
        STANDARD_TROJAN,
        STANDARD_SHADOWSOCKS,
        STANDARD_WIREGUARD,
        STANDARD_HYSTERIA2,
        WIREGUARD_CONFIG,
        DARKTUNNEL_URL,
        OVPN_RAW,
        VORTEX_FILE_VTX,
        LEGACY_BACKUP_ZIP,
        MULTI_LINE_LINKS,
        UNKNOWN
    }

    private static final VLessShareLinkParser vlessParser = new VLessShareLinkParser();
    private static final VMessShareLinkParser vmessParser = new VMessShareLinkParser();
    private static final TrojanShareLinkParser trojanParser = new TrojanShareLinkParser();
    private static final ShadowsocksShareLinkParser ssParser = new ShadowsocksShareLinkParser();
    private static final WireguardShareLinkParser wgParser = new WireguardShareLinkParser();

    public static FormatType detectTextFormat(String rawText) {
        if (rawText == null) return FormatType.UNKNOWN;
        String trimmed = rawText.trim();
        if (trimmed.isEmpty()) return FormatType.UNKNOWN;

        if (WireguardConfigParser.looksLikeConfig(trimmed)) return FormatType.WIREGUARD_CONFIG;
        if (OvpnParser.looksLikeOvpnConfig(trimmed)) {
            return FormatType.OVPN_RAW;
        }

        List<String> extracted = ShareLinkRegistry.extractShareUrisFromText(trimmed);
        if (extracted.size() > 1) {
            return FormatType.MULTI_LINE_LINKS;
        }
        if (extracted.size() == 1) {
            return detectSingleUriScheme(extracted.get(0));
        }

        return detectSingleUriScheme(trimmed);
    }

    public static FormatType detectSingleUriScheme(String uri) {
        if (uri == null) return FormatType.UNKNOWN;
        String sanitized = ShareLinkRegistry.sanitizeShareUri(uri);
        String lower = sanitized.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vortexvpn://")) {
            return FormatType.VORTEX_URL;
        } else if (lower.startsWith("vless://")) {
            return FormatType.STANDARD_VLESS;
        } else if (lower.startsWith("vmess://")) {
            return FormatType.STANDARD_VMESS;
        } else if (lower.startsWith("trojan://")) {
            return FormatType.STANDARD_TROJAN;
        } else if (lower.startsWith("ss://")) {
            return FormatType.STANDARD_SHADOWSOCKS;
        } else if (lower.startsWith("wireguard://") || lower.startsWith("wg://")) {
            return FormatType.STANDARD_WIREGUARD;
        } else if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) {
            return FormatType.STANDARD_HYSTERIA2;
        } else if (lower.startsWith("darktunnel://")) {
            return FormatType.DARKTUNNEL_URL;
        }
        return FormatType.UNKNOWN;
    }

    /**
     * Checks whether the given Proxy can be exported as a standard URI (vless://, vmess://, trojan://, ss://, wireguard://)
     * with ZERO loss of any active or disabled connection-affecting field.
     */
    public static boolean canExportAsStandardUri(Proxy proxy) {
        if (proxy == null || proxy.protocol == null || proxy.config == null) {
            return false;
        }
        // Standard protocol links have no lossless field for creator instructions.
        if (proxy.note != null && !proxy.note.trim().isEmpty()) return false;
        String proto = proxy.protocol.trim().toLowerCase(Locale.ROOT);
        if (!"vless".equals(proto)
                && !"vmess".equals(proto)
                && !"trojan".equals(proto)
                && !"shadowsocks".equals(proto)
                && !"wireguard".equals(proto)) {
            return false;
        }

        try {
            JsonElement parsed = JsonParser.parseString(proxy.config);
            if (!parsed.isJsonObject()) return false;
            JsonObject root = parsed.getAsJsonObject();

            // 1. Check Mux: standard URI formats do not carry mux settings
            if (root.has("mux") && root.get("mux").isJsonObject()) {
                JsonObject mux = root.getAsJsonObject("mux");
                if (mux.has("enabled") && !mux.get("enabled").isJsonNull() && mux.get("enabled").getAsBoolean()) {
                    return false;
                }
            }

            // 2. Check VortexTunnelSettings (including disabled draft fields!)
            if (root.has("vortexTunnel") && root.get("vortexTunnel").isJsonObject()) {
                VortexTunnelSettings vt = new Gson().fromJson(root.get("vortexTunnel"), VortexTunnelSettings.class);
                if (vt != null) {
                    vt.normalizeAndMigrate();
                    if (vt.usePayload || vt.useProxy || vt.useTls || vt.mux || vt.fragmentEnabled || vt.payloadFragmentation) {
                        return false;
                    }
                    if (!VortexTunnelSettings.PAYLOAD_MODE_LEGACY.equals(vt.payloadMode)
                            || !vt.customPayload.isEmpty() || !vt.remoteProxy.isEmpty()) {
                        return false;
                    }
                    if (!"Default".equalsIgnoreCase(vt.tlsVersion)) {
                        return false;
                    }
                    if (!"tlshello".equalsIgnoreCase(vt.fragmentPackets)
                            || !"100-200".equalsIgnoreCase(vt.fragmentLength)
                            || !"10-20".equalsIgnoreCase(vt.fragmentInterval)) {
                        return false;
                    }
                    // If streamSettings has security != tls, a saved vt.sni or vt.allowInsecure=false would be lost in standard URI
                    String sec = "none";
                    if (root.has("streamSettings") && root.get("streamSettings").isJsonObject()) {
                        JsonObject ss = root.getAsJsonObject("streamSettings");
                        if (ss.has("security") && !ss.get("security").isJsonNull()) {
                            sec = ss.get("security").getAsString();
                        }
                    }
                    if (!"tls".equalsIgnoreCase(sec)) {
                        if (!vt.sni.isEmpty() || (!vt.allowInsecure && !"trojan".equals(proto))) {
                            return false;
                        }
                    }
                }
            }

            // 3. Perform actual round-trip verification to guarantee zero field loss
            String candidateUri = marshalStandardOnly(proxy);
            Proxy roundTripped = parseStandardOnly(candidateUri);
            return ShareValidator.areProxiesEquivalent(proxy, roundTripped);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Checks whether an OpenVPN proxy can be exported as a standalone standard .ovpn file
     * without losing any Vortex tunnel options or custom fields.
     */
    public static boolean canExportAsStandardOvpn(Proxy proxy) {
        if (proxy == null || !"openvpn".equalsIgnoreCase(proxy.protocol) || proxy.config == null) {
            return false;
        }
        try {
            JsonObject root = JsonParser.parseString(proxy.config).getAsJsonObject();
            if (!root.has("settings") || !root.get("settings").isJsonObject()) {
                return false;
            }
            JsonObject settings = root.getAsJsonObject("settings");
            String ovpnConfig = settings.has("ovpnConfig") && !settings.get("ovpnConfig").isJsonNull()
                    ? settings.get("ovpnConfig").getAsString() : "";
            if (ovpnConfig.trim().isEmpty()) {
                return false;
            }
            boolean customOptionsEnabled = settings.has("customOptionsEnabled")
                    && !settings.get("customOptionsEnabled").isJsonNull()
                    && settings.get("customOptionsEnabled").getAsBoolean();
            String customOptions = settings.has("customOptions") && !settings.get("customOptions").isJsonNull()
                    ? settings.get("customOptions").getAsString() : "";
            if (customOptionsEnabled || !customOptions.trim().isEmpty()) {
                return false;
            }
            if (root.has("vortexTunnel") && root.get("vortexTunnel").isJsonObject()) {
                VortexTunnelSettings vt = new Gson().fromJson(root.get("vortexTunnel"), VortexTunnelSettings.class);
                if (ShareValidator.hasAnyNonDefaultVortexTunnelField(vt)) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static String marshalStandardOnly(Proxy proxy) throws Exception {
        String proto = proxy.protocol != null ? proxy.protocol.trim().toLowerCase(Locale.ROOT) : "";
        switch (proto) {
            case "vless":
                return vlessParser.marshal(proxy);
            case "vmess":
                return vmessParser.marshal(proxy);
            case "trojan":
                return trojanParser.marshal(proxy);
            case "shadowsocks":
                return ssParser.marshal(proxy);
            case "wireguard":
                return wgParser.marshal(proxy);
            default:
                throw new IllegalArgumentException("Protocol does not have a standard URI format: " + proto);
        }
    }

    public static Proxy parseStandardOnly(String uri) throws Exception {
        String sanitized = ShareLinkRegistry.sanitizeShareUri(uri);
        String lower = sanitized.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vless://")) return vlessParser.parse(sanitized);
        if (lower.startsWith("vmess://")) return ShareLinkRegistry.parse(sanitized);
        if (lower.startsWith("trojan://")) return trojanParser.parse(sanitized);
        if (lower.startsWith("ss://")) return ssParser.parse(sanitized);
        if (lower.startsWith("wireguard://") || lower.startsWith("wg://")) return wgParser.parse(sanitized);
        if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) return ShareLinkRegistry.parse(sanitized);
        throw new IllegalArgumentException("Not a standard protocol URI");
    }
}
