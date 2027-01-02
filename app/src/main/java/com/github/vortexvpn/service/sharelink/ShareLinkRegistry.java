package com.github.vortexvpn.service.sharelink;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.VortexLinkCodec;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.ShareException;

public class ShareLinkRegistry {

    private static final LegacyVmessShareLinkParser legacyVmess = new LegacyVmessShareLinkParser();
    private static final VMessShareLinkParser vmess = new VMessShareLinkParser();
    private static final VLessShareLinkParser vless = new VLessShareLinkParser();
    private static final TrojanShareLinkParser trojan = new TrojanShareLinkParser();
    private static final ShadowsocksShareLinkParser shadowsocks = new ShadowsocksShareLinkParser();
    private static final WireguardShareLinkParser wireguard = new WireguardShareLinkParser();
    private static final DarkTunnelShareLinkParser darktunnel = new DarkTunnelShareLinkParser();

    private static final Pattern SCHEME_FINDER = Pattern.compile(
            "(?i)(vortexvpn|darktunnel|vless|vmess|trojan|ss|hysteria2|hy2|wireguard|wg)://"
    );

    private static final Pattern ENCRYPTED_PART = Pattern.compile("[A-Za-z0-9_-]+");

    private static final Pattern TRAILING_COPY_SUFFIX = Pattern.compile(
            "(?i)(?:\\s*(?:\\uD83D\\uDC46|\\u261D)[\\uFE00-\\uFE0F\\uD83C\\uDFFB-\\uD83C\\uDFFF]*\\s*(?:config\\s+to\\s+copy|copy\\s+config|copy)?|\\s+config\\s+to\\s+copy)\\s*$"
    );

    /**
     * Cleans a share URI line by:
     * 1. Stripping leading decorative labels before a valid share scheme on the same line
     * 2. Stripping trailing copy-button artifacts (e.g. "👆 Config to copy")
     * 3. Percent-encoding spaces, pipes, and non-ASCII characters (emojis/Arabic in #fragment)
     *    so java.net.URI never fails with URISyntaxException.
     */
    public static String sanitizeShareUri(String rawInput) {
        if (rawInput == null) return "";
        String s = rawInput.trim();
        if (s.isEmpty()) return "";

        // Strip trailing copy-button text such as "👆 Config to copy"
        s = TRAILING_COPY_SUFFIX.matcher(s).replaceFirst("").trim();

        // If line has a leading label before the scheme (e.g. "🔒 WS TLS Link : vless://..."), extract from scheme
        Matcher m = SCHEME_FINDER.matcher(s);
        if (m.find() && m.start() > 0) {
            s = s.substring(m.start()).trim();
        }

        String lower = s.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vmess://") && !s.substring(8).contains("@")) {
            // Legacy Base64 vmess:// link (may have optional #fragment)
            int hashIdx = s.indexOf('#');
            if (hashIdx > 0) {
                String prefix = s.substring(0, hashIdx).replaceAll("\\s+", "");
                String frag = percentEncodeIllegalUriChars(s.substring(hashIdx + 1));
                return prefix + "#" + frag;
            }
            return s.replaceAll("\\s+", "");
        }

        return percentEncodeIllegalUriChars(s);
    }

    /**
     * Extracts all valid share link lines from a potentially multi-line text block containing
     * decorative section headers (e.g. "━━━━ VLESS ━━━━"), labels ("🔒 WS TLS Link :"),
     * or non-share web URLs ("https://.../vless.txt").
     */
    public static List<String> extractShareUrisFromText(String rawText) {
        List<String> result = new ArrayList<>();
        if (rawText == null || rawText.trim().isEmpty()) {
            return result;
        }
        StringBuilder pending = null;
        for (String line : rawText.split("[\\r\\n]+")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            // Pasted message chunks may wrap an encrypted Base64URL body across lines.
            // Keep one byte past the limit so oversized input fails instead of being truncated.
            if (pending != null) {
                if (ENCRYPTED_PART.matcher(trimmed).matches()) {
                    int remaining = VortexLinkCodec.MAX_IMPORT_URL_LENGTH + 1 - pending.length();
                    if (remaining > 0) pending.append(trimmed, 0, Math.min(remaining, trimmed.length()));
                    continue;
                }
                result.add(pending.toString());
                pending = null;
            }
            Matcher m = SCHEME_FINDER.matcher(trimmed);
            if (m.find()) {
                String candidate = sanitizeShareUri(trimmed.substring(m.start()));
                if (VortexLinkCodec.isEncryptedLink(candidate) && candidate.indexOf('#') == -1) {
                    pending = new StringBuilder(candidate);
                } else if (isSupportedShareScheme(candidate)) {
                    result.add(candidate);
                }
            }
        }
        if (pending != null) result.add(pending.toString());
        return result;
    }

    public static boolean isSupportedShareScheme(String uri) {
        if (uri == null || uri.isEmpty()) return false;
        String lower = uri.trim().toLowerCase(Locale.ROOT);
        return lower.startsWith("vortexvpn://")
                || lower.startsWith("darktunnel://")
                || lower.startsWith("vless://")
                || lower.startsWith("vmess://")
                || lower.startsWith("trojan://")
                || lower.startsWith("ss://")
                || lower.startsWith("hysteria2://")
                || lower.startsWith("hy2://")
                || lower.startsWith("wireguard://")
                || lower.startsWith("wg://");
    }

    private static String percentEncodeIllegalUriChars(String input) {
        if (input == null || input.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(input.length() + 16);
        int i = 0;
        int len = input.length();
        while (i < len) {
            int cp = input.codePointAt(i);
            int charCount = Character.charCount(cp);
            if (cp <= 0x20 || cp >= 0x7F
                    || cp == '|' || cp == '{' || cp == '}' || cp == '"'
                    || cp == '<' || cp == '>' || cp == '\\' || cp == '^' || cp == '`') {
                byte[] utf8 = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
                for (byte b : utf8) {
                    sb.append(String.format(Locale.ROOT, "%%%02X", b & 0xFF));
                }
            } else {
                sb.appendCodePoint(cp);
            }
            i += charCount;
        }
        return sb.toString();
    }

    /**
     * Parse a share link URI into a Proxy.
     *
     * @param uri the full share link (e.g. "vortexvpn://...", "darktunnel://...", "vless://uuid@host:port?params#label", "trojan://...", "wireguard://...")
     * @return the parsed Proxy
     * @throws BadShareLinkException if parsing fails
     */
    public static Proxy parse(String uri) throws BadShareLinkException {
        if (uri == null || uri.trim().isEmpty()) {
            throw new BadShareLinkException("Empty share link");
        }
        uri = sanitizeShareUri(uri);
        if (uri.isEmpty()) {
            throw new BadShareLinkException("Empty share link");
        }

        String lower = uri.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vortexvpn://")) {
            try {
                SharePayload payload =
                        com.github.vortexvpn.service.sharing.VortexLinkCodec.decode(uri);
                if (payload.profiles.isEmpty()) {
                    throw new BadShareLinkException("Empty vortexvpn:// payload");
                }
                Proxy proxy = SharePayload.entryToProxy(payload.profiles.get(0));
                payload.protectImportedProxy(null, proxy);
                return proxy;
            } catch (ShareException e) {
                throw new BadShareLinkException(e.getMessage(), e);
            }
        } else if (lower.startsWith("darktunnel://")) {
            return darktunnel.parse(uri);
        } else if (lower.startsWith("vmess://")) {
            String afterScheme = uri.substring(8);
            int hashIdx = afterScheme.indexOf('#');
            String mainPart = hashIdx >= 0 ? afterScheme.substring(0, hashIdx) : afterScheme;
            if (mainPart.contains("@") && mainPart.contains(":")) {
                return vmess.parse(uri);
            } else {
                return legacyVmess.parse(uri);
            }
        } else if (lower.startsWith("vless://")) {
            return vless.parse(uri);
        } else if (lower.startsWith("trojan://")) {
            return trojan.parse(uri);
        } else if (lower.startsWith("ss://")) {
            return shadowsocks.parse(uri);
        } else if (lower.startsWith("wireguard://") || lower.startsWith("wg://")) {
            return wireguard.parse(uri);
        } else if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) {
            return Hysteria2ShareLinkParser.parse(uri);
        }

        try {
            URI parsed = new URI(uri);
            String scheme = Objects.requireNonNullElse(parsed.getScheme(), "null");
            throw new BadShareLinkException("scheme " + scheme + " is not supported");
        } catch (URISyntaxException e) {
            throw new BadShareLinkException("Malformatted URI", e);
        }
    }

    /**
     * Marshal a Proxy into a lossless share link string.
     * Uses standard protocol URI when 100% lossless, or vortexvpn://import/v1/... otherwise.
     *
     * @param proxy the proxy to marshal
     * @return the share link string
     * @throws MarshalProxyException if the proxy cannot be marshaled
     */
    public static String marshal(Proxy proxy) throws MarshalProxyException {
        try {
            return ShareEngine.marshalBestLink(proxy, true);
        } catch (ShareException e) {
            throw new MarshalProxyException(e.getMessage());
        }
    }
}
