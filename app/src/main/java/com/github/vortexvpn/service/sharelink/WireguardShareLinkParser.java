package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.WireguardPeer;
import com.github.vortexvpn.xrayconfig.WireguardSettings;

/**
 * Parses and marshals WireGuard share links (wireguard:// and wg://):
 * wireguard://<privateKey>@<host>:<port>?address=10.20.0.9%2F32&publickey=<pubKey>&privatekey=<privKey>&mtu=1420#Label
 */
public class WireguardShareLinkParser extends BaseVMessVLessParser {

    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        try {
            String normalizedUri = ShareLinkRegistry.sanitizeShareUri(uri);
            if (normalizedUri.regionMatches(true, 0, "wg://", 0, 5)) {
                normalizedUri = "wireguard://" + normalizedUri.substring(5);
            }
            // Several clients put an unescaped standard Base64 key in the authority.
            int keyStart = "wireguard://".length();
            int keyEnd = normalizedUri.indexOf('@', keyStart);
            if (keyEnd > keyStart && normalizedUri.substring(keyStart, keyEnd).matches("[A-Za-z0-9+/=_-]+")) {
                normalizedUri = normalizedUri.substring(0, keyStart)
                        + normalizedUri.substring(keyStart, keyEnd).replace("/", "%2F") + normalizedUri.substring(keyEnd);
            }
            URI parsed = new URI(normalizedUri);

            String hostname = parsed.getHost();
            int port = parsed.getPort() > 0 ? parsed.getPort() : 51820;
            if (hostname == null || hostname.isEmpty()) {
                throw new BadShareLinkException("Missing WireGuard endpoint host");
            }

            if (parsed.getPort() == 0 || parsed.getPort() > 65535 || parsed.getRawAuthority().endsWith(":")) {
                throw new BadShareLinkException("Invalid WireGuard endpoint port");
            }
            Map<String, String> query = splitQueryCaseInsensitive(parsed.getRawQuery());

            String rawUserInfo = parsed.getRawUserInfo();
            String userInfoKey = (rawUserInfo != null && !rawUserInfo.isEmpty())
                    ? URLDecoder.decode(rawUserInfo.replace("+", "%2B"), "UTF-8")
                    : "";

            String privateKey = firstNonEmpty(
                    query.get("privatekey"),
                    query.get("private_key"),
                    query.get("secretkey"),
                    userInfoKey
            );
            String publicKey = firstNonEmpty(
                    query.get("publickey"),
                    query.get("public_key"),
                    query.get("peerpublickey")
            );
            if (privateKey.isEmpty() || publicKey.isEmpty()) {
                throw new BadShareLinkException("WireGuard share link requires both privateKey and publicKey");
            }

            privateKey = validatedKey(privateKey);
            publicKey = validatedKey(publicKey);

            String preSharedKey = firstNonEmpty(
                    query.get("presharedkey"),
                    query.get("pre_shared_key"),
                    query.get("psk")
            );
            if (!preSharedKey.isEmpty()) {
                preSharedKey = validatedKey(preSharedKey);
            }

            Outbound<WireguardSettings> outbound = new Outbound<>();
            outbound.protocol = "wireguard";
            outbound.settings = new WireguardSettings();
            outbound.settings.secretKey = privateKey;

            String addressParam = firstNonEmpty(query.get("address"), query.get("ip"), "10.0.0.2/32");
            for (String addr : addressParam.split(",")) {
                String trimmed = addr.trim();
                if (!trimmed.isEmpty()) {
                    if (!trimmed.contains("/")) {
                        trimmed += trimmed.contains(":") ? "/128" : "/32";
                    }
                    outbound.settings.address.add(trimmed);
                }
            }
            if (outbound.settings.address.isEmpty()) {
                outbound.settings.address.add("10.0.0.2/32");
            }

            if (query.containsKey("mtu")) {
                outbound.settings.mtu = parseInteger(query.get("mtu"), 576, 65535, "MTU");
            }
            if (query.containsKey("reserved")) {
                String[] bytes = query.get("reserved").split(",", -1);
                if (bytes.length != 3) throw new BadShareLinkException("WireGuard reserved requires three bytes");
                for (int i = 0; i < bytes.length; i++) {
                    outbound.settings.reserved[i] = parseInteger(bytes[i], 0, 255, "reserved byte");
                }
            }

            WireguardPeer peer = new WireguardPeer();
            peer.endpoint = quoteHost(hostname) + ":" + port;
            peer.publicKey = publicKey;
            peer.preSharedKey = preSharedKey.isEmpty() ? null : preSharedKey;

            String allowedIpsParam = firstNonEmpty(query.get("allowedips"), query.get("allowed_ips"), "0.0.0.0/0,::/0");
            String[] allowedParts = allowedIpsParam.split(",");
            java.util.List<String> cleanAllowed = new java.util.ArrayList<>();
            for (String ip : allowedParts) {
                if (!ip.trim().isEmpty()) {
                    cleanAllowed.add(ip.trim());
                }
            }
            peer.allowedIPs = cleanAllowed.isEmpty()
                    ? new String[]{"0.0.0.0/0", "::/0"}
                    : cleanAllowed.toArray(new String[0]);

            String keepAliveParam = firstNonEmpty(query.get("keepalive"), query.get("persistentkeepalive"));
            peer.keepAlive = keepAliveParam.isEmpty() ? WireguardPeer.DEFAULT_KEEP_ALIVE_SECONDS
                    : parseInteger(keepAliveParam, 0, 65535, "keepalive");

            outbound.settings.peers.add(peer);

            String rawFragment = parsed.getRawFragment();
            String label = (rawFragment != null && !rawFragment.isEmpty())
                    ? URLDecoder.decode(rawFragment.replace("+", "%2B"), "UTF-8")
                    : "WireGuard";

            Proxy proxy = new Proxy();
            proxy.protocol = "wireguard";
            proxy.label = label;
            proxy.config = new GsonBuilder().setPrettyPrinting().create().toJson(outbound);
            return proxy;
        } catch (BadShareLinkException e) {
            throw e;
        } catch (Exception e) {
            throw new BadShareLinkException("Malformed WireGuard share link");
        }
    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<WireguardSettings> outbound = new Gson().fromJson(
                proxy.config, new TypeToken<Outbound<WireguardSettings>>() {}.getType());
        if (outbound == null || outbound.settings == null || outbound.settings.peers == null || outbound.settings.peers.isEmpty()) {
            throw new MarshalProxyException("WireGuard outbound is missing peer configuration");
        }
        WireguardSettings ws = outbound.settings;
        WireguardPeer peer = ws.peers.get(0);
        String endpoint = nullable(peer.endpoint, "");
        if (endpoint.isEmpty()) {
            throw new MarshalProxyException("WireGuard peer endpoint is empty");
        }

        Map<String, String> queries = new LinkedHashMap<>();
        if (ws.address != null && !ws.address.isEmpty()) {
            queries.put("address", String.join(",", ws.address));
        }
        queries.put("publickey", nullable(peer.publicKey, ""));
        if (peer.preSharedKey != null && !peer.preSharedKey.isEmpty()) {
            queries.put("presharedkey", peer.preSharedKey);
        }
        if (peer.allowedIPs != null && peer.allowedIPs.length > 0) {
            queries.put("allowedips", String.join(",", peer.allowedIPs));
        }
        queries.put("keepalive", String.valueOf(peer.keepAlive));
        if (ws.reserved != null && ws.reserved.length == 3
                && (ws.reserved[0] != 0 || ws.reserved[1] != 0 || ws.reserved[2] != 0)) {
            queries.put("reserved", ws.reserved[0] + "," + ws.reserved[1] + "," + ws.reserved[2]);
        }
        if (ws.mtu > 0) {
            queries.put("mtu", String.valueOf(ws.mtu));
        }

        return "wireguard://"
                + quote(nullable(ws.secretKey, ""))
                + "@" + endpoint
                + queryFromMap(queries)
                + "#" + quote(nullable(proxy.label, "WireGuard"));
    }

    /**
     * Converts URL-safe or unpadded 32-byte Base64 WireGuard keys into canonical 44-char standard Base64
     * so both com.wireguard.crypto.Key and Xray's ParseWireGuardKey accept them without error.
     */
    public static String normalizeWireguardKey(String rawKey) {
        if (rawKey == null) return "";
        String cleaned = rawKey.trim().replace('-', '+').replace('_', '/');
        int rem = cleaned.length() % 4;
        if (rem == 2) cleaned += "==";
        else if (rem == 3) cleaned += "=";
        try {
            byte[] decoded = Base64.getDecoder().decode(cleaned.getBytes(StandardCharsets.US_ASCII));
            if (decoded.length == 32) {
                return Base64.getEncoder().encodeToString(decoded);
            }
        } catch (Exception ignored) {
        }
        return cleaned;
    }

    private static int parseInteger(String input, int min, int max, String field) throws BadShareLinkException {
        try {
            int value = Integer.parseInt(input.trim());
            if (value >= min && value <= max) return value;
        } catch (NumberFormatException ignored) {
        }
        throw new BadShareLinkException("Invalid WireGuard " + field);
    }

    private static String validatedKey(String value) throws BadShareLinkException {
        String normalized = normalizeWireguardKey(value);
        try {
            return com.wireguard.crypto.Key.fromBase64(normalized).toBase64();
        } catch (com.wireguard.crypto.KeyFormatException e) {
            throw new BadShareLinkException("Invalid WireGuard key");
        }
    }

    private static Map<String, String> splitQueryCaseInsensitive(String query) throws java.io.UnsupportedEncodingException {
        Map<String, String> raw = splitQuery(query);
        Map<String, String> lowerMap = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : raw.entrySet()) {
            if (entry.getKey() != null) {
                lowerMap.put(entry.getKey().toLowerCase(java.util.Locale.ROOT), entry.getValue());
            }
        }
        return lowerMap;
    }

    private static String firstNonEmpty(String... values) {
        if (values == null) return "";
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return "";
    }
}
