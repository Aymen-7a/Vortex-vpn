package com.github.vortexvpn.service.sharing;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;

/**
 * Validates SharePayload schemas, SHA-256 digests, and performs lossless semantic
 * equivalence checks between original and imported Proxy configurations.
 */
public class ShareValidator {

    private static final Set<String> SUPPORTED_PROTOCOLS = Set.of(
            "vless", "vmess", "trojan", "shadowsocks", "ssh", "openvpn",
            "wireguard", "hysteria", "http", "socks", "proxy-chain", "proxy-group",
            "xray-json", "freedom", "blackhole", "dns"
    );

    public static void validatePayload(SharePayload payload) throws ShareException {
        if (payload == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Share payload is null");
        }
        if (payload.schemaVersion != SharePayload.CURRENT_SCHEMA_VERSION) {
            throw new ShareException(
                    ShareException.Code.UNSUPPORTED_VERSION,
                    "Unsupported schema version: " + payload.schemaVersion + " (expected " + SharePayload.CURRENT_SCHEMA_VERSION + ")"
            );
        }
        if (payload.profiles == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Profiles list is missing");
        }
        if (payload.profiles.isEmpty()
                && (payload.subscriptions == null || payload.subscriptions.isEmpty())
                && (payload.rulesJson == null || payload.rulesJson.isEmpty())
                && (payload.dnsJson == null || payload.dnsJson.isEmpty())) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Share payload contains no profiles or settings");
        }
        if (payload.profiles.size() > VortexFileCodec.MAX_PROFILES_COUNT) {
            throw new ShareException(
                    ShareException.Code.SIZE_LIMIT_EXCEEDED,
                    "Too many profiles in payload: " + payload.profiles.size()
            );
        }

        for (int i = 0; i < payload.profiles.size(); i++) {
            validateProfileEntry(payload.profiles.get(i), i);
        }

        if (payload.checksumSha256 != null && !payload.checksumSha256.isEmpty()) {
            String expected = computeProfilesChecksum(payload.profiles);
            if (!expected.equalsIgnoreCase(payload.checksumSha256.trim())) {
                throw new ShareException(
                        ShareException.Code.CHECKSUM_MISMATCH,
                        "Payload integrity check failed (SHA-256 mismatch)"
                );
            }
        }

        if (payload.rulesJson != null && !payload.rulesJson.trim().isEmpty()) {
            validateRulesJson(payload.rulesJson);
        }
        if (payload.dnsJson != null && !payload.dnsJson.trim().isEmpty()) {
            validateDnsJson(payload.dnsJson);
        }
    }

    public static void validateProfileEntry(SharePayload.ProfileEntry entry, int index) throws ShareException {
        if (entry == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Profile entry #" + index + " is null");
        }
        if (entry.note != null && entry.note.length() > Proxy.MAX_NOTE_LENGTH) {
            throw new ShareException(ShareException.Code.SIZE_LIMIT_EXCEEDED, "Profile note exceeds the size limit");
        }
        if (entry.protocol == null || entry.protocol.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Profile #" + index + " is missing protocol");
        }
        String proto = entry.protocol.trim().toLowerCase(Locale.ROOT);
        if (!SUPPORTED_PROTOCOLS.contains(proto)) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Unsupported protocol: " + entry.protocol);
        }
        if (entry.outboundConfig == null || !entry.outboundConfig.isJsonObject()) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Profile #" + index + " has invalid outboundConfig");
        }
        if (LockedProfileVault.hasVaultFields(entry.outboundConfig)) {
            throw new ShareException(ShareException.Code.PROFILE_LOCKED, "Local vault records cannot be imported");
        }
        if (entry.label == null || entry.label.trim().isEmpty()) {
            entry.label = proto.toUpperCase(Locale.ROOT) + " Profile";
        }
    }

    public static void validateRulesJson(String rulesJson) throws ShareException {
        try {
            JsonElement el = JsonParser.parseString(rulesJson);
            if (!el.isJsonArray()) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "rules.json must be a JSON array");
            }
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed rules.json: " + e.getMessage(), e);
        }
    }

    public static void validateDnsJson(String dnsJson) throws ShareException {
        try {
            JsonElement el = JsonParser.parseString(dnsJson);
            if (!el.isJsonObject()) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "dns.json must be a JSON object");
            }
            JsonObject obj = el.getAsJsonObject();
            if (obj.has("servers") && !obj.get("servers").isJsonArray()) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "dns.json 'servers' must be a JSON array");
            }
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed dns.json: " + e.getMessage(), e);
        }
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    public static String computeProfilesChecksum(List<SharePayload.ProfileEntry> profiles) {
        JsonArray arr = new JsonArray();
        if (profiles != null) {
            for (SharePayload.ProfileEntry entry : profiles) {
                if (entry == null) continue;
                JsonObject item = new JsonObject();
                item.addProperty("label", entry.label != null ? entry.label : "");
                item.addProperty("protocol", entry.protocol != null ? entry.protocol.toLowerCase(Locale.ROOT) : "");
                // Preserve the digest of all existing note-free V1 links and archives.
                if (entry.note != null) item.addProperty("note", entry.note);
                item.add("outboundConfig", canonicalizeJson(entry.outboundConfig));
                arr.add(item);
            }
        }
        String canonical = new Gson().toJson(arr);
        return sha256Hex(canonical.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Checks whether two Proxy instances are semantically identical across all connection-affecting fields,
     * including disabled draft fields in vortexTunnel, streamSettings, mux, protocol, and label.
     * Ignores only Room primary key `id`, transient `ping`, and JSON key ordering/whitespace.
     */
    public static boolean areProxiesEquivalent(Proxy a, Proxy b) {
        if (a == b) return true;
        if (a == null || b == null) return false;
        String labelA = a.label != null ? a.label.trim() : "";
        String labelB = b.label != null ? b.label.trim() : "";
        if (!labelA.equals(labelB)) return false;
        if (!java.util.Objects.equals(a.note, b.note)) return false;

        String protoA = a.protocol != null ? a.protocol.trim().toLowerCase(Locale.ROOT) : "";
        String protoB = b.protocol != null ? b.protocol.trim().toLowerCase(Locale.ROOT) : "";
        if (!protoA.equals(protoB)) return false;

        JsonElement normA = normalizeProxyConfigForComparison(protoA, a.config);
        JsonElement normB = normalizeProxyConfigForComparison(protoB, b.config);
        return normA.equals(normB);
    }

    public static JsonElement normalizeProxyConfigForComparison(String protocol, String configJson) {
        if (configJson == null || configJson.trim().isEmpty()) {
            return new JsonObject();
        }
        try {
            JsonElement parsed = JsonParser.parseString(configJson);
            if (!parsed.isJsonObject()) {
                return canonicalizeJson(parsed);
            }
            JsonObject obj = parsed.getAsJsonObject().deepCopy();
            obj.addProperty("protocol", protocol != null ? protocol.toLowerCase(Locale.ROOT) : "");

            // Normalize streamSettings defaults vs null
            if (obj.has("streamSettings") && obj.get("streamSettings").isJsonObject()) {
                JsonObject ss = obj.getAsJsonObject("streamSettings");
                if (!ss.has("network") || ss.get("network").isJsonNull()) {
                    ss.addProperty("network", "tcp");
                }
                if (!ss.has("security") || ss.get("security").isJsonNull()) {
                    ss.addProperty("security", "none");
                }
                if (ss.has("tlsSettings") && ss.get("tlsSettings").isJsonObject()) {
                    JsonObject tls = ss.getAsJsonObject("tlsSettings");
                    boolean isInsecure = !tls.has("allowInsecure")
                            || tls.get("allowInsecure").isJsonNull()
                            || tls.get("allowInsecure").getAsBoolean();
                    tls.addProperty("allowInsecure", isInsecure);
                    if (isInsecure) {
                        if (tls.has("pinnedPeerCertSha256")
                                && !tls.get("pinnedPeerCertSha256").isJsonNull()
                                && tls.get("pinnedPeerCertSha256").getAsString().isEmpty()) {
                            tls.remove("pinnedPeerCertSha256");
                        }
                        String sni = (tls.has("serverName") && !tls.get("serverName").isJsonNull())
                                ? tls.get("serverName").getAsString() : "";
                        if (tls.has("verifyPeerCertByName")
                                && !tls.get("verifyPeerCertByName").isJsonNull()
                                && tls.get("verifyPeerCertByName").getAsString().equals(sni)) {
                            tls.remove("verifyPeerCertByName");
                        }
                    }
                }
            }

            // Normalize vortexTunnel so default/null vs explicit default object compare consistently,
            // while preserving EVERY non-default or draft field (even when disabled!).
            Gson gson = new Gson();
            VortexTunnelSettings vt = null;
            if (obj.has("vortexTunnel") && obj.get("vortexTunnel").isJsonObject()) {
                vt = gson.fromJson(obj.get("vortexTunnel"), VortexTunnelSettings.class);
            }
            if (vt != null) {
                vt.normalizeAndMigrate();
                // Sync sni from tlsSettings if vt.sni was left empty during standard link parse
                if (vt.sni.isEmpty()
                        && obj.has("streamSettings") && obj.get("streamSettings").isJsonObject()) {
                    JsonObject ss = obj.getAsJsonObject("streamSettings");
                    if (ss.has("tlsSettings") && ss.get("tlsSettings").isJsonObject()) {
                        JsonObject tls = ss.getAsJsonObject("tlsSettings");
                        if (tls.has("serverName") && !tls.get("serverName").isJsonNull()) {
                            String srvName = tls.get("serverName").getAsString();
                            if (srvName != null && !srvName.isEmpty()) {
                                vt.sni = srvName;
                            }
                        }
                        if (tls.has("allowInsecure") && !tls.get("allowInsecure").isJsonNull()) {
                            vt.allowInsecure = tls.get("allowInsecure").getAsBoolean();
                        }
                    }
                }
            } else {
                vt = new VortexTunnelSettings();
                vt.normalizeAndMigrate();
                if (obj.has("streamSettings") && obj.get("streamSettings").isJsonObject()) {
                    JsonObject ss = obj.getAsJsonObject("streamSettings");
                    if (ss.has("tlsSettings") && ss.get("tlsSettings").isJsonObject()) {
                        JsonObject tls = ss.getAsJsonObject("tlsSettings");
                        if (tls.has("serverName") && !tls.get("serverName").isJsonNull()) {
                            vt.sni = tls.get("serverName").getAsString();
                        }
                        if (tls.has("allowInsecure") && !tls.get("allowInsecure").isJsonNull()) {
                            vt.allowInsecure = tls.get("allowInsecure").getAsBoolean();
                        }
                    }
                }
            }

            if (hasAnyNonDefaultVortexTunnelField(vt)) {
                obj.add("vortexTunnel", gson.toJsonTree(vt));
            } else {
                obj.remove("vortexTunnel");
            }

            return canonicalizeJson(obj);
        } catch (Exception e) {
            return new JsonObject();
        }
    }

    /**
     * Returns true if ANY field on VortexTunnelSettings differs from a blank default instance,
     * including disabled draft fields (customPayload, remoteProxy, sni, fragment settings, etc.).
     */
    public static boolean hasAnyNonDefaultVortexTunnelField(VortexTunnelSettings vt) {
        if (vt == null) return false;
        vt.normalizeAndMigrate();
        return vt.usePayload
                || !VortexTunnelSettings.PAYLOAD_MODE_LEGACY.equals(vt.payloadMode)
                || vt.useProxy
                || vt.useTls
                || vt.mux
                || vt.fragmentEnabled
                || vt.payloadFragmentation
                || !vt.allowInsecure
                || !vt.customPayload.isEmpty()
                || !vt.remoteProxy.isEmpty()
                || !vt.sni.isEmpty()
                || !"Default".equalsIgnoreCase(vt.tlsVersion)
                || !"tlshello".equalsIgnoreCase(vt.fragmentPackets)
                || !"100-200".equals(vt.fragmentLength)
                || !"10-20".equals(vt.fragmentInterval)
                || !vt.pinnedCertSha256.isEmpty()
                || !vt.verifyPeerCertByName.isEmpty();
    }

    public static JsonElement canonicalizeJson(JsonElement element) {
        if (element == null || element.isJsonNull()) {
            return com.google.gson.JsonNull.INSTANCE;
        }
        if (element.isJsonPrimitive()) {
            return element;
        }
        if (element.isJsonArray()) {
            JsonArray arr = element.getAsJsonArray();
            JsonArray out = new JsonArray();
            for (JsonElement child : arr) {
                out.add(canonicalizeJson(child));
            }
            return out;
        }
        if (element.isJsonObject()) {
            JsonObject obj = element.getAsJsonObject();
            TreeMap<String, JsonElement> sorted = new TreeMap<>();
            for (Map.Entry<String, JsonElement> entry : obj.entrySet()) {
                JsonElement val = entry.getValue();
                if (val != null && !val.isJsonNull()) {
                    sorted.put(entry.getKey(), canonicalizeJson(val));
                }
            }
            JsonObject out = new JsonObject();
            for (Map.Entry<String, JsonElement> entry : sorted.entrySet()) {
                out.add(entry.getKey(), entry.getValue());
            }
            return out;
        }
        return element;
    }
}
