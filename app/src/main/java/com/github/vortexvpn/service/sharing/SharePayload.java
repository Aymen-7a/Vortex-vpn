package com.github.vortexvpn.service.sharing;

import android.content.Context;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.annotations.Expose;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;

/**
 * Unified versioned data model for Vortex VPN Universal Share & Backup System V1.
 * Used across vortexvpn://import/v1/ links, QR codes, and .vtx containers.
 */
public class SharePayload {

    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final String FORMAT_VORTEX_SHARE = "vortex-share";
    public static final String FORMAT_VORTEX_BACKUP = "vortex-backup";

    public static final String KIND_PROFILE = "profile";
    public static final String KIND_COLLECTION = "collection";
    public static final String KIND_BACKUP = "backup";

    @Expose
    public String format = FORMAT_VORTEX_SHARE;

    @Expose
    public int schemaVersion = CURRENT_SCHEMA_VERSION;

    @Expose
    public String kind = KIND_PROFILE;

    @Expose
    public long createdAt = System.currentTimeMillis();

    @Expose
    public String appVersion = BuildConfig.VERSION_NAME;

    @Expose
    public boolean includesCredentials = true;

    @Expose
    public boolean lockedReadOnly = false;

    @Expose
    public long expiresAtMillis = 0L;

    @Expose
    public String checksumSha256 = "";

    @Expose
    public List<ProfileEntry> profiles = new ArrayList<>();

    @Expose
    public List<SubscriptionEntry> subscriptions = new ArrayList<>();

    @Expose
    public String rulesJson;

    @Expose
    public String dnsJson;

    // This provenance flag is set only after successful authentication, never by JSON.
    transient boolean protectedImport;

    // Never re-encode a recipient's locked or time-limited data as a fresh export.
    static void requireExportable(SharePayload payload) throws ShareException {
        if (payload != null && (payload.lockedReadOnly || payload.expiresAtMillis != 0)) {
            throw new ShareException(ShareException.Code.PROFILE_LOCKED, "Cannot export a locked profile.");
        }
    }

    /** A single timestamp and policy per operation, even when a QR export is retried as a file. */
    SharePayload forProtectedExport(Context context, VortexCryptoEngine.SecurityPolicy policy) throws ShareException {
        SharePayload snapshot = new SharePayload();
        snapshot.format = format;
        snapshot.schemaVersion = schemaVersion;
        snapshot.kind = kind;
        snapshot.createdAt = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
        snapshot.appVersion = appVersion;
        snapshot.includesCredentials = includesCredentials;
        snapshot.lockedReadOnly = policy.lockConfigReadOnly;
        snapshot.expiresAtMillis = VortexCryptoEngine.expiryAt(policy, snapshot.createdAt);
        snapshot.checksumSha256 = ShareValidator.computeProfilesChecksum(profiles);
        snapshot.profiles = profiles;
        snapshot.subscriptions = subscriptions;
        snapshot.rulesJson = rulesJson;
        snapshot.dnsJson = dnsJson;
        return snapshot;
    }

    public static class ProfileEntry {
        @Expose
        public String label = "";

        @Expose
        public String protocol = "";

        @Expose
        public String subscription = "none";

        /** Optional UI metadata for Vortex shares, kept outside the engine config. */
        @Expose
        public String note;

        @Expose
        public JsonObject outboundConfig = new JsonObject();

        @Expose
        public Map<String, String> attachments = new LinkedHashMap<>();
    }

    public static class SubscriptionEntry {
        @Expose
        public String label = "";

        @Expose
        public String url = "";

        @Expose
        public int autoUpdate = 1;

        @Expose
        public String type = "v2rayng";

        @Expose
        public boolean ignoreRoutingDns = false;

        public static SubscriptionEntry fromSubscription(Subscription sub) {
            SubscriptionEntry entry = new SubscriptionEntry();
            if (sub != null) {
                entry.label = sub.label != null ? sub.label : "";
                entry.url = sub.url != null ? sub.url : "";
                entry.autoUpdate = sub.autoUpdate;
                entry.type = sub.type != null ? sub.type : "v2rayng";
                entry.ignoreRoutingDns = sub.ignoreRoutingDns;
            }
            return entry;
        }

        public Subscription toSubscription() {
            Subscription sub = new Subscription();
            sub.label = label != null ? label : "";
            sub.url = url != null ? url : "";
            sub.autoUpdate = autoUpdate;
            sub.type = type != null && !type.isEmpty() ? type : "v2rayng";
            sub.ignoreRoutingDns = ignoreRoutingDns;
            return sub;
        }
    }

    public static SharePayload fromSingleProxy(Proxy proxy, boolean includeCredentials) {
        return fromProxies(Collections.singletonList(proxy), includeCredentials, KIND_PROFILE);
    }

    public static SharePayload fromProxies(List<Proxy> proxies, boolean includeCredentials, String kind) {
        SharePayload payload = new SharePayload();
        payload.format = KIND_BACKUP.equals(kind) ? FORMAT_VORTEX_BACKUP : FORMAT_VORTEX_SHARE;
        payload.schemaVersion = CURRENT_SCHEMA_VERSION;
        payload.kind = kind != null ? kind : (proxies != null && proxies.size() > 1 ? KIND_COLLECTION : KIND_PROFILE);
        payload.createdAt = System.currentTimeMillis();
        payload.appVersion = BuildConfig.VERSION_NAME;
        payload.includesCredentials = includeCredentials;

        if (proxies != null) {
            for (Proxy p : proxies) {
                if (p == null) continue;
                // Skip internal built-in outbounds unless explicitly exporting single
                if (proxies.size() > 1 && isInternalOutbound(p)) {
                    continue;
                }
                payload.profiles.add(profileToEntry(p, includeCredentials));
            }
        }
        payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        return payload;
    }

    public static boolean isInternalOutbound(Proxy p) {
        if (p == null || p.protocol == null) return false;
        String proto = p.protocol.toLowerCase(Locale.ROOT);
        return "freedom".equals(proto) || "blackhole".equals(proto) || "dns".equals(proto);
    }

    public static ProfileEntry profileToEntry(Proxy proxy, boolean includeCredentials) {
        ProfileEntry entry = new ProfileEntry();
        entry.label = proxy.label != null ? proxy.label : "";
        entry.protocol = proxy.protocol != null ? proxy.protocol.toLowerCase(Locale.ROOT) : "";
        entry.subscription = proxy.subscription != null && !proxy.subscription.isEmpty() ? proxy.subscription : "none";
        // A free-form note may itself contain sensitive information. Omit it from redacted templates.
        if (includeCredentials && proxy.note != null && !proxy.note.trim().isEmpty()) entry.note = proxy.note;

        JsonObject configObj = new JsonObject();
        if (proxy.config != null && !proxy.config.trim().isEmpty()) {
            try {
                JsonElement parsed = JsonParser.parseString(proxy.config);
                if (parsed.isJsonObject()) {
                    configObj = parsed.getAsJsonObject().deepCopy();
                }
            } catch (Exception ignored) {
            }
        }

        // Sanitize OpenVPN config so it never depends on stale external file paths from another device
        if ("openvpn".equals(entry.protocol) && configObj.has("settings") && configObj.get("settings").isJsonObject()) {
            JsonObject settings = configObj.getAsJsonObject("settings");
            if (settings.has("ovpnConfig") && !settings.get("ovpnConfig").isJsonNull()) {
                String sanitizedOvpn = sanitizeOvpnExternalPaths(settings.get("ovpnConfig").getAsString(), includeCredentials);
                settings.addProperty("ovpnConfig", sanitizedOvpn);
            }
        }

        if (!includeCredentials) {
            stripCredentialsFromConfig(entry.protocol, configObj);
        }

        entry.outboundConfig = configObj;
        return entry;
    }

    public static Proxy entryToProxy(ProfileEntry entry) {
        Proxy proxy = new Proxy();
        proxy.id = 0; // Never trust external Room IDs
        proxy.note = entry.note == null || entry.note.trim().isEmpty() ? null : entry.note;
        proxy.label = entry.label != null && !entry.label.trim().isEmpty() ? entry.label.trim() : "Imported Profile";
        proxy.protocol = entry.protocol != null ? entry.protocol.toLowerCase(Locale.ROOT).trim() : "vless";
        proxy.subscription = (entry.subscription != null && !entry.subscription.trim().isEmpty())
                ? entry.subscription.trim() : "none";

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        JsonObject cfg = entry.outboundConfig != null ? entry.outboundConfig.deepCopy() : new JsonObject();
        if (!cfg.has("protocol") || cfg.get("protocol").isJsonNull()) {
            cfg.addProperty("protocol", proxy.protocol);
        }
        proxy.config = gson.toJson(cfg);
        return proxy;
    }

    /** Apply the authenticated import policy before a proxy leaves the import path. */
    public void protectImportedProxy(Context context, Proxy proxy) throws ShareException {
        if (lockedReadOnly || expiresAtMillis > 0L) {
            proxy.config = LockedProfileVault.sealConfigForAtRestStorage(
                    context, proxy.protocol, proxy.config, expiresAtMillis);
        }
    }

    public List<Proxy> toProxies() {
        List<Proxy> list = new ArrayList<>();
        if (profiles != null) {
            for (ProfileEntry pe : profiles) {
                if (pe != null) {
                    list.add(entryToProxy(pe));
                }
            }
        }
        return list;
    }

    /**
     * Checks if a Proxy contains sensitive credentials (passwords, private keys, or auth secrets)
     * that warrant asking the user whether to include credentials when sharing.
     */
    public static boolean hasSensitiveCredentials(Proxy proxy) {
        if (proxy == null || proxy.config == null || proxy.config.isEmpty()) {
            return false;
        }
        try {
            JsonObject root = JsonParser.parseString(proxy.config).getAsJsonObject();
            String proto = proxy.protocol != null ? proxy.protocol.toLowerCase(Locale.ROOT) : "";
            if (processTransportCredentials(root, false)) return true;
            if (root.has("settings") && root.get("settings").isJsonObject()) {
                JsonObject settings = root.getAsJsonObject("settings");
                if ("ssh".equals(proto)) {
                    String pass = getStr(settings, "password");
                    if (!pass.isEmpty()) return true;
                } else if ("openvpn".equals(proto)) {
                    String pass = getStr(settings, "password");
                    String ovpn = getStr(settings, "ovpnConfig").toLowerCase(Locale.ROOT);
                    if (!pass.isEmpty()
                            || ovpn.contains("<key>")
                            || ovpn.contains("<tls-auth>")
                            || ovpn.contains("<tls-crypt>")
                            || ovpn.contains("<auth-user-pass>")) {
                        return true;
                    }
                } else if ("wireguard".equals(proto)) {
                    if (!getStr(settings, "secretKey").isEmpty()) return true;
                }
            }
            if (root.has("vortexTunnel") && root.get("vortexTunnel").isJsonObject()) {
                JsonObject vt = root.getAsJsonObject("vortexTunnel");
                String rp = getStr(vt, "remoteProxy");
                if (rp.contains("@")) return true;
                String payload = getStr(vt, "customPayload").toLowerCase(Locale.ROOT);
                if (payload.contains("proxy-authorization:")) return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /**
     * Strips sensitive passwords/keys when user chooses to share a template without secrets.
     * Preserves all non-secret connection fields (host, port, username, SNI, Payload, Proxy host, etc.).
     */
    public static void stripCredentialsFromConfig(String protocol, JsonObject configObj) {
        if (configObj == null) return;
        String proto = protocol != null ? protocol.toLowerCase(Locale.ROOT) : "";

        processTransportCredentials(configObj, true);
        if (configObj.has("settings") && configObj.get("settings").isJsonObject()) {
            JsonObject settings = configObj.getAsJsonObject("settings");
            if ("ssh".equals(proto) || "openvpn".equals(proto)) {
                if (settings.has("password")) {
                    settings.addProperty("password", "");
                }
            } else if ("wireguard".equals(proto)) {
                if (settings.has("secretKey")) {
                    settings.addProperty("secretKey", "");
                }
            } else if ("hysteria".equals(proto)) {
                if (settings.has("auth")) {
                    settings.addProperty("auth", "");
                }
            } else if (settings.has("vnext") && settings.get("vnext").isJsonArray()) {
                JsonArray vnext = settings.getAsJsonArray("vnext");
                for (JsonElement el : vnext) {
                    if (el.isJsonObject()) {
                        JsonObject srv = el.getAsJsonObject();
                        if (srv.has("users") && srv.get("users").isJsonArray()) {
                            for (JsonElement uEl : srv.getAsJsonArray("users")) {
                                if (uEl.isJsonObject()) {
                                    uEl.getAsJsonObject().addProperty("id", "");
                                }
                            }
                        }
                    }
                }
            } else if (settings.has("servers") && settings.get("servers").isJsonArray()) {
                JsonArray servers = settings.getAsJsonArray("servers");
                for (JsonElement el : servers) {
                    if (el.isJsonObject()) {
                        JsonObject srv = el.getAsJsonObject();
                        if (srv.has("password")) {
                            srv.addProperty("password", "");
                        }
                    }
                }
            }
        }

        if (configObj.has("vortexTunnel") && configObj.get("vortexTunnel").isJsonObject()) {
            JsonObject vt = configObj.getAsJsonObject("vortexTunnel");
            String rp = getStr(vt, "remoteProxy");
            int atIdx = rp.lastIndexOf('@');
            if (atIdx >= 0) {
                int schemeIdx = rp.indexOf("://");
                String prefix = schemeIdx >= 0 ? rp.substring(0, schemeIdx + 3) : "";
                vt.addProperty("remoteProxy", prefix + rp.substring(atIdx + 1));
            }
        }
    }

    /**
     * Ensures exported/imported .ovpn text does not depend on external filesystem paths
     * from another phone (e.g. "ca /storage/emulated/0/..."), and optionally strips inline secrets
     * when includeCredentials is false.
     */
    public static String sanitizeOvpnExternalPaths(String ovpnText, boolean includeCredentials) {
        if (ovpnText == null || ovpnText.isEmpty()) return "";
        String processed = ovpnText;
        if (!includeCredentials) {
            processed = processed.replaceAll("(?is)<key>.*?</key>", "<key>\n# [REDACTED PRIVATE KEY]\n</key>");
            processed = processed.replaceAll("(?is)<auth-user-pass>.*?</auth-user-pass>", "<auth-user-pass>\n</auth-user-pass>");
        }
        String[] lines = processed.split("\\r?\\n", -1);
        StringBuilder out = new StringBuilder(processed.length());
        boolean insideTag = false;
        for (int i = 0; i < lines.length; i++) {
            String rawLine = lines[i];
            String trimmed = rawLine.trim();
            if (trimmed.startsWith("<") && !trimmed.startsWith("</")) {
                if (!trimmed.contains("</")) insideTag = true;
            } else if (trimmed.startsWith("</")) {
                insideTag = false;
            } else if (!insideTag && !trimmed.startsWith("#") && !trimmed.startsWith(";")) {
                String lower = trimmed.toLowerCase(Locale.ROOT);
                // Comment out external file path directives that point to device-specific storage paths
                if ((lower.startsWith("ca ") || lower.startsWith("cert ") || lower.startsWith("key ")
                        || lower.startsWith("tls-auth ") || lower.startsWith("tls-crypt ")
                        || lower.startsWith("auth-user-pass "))
                        && (trimmed.contains("/") || trimmed.contains("\\"))) {
                    rawLine = "# [stripped-device-path] " + rawLine;
                }
            }
            out.append(rawLine);
            if (i < lines.length - 1) {
                out.append("\n");
            }
        }
        return out.toString();
    }

    private static boolean processTransportCredentials(JsonObject root, boolean strip) {
        boolean found = false;
        JsonObject settings = childObject(root, "settings");
        if (settings.has("peers") && settings.get("peers").isJsonArray()) {
            for (JsonElement peer : settings.getAsJsonArray("peers")) {
                if (peer.isJsonObject()) found |= processSecret(peer.getAsJsonObject(), "preSharedKey", strip);
            }
        }
        JsonObject stream = childObject(root, "streamSettings");
        found |= processSecret(childObject(stream, "hysteriaSettings"), "auth", strip);
        JsonObject mask = childObject(stream, "finalmask");
        if (mask.has("udp") && mask.get("udp").isJsonArray()) {
            for (JsonElement item : mask.getAsJsonArray("udp")) {
                if (item.isJsonObject()) found |= processSecret(childObject(item.getAsJsonObject(), "settings"), "password", strip);
            }
        }
        return found;
    }

    private static JsonObject childObject(JsonObject parent, String name) {
        JsonElement value = parent.get(name);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : new JsonObject();
    }

    private static boolean processSecret(JsonObject obj, String name, boolean strip) {
        if (getStr(obj, name).isEmpty()) return false;
        if (strip) obj.addProperty(name, "");
        return true;
    }

    private static String getStr(JsonObject obj, String key) {
        if (obj != null && obj.has(key) && !obj.get(key).isJsonNull()) {
            try {
                return obj.get(key).getAsString();
            } catch (Exception ignored) {
            }
        }
        return "";
    }
}
