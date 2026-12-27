package com.github.vortexvpn.xrayconfig;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/** Apply defaults only to the generated runtime configuration. */
public final class XrayHeartbeatPolicy {
    private XrayHeartbeatPolicy() {}

    public static void apply(JsonObject config) {
        if (!config.has("outbounds") || !config.get("outbounds").isJsonArray()) return;
        JsonObject levels = object(object(config, "policy"), "levels");
        for (JsonElement element : config.getAsJsonArray("outbounds")) {
            if (!element.isJsonObject()) continue;
            JsonObject outbound = element.getAsJsonObject();
            if (levels != null && object(levels, "0") != null) {
                inheritLevels(levels, object(outbound, "settings"));
            }
            JsonObject stream = object(outbound, "streamSettings");
            if (stream == null) continue;
            if (stream.has("network") && stream.get("network").isJsonPrimitive()
                    && "hysteria".equalsIgnoreCase(stream.get("network").getAsString())) {
                JsonObject quic = ensure(ensure(stream, "finalmask"), "quicParams");
                setDefault(quic, "keepAlivePeriod", 10);
            }
            configureSocket(stream);
            for (String key : new String[] {"xHttpSettings", "xhttpSettings", "splithttpSettings"}) {
                JsonObject xhttp = object(stream, key);
                if (xhttp == null) continue;
                configureSocket(object(xhttp, "downloadSettings"));
                configureSocket(object(object(xhttp, "extra"), "downloadSettings"));
            }
        }
    }

    private static void inheritLevels(JsonObject levels, JsonObject settings) {
        if (settings == null) return;
        // The default 300s core policy still applies to every unconfigured nonzero level.
        for (String field : new String[] {"level", "userLevel"}) {
            JsonElement value = settings.get(field);
            if (value == null || !value.isJsonPrimitive()) continue;
            String level = value.getAsString();
            if (!level.matches("0|[1-9][0-9]{0,9}") || levels.has(level)) continue;
            if (Long.parseLong(level) <= 0xffffffffL) levels.add(level, levels.get("0").deepCopy());
        }
        for (String field : new String[] {"vnext", "servers", "users"}) {
            JsonElement nested = settings.get(field);
            if (nested == null || !nested.isJsonArray()) continue;
            for (JsonElement child : nested.getAsJsonArray()) {
                if (child.isJsonObject()) inheritLevels(levels, child.getAsJsonObject());
            }
        }
    }

    private static void configureSocket(JsonObject stream) {
        if (stream == null) return;
        JsonObject sock = ensure(stream, "sockopt");
        if (sock == null) return;
        Sockopt defaults = Sockopt.createV8Default();
        if (!disabled(sock.get("tcpKeepAliveIdle")) && !disabled(sock.get("tcpKeepAliveInterval"))) {
            setDefault(sock, "tcpKeepAliveIdle", defaults.tcpKeepAliveIdle);
            setDefault(sock, "tcpKeepAliveInterval", defaults.tcpKeepAliveInterval);
        }
        setDefault(sock, "tcpUserTimeout", defaults.tcpUserTimeout);
    }

    private static boolean disabled(JsonElement value) {
        return value != null && value.isJsonPrimitive() && "-1".equals(value.getAsString());
    }

    private static JsonObject object(JsonObject parent, String key) {
        JsonElement element = parent == null ? null : parent.get(key);
        return element != null && element.isJsonObject() ? element.getAsJsonObject() : null;
    }

    private static JsonObject ensure(JsonObject parent, String key) {
        if (parent == null) return null;
        if (!parent.has(key) || parent.get(key).isJsonNull()) parent.add(key, new JsonObject());
        return object(parent, key);
    }

    private static void setDefault(JsonObject obj, String key, int value) {
        if (obj != null && (!obj.has(key) || obj.get(key).isJsonNull())) obj.addProperty(key, value);
    }
}
