package com.github.vortexvpn.xrayconfig;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.Locale;

/** Complete only missing runtime values. Never edit the stored outbound. */
public final class XrayHeartbeatPolicy {
    private XrayHeartbeatPolicy() {}

    public static void apply(JsonObject config) {
        JsonObject levels = object(object(config, "policy"), "levels");
        if (levels == null || object(levels, "0") == null || !config.has("outbounds")
                || !config.get("outbounds").isJsonArray()) return;
        for (JsonElement element : config.getAsJsonArray("outbounds")) {
            if (!element.isJsonObject()) continue;
            JsonObject outbound = element.getAsJsonObject();
            includeUsers(levels, object(outbound, "settings"));
            JsonObject stream = object(outbound, "streamSettings");
            if (stream == null && implicitTcp(outbound)) {
                stream = ensureObject(outbound, "streamSettings");
            }
            if (stream == null) continue;
            completeSocketOptions(stream);
            for (String key : new String[]{"xHttpSettings", "xhttpSettings", "splithttpSettings"}) {
                JsonObject xhttp = object(stream, key);
                if (xhttp == null) continue;
                completeSocketOptions(object(xhttp, "downloadSettings"));
                completeSocketOptions(object(object(xhttp, "extra"), "downloadSettings"));
            }
        }
    }

    // Omitted streamSettings is a valid Standard TCP profile. Don't assign
    // TCP options to native datagram protocols, DNS or direct routing rules.
    private static boolean implicitTcp(JsonObject outbound) {
        JsonElement value = outbound.get("protocol");
        if (value == null || !value.isJsonPrimitive()) return false;
        return switch (value.getAsString().toLowerCase(Locale.ROOT)) {
            case "vless", "vmess", "trojan", "shadowsocks", "socks", "http" -> true;
            default -> false;
        };
    }

    // ForLevel(n) falls back to Xray's 300s default, not to levels["0"].
    // Xray accepts both flattened and nested outbound settings.
    private static void includeUsers(JsonObject levels, JsonObject settings) {
        if (settings == null) return;
        includeLevel(levels, settings);
        for (String key : new String[]{"vnext", "servers"}) {
            if (!settings.has(key) || !settings.get(key).isJsonArray()) continue;
            for (JsonElement item : settings.getAsJsonArray(key)) {
                if (!item.isJsonObject()) continue;
                JsonObject server = item.getAsJsonObject();
                includeLevel(levels, server);
                if (!server.has("users") || !server.get("users").isJsonArray()) continue;
                for (JsonElement user : server.getAsJsonArray("users")) {
                    if (user.isJsonObject()) includeLevel(levels, user.getAsJsonObject());
                }
            }
        }
    }

    private static void includeLevel(JsonObject levels, JsonObject user) {
        JsonElement id = user.get("level");
        if (id == null || !id.isJsonPrimitive() || !id.getAsJsonPrimitive().isNumber()) return;
        String level = id.getAsString();
        if (level.matches("[1-9][0-9]{0,9}") && Long.parseLong(level) <= 0xffffffffL && !levels.has(level)) {
            levels.add(level, levels.get("0").deepCopy());
        }
    }

    private static JsonObject object(JsonObject parent, String key) {
        return parent != null && parent.has(key) && parent.get(key).isJsonObject()
                ? parent.getAsJsonObject(key) : null;
    }

    private static void completeSocketOptions(JsonObject stream) {
        if (stream == null) return;
        JsonElement network = stream.get("network");
        String net = network != null && network.isJsonPrimitive()
                ? network.getAsString().toLowerCase(Locale.ROOT) : "tcp";
        if ("hysteria".equals(net)) {
            // The pinned QUIC transport defaults to a 30s idle timeout and
            // no automatic PING. Keep existing congestion and hopping options.
            JsonObject mask = ensureObject(stream, "finalmask");
            JsonObject quic = ensureObject(mask, "quicParams");
            if (quic != null) putMissing(quic, "keepAlivePeriod", 10);
            return;
        }
        switch (net) {
            case "tcp": case "raw": case "ws": case "httpupgrade": case "grpc":
            case "xhttp": case "splithttp": break;
            default: return;
        }
        JsonObject options = object(stream, "sockopt");
        if (options == null) {
            if (stream.has("sockopt") && !stream.get("sockopt").isJsonNull()) return;
            options = new JsonObject();
            stream.add("sockopt", options);
        }
        // A negative keepalive setting explicitly opts out in Xray. Mixing
        // it with a positive default would make the dialer reject the socket.
        for (String key : new String[]{"tcpKeepAliveIdle", "tcpKeepAliveInterval"}) {
            JsonElement value = options.get(key);
            if (value != null && value.isJsonPrimitive() && value.getAsString().startsWith("-")) return;
        }
        Sockopt defaults = Sockopt.createV8Default();
        putMissing(options, "tcpKeepAliveIdle", defaults.tcpKeepAliveIdle);
        putMissing(options, "tcpKeepAliveInterval", defaults.tcpKeepAliveInterval);
        putMissing(options, "tcpUserTimeout", defaults.tcpUserTimeout);
    }

    private static JsonObject ensureObject(JsonObject parent, String key) {
        if (parent == null) return null;
        if (!parent.has(key) || parent.get(key).isJsonNull()) parent.add(key, new JsonObject());
        return object(parent, key);
    }

    private static void putMissing(JsonObject object, String key, int value) {
        if (!object.has(key) || object.get(key).isJsonNull()) object.addProperty(key, value);
    }
}
