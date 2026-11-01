package com.github.vortexvpn.service.sharelink;

import android.util.Base64;
import android.util.Log;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.MuxSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.ShadowsocksServerSettings;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.TrojanServerSettings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;
import com.github.vortexvpn.xrayconfig.VlessServerSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VlessUser;
import com.github.vortexvpn.xrayconfig.VmessServerSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.VmessUser;
import com.github.vortexvpn.xrayconfig.WsSettings;

public class DarkTunnelShareLinkParser implements ShareLinkParser {

    private static final String TAG = "DarkTunnelParser";

    public static boolean hasActiveTunnelInjection(String configJson) {
        if (configJson == null || !configJson.contains("\"vortexTunnel\"")) {
            return false;
        }
        try {
            JsonObject configObj = JsonParser.parseString(configJson).getAsJsonObject();
            if (!configObj.has("vortexTunnel") || configObj.get("vortexTunnel").isJsonNull()) {
                return false;
            }
            JsonObject vt = configObj.getAsJsonObject("vortexTunnel");
            boolean usePayload = vt.has("usePayload") && vt.get("usePayload").getAsBoolean();
            boolean useProxy = vt.has("useProxy") && vt.get("useProxy").getAsBoolean();
            boolean useTls = vt.has("useTls") && vt.get("useTls").getAsBoolean();
            boolean fragmentEnabled = vt.has("fragmentEnabled") && vt.get("fragmentEnabled").getAsBoolean();
            return usePayload || useProxy || useTls || fragmentEnabled;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        if (uri == null || !uri.toLowerCase().startsWith("darktunnel://")) {
            throw new BadShareLinkException("Not a darktunnel URI: " + uri);
        }

        try {
            String b64 = uri.substring("darktunnel://".length()).trim();
            int hashIdx = b64.indexOf('#');
            if (hashIdx >= 0) {
                b64 = b64.substring(0, hashIdx).trim();
            }
            b64 = b64.replace('-', '+').replace('_', '/').replace("\n", "").replace("\r", "");
            int remainder = b64.length() % 4;
            if (remainder == 2) b64 += "==";
            else if (remainder == 3) b64 += "=";

            byte[] decoded = Base64.decode(b64, Base64.DEFAULT);
            String jsonStr = new String(decoded, StandardCharsets.UTF_8);
            JsonObject root = JsonParser.parseString(jsonStr).getAsJsonObject();

            String name = root.has("name") && !root.get("name").isJsonNull() ? root.get("name").getAsString()
                    : (root.has("remarks") && !root.get("remarks").isJsonNull() ? root.get("remarks").getAsString() : "DarkTunnel");
            String type = root.has("type") && !root.get("type").isJsonNull() ? root.get("type").getAsString().toUpperCase() : "VMESS";

            // If a full lossless outboundConfig snapshot is embedded, restore it directly
            if (root.has("outboundConfig") && root.get("outboundConfig").isJsonObject()) {
                Proxy proxy = new Proxy();
                proxy.label = name;
                if ("VLESS".equals(type)) proxy.protocol = "vless";
                else if ("TROJAN".equals(type)) proxy.protocol = "trojan";
                else if ("SHADOWSOCKS".equals(type) || "SS".equals(type)) proxy.protocol = "shadowsocks";
                else proxy.protocol = "vmess";
                proxy.config = new GsonBuilder().setPrettyPrinting().create().toJson(root.getAsJsonObject("outboundConfig"));
                return proxy;
            }

            JsonObject v2rayConfig = root.has("v2rayConfig") && root.get("v2rayConfig").isJsonObject()
                    ? root.getAsJsonObject("v2rayConfig")
                    : (root.has("trojanConfig") && root.get("trojanConfig").isJsonObject()
                    ? root.getAsJsonObject("trojanConfig") : new JsonObject());
            JsonObject injectConfig = root.has("injectConfig") && root.get("injectConfig").isJsonObject()
                    ? root.getAsJsonObject("injectConfig") : new JsonObject();

            String host = getStringOrDefault(v2rayConfig, "host", getStringOrDefault(v2rayConfig, "address", getStringOrDefault(root, "host", "")));
            int port = getIntOrDefault(v2rayConfig, "port", getIntOrDefault(root, "port", 443));
            String uuid = getStringOrDefault(v2rayConfig, "uuid", getStringOrDefault(v2rayConfig, "id", getStringOrDefault(root, "uuid", "")));
            String password = getStringOrDefault(v2rayConfig, "password", !uuid.isEmpty() ? uuid : getStringOrDefault(root, "password", ""));
            boolean tls = (v2rayConfig.has("tls") && v2rayConfig.get("tls").getAsBoolean())
                    || "tls".equalsIgnoreCase(getStringOrDefault(v2rayConfig, "security", ""));
            boolean mux = !v2rayConfig.has("mux") || v2rayConfig.get("mux").getAsBoolean();
            String path = getStringOrDefault(v2rayConfig, "path", "/");
            String wsHost = getStringOrDefault(v2rayConfig, "wsHost", getStringOrDefault(v2rayConfig, "headersHost", host));
            String network = getStringOrDefault(v2rayConfig, "network", "ws");

            boolean injectEnabled = !injectConfig.has("enabled") || injectConfig.get("enabled").getAsBoolean();
            String injectMode = getStringOrDefault(injectConfig, "mode", "");
            String sni = getStringOrDefault(injectConfig, "serverNameIndication",
                    getStringOrDefault(v2rayConfig, "sni", host));
            String proxyHost = getStringOrDefault(injectConfig, "proxyHost", "");
            String proxyPort = getStringOrDefault(injectConfig, "proxyPort", "");
            String payload = getStringOrDefault(injectConfig, "payload", "");

            boolean allowInsecure = true;
            if (injectConfig.has("allowInsecure") && !injectConfig.get("allowInsecure").isJsonNull()) {
                allowInsecure = injectConfig.get("allowInsecure").getAsBoolean();
            } else if (v2rayConfig.has("allowInsecure") && !v2rayConfig.get("allowInsecure").isJsonNull()) {
                allowInsecure = v2rayConfig.get("allowInsecure").getAsBoolean();
            }

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = injectEnabled && !payload.isEmpty();
            vt.remoteProxy = (!proxyHost.isEmpty() && !proxyPort.isEmpty()) ? (proxyHost + ":" + proxyPort) : proxyHost;
            vt.useProxy = injectEnabled && !vt.remoteProxy.isEmpty();
            vt.proxyEnabled = vt.useProxy;
            vt.useTls = tls || injectMode.toUpperCase().contains("SSL") || injectMode.toUpperCase().contains("TLS");
            vt.sni = sni;
            vt.customPayload = payload;
            vt.allowInsecure = allowInsecure;
            vt.mux = mux;

            Proxy proxy = new Proxy();
            proxy.label = name;

            Gson gson = new GsonBuilder().setPrettyPrinting().create();

            if ("VLESS".equals(type)) {
                proxy.protocol = "vless";
                Outbound<VlessSettings> outbound = new Outbound<>();
                outbound.protocol = "vless";
                outbound.settings = new VlessSettings();
                outbound.settings.vnext = new ArrayList<>();

                VlessServerSettings server = new VlessServerSettings();
                server.address = host;
                server.port = port;

                VlessUser user = new VlessUser();
                user.id = uuid.isEmpty() ? password : uuid;
                user.encryption = "none";
                user.flow = "";
                server.users.add(user);
                outbound.settings.vnext.add(server);

                outbound.streamSettings = buildStreamSettings(network, path, wsHost, vt.useTls, sni, allowInsecure);
                if (mux) {
                    outbound.mux = new MuxSettings();
                    outbound.mux.enabled = true;
                    outbound.mux.concurrency = 8;
                }
                outbound.vortexTunnel = vt;
                proxy.config = gson.toJson(outbound);

            } else if ("TROJAN".equals(type)) {
                proxy.protocol = "trojan";
                Outbound<TrojanSettings> outbound = new Outbound<>();
                outbound.protocol = "trojan";
                outbound.settings = new TrojanSettings();
                outbound.settings.servers = new ArrayList<>();

                TrojanServerSettings server = new TrojanServerSettings();
                server.address = host;
                server.port = port;
                server.password = password;
                outbound.settings.servers.add(server);

                outbound.streamSettings = buildStreamSettings(network, path, wsHost, vt.useTls, sni, allowInsecure);
                if (mux) {
                    outbound.mux = new MuxSettings();
                    outbound.mux.enabled = true;
                    outbound.mux.concurrency = 8;
                }
                outbound.vortexTunnel = vt;
                proxy.config = gson.toJson(outbound);

            } else if ("SHADOWSOCKS".equals(type) || "SS".equals(type)) {
                proxy.protocol = "shadowsocks";
                Outbound<ShadowsocksSettings> outbound = new Outbound<>();
                outbound.protocol = "shadowsocks";
                outbound.settings = new ShadowsocksSettings();
                outbound.settings.servers = new ArrayList<>();

                ShadowsocksServerSettings server = new ShadowsocksServerSettings();
                server.address = host;
                server.port = port;
                server.password = password;
                server.method = getStringOrDefault(v2rayConfig, "method", "aes-256-gcm");
                outbound.settings.servers.add(server);

                outbound.streamSettings = new StreamSettings();
                outbound.streamSettings.network = "tcp";
                outbound.streamSettings.security = "none";
                outbound.vortexTunnel = vt;
                proxy.config = gson.toJson(outbound);

            } else {
                // Default to VMESS
                proxy.protocol = "vmess";
                Outbound<VmessSettings> outbound = new Outbound<>();
                outbound.protocol = "vmess";
                outbound.settings = new VmessSettings();
                outbound.settings.vnext = new ArrayList<>();

                VmessServerSettings server = new VmessServerSettings();
                server.address = host;
                server.port = port;

                VmessUser user = new VmessUser();
                user.id = uuid.isEmpty() ? password : uuid;
                user.security = "auto";
                user.level = 0;
                server.users.add(user);
                outbound.settings.vnext.add(server);

                outbound.streamSettings = buildStreamSettings(network, path, wsHost, vt.useTls, sni, allowInsecure);
                if (mux) {
                    outbound.mux = new MuxSettings();
                    outbound.mux.enabled = true;
                    outbound.mux.concurrency = 8;
                }
                outbound.vortexTunnel = vt;
                proxy.config = gson.toJson(outbound);
            }

            return proxy;

        } catch (Exception e) {
            Log.e(TAG, "Failed to parse darktunnel link", e);
            throw new BadShareLinkException("Invalid DarkTunnel share link: " + e.getMessage(), e);
        }
    }

    private static String getStringOrDefault(JsonObject obj, String key, String defaultVal) {
        if (obj != null && obj.has(key) && !obj.get(key).isJsonNull()) {
            try {
                return obj.get(key).getAsString();
            } catch (Exception ignored) {
            }
        }
        return defaultVal;
    }

    private static int getIntOrDefault(JsonObject obj, String key, int defaultVal) {
        if (obj != null && obj.has(key) && !obj.get(key).isJsonNull()) {
            try {
                return obj.get(key).getAsInt();
            } catch (Exception ignored) {
            }
        }
        return defaultVal;
    }

    private StreamSettings buildStreamSettings(String network, String path, String host, boolean tls, String sni, boolean allowInsecure) {
        StreamSettings ss = new StreamSettings();
        ss.network = network != null && !network.isEmpty() ? network : "tcp";
        if ("ws".equals(ss.network)) {
            ss.wsSettings = new WsSettings();
            ss.wsSettings.path = path != null && !path.isEmpty() ? path : "/";
            ss.wsSettings.host = host != null ? host : "";
        }
        if (tls) {
            ss.security = "tls";
            ss.tlsSettings = new TLSSettings();
            ss.tlsSettings.serverName = (sni != null && !sni.isEmpty()) ? sni : host;
            ss.tlsSettings.alpn = new String[]{"h2", "http/1.1"};
            ss.tlsSettings.fingerprint = "chrome";
            ss.tlsSettings.allowInsecure = allowInsecure;
        } else {
            ss.security = "none";
        }
        return ss;
    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        try {
            JsonObject root = new JsonObject();
            root.addProperty("name", proxy.label);
            root.addProperty("type", proxy.protocol != null ? proxy.protocol.toUpperCase() : "VMESS");

            JsonObject v2rayConfig = new JsonObject();
            JsonObject injectConfig = new JsonObject();

            JsonObject configObj = JsonParser.parseString(proxy.config).getAsJsonObject();
            root.add("outboundConfig", configObj);

            // Populate v2rayConfig from settings & streamSettings so external DarkTunnel clients and re-imports work
            if (configObj.has("settings") && configObj.get("settings").isJsonObject()) {
                JsonObject settings = configObj.getAsJsonObject("settings");
                if (settings.has("vnext") && settings.get("vnext").isJsonArray() && !settings.getAsJsonArray("vnext").isEmpty()) {
                    JsonObject vnext = settings.getAsJsonArray("vnext").get(0).getAsJsonObject();
                    v2rayConfig.addProperty("host", getStringOrDefault(vnext, "address", ""));
                    v2rayConfig.addProperty("port", getIntOrDefault(vnext, "port", 443));
                    if (vnext.has("users") && vnext.get("users").isJsonArray() && !vnext.getAsJsonArray("users").isEmpty()) {
                        JsonObject user = vnext.getAsJsonArray("users").get(0).getAsJsonObject();
                        String id = getStringOrDefault(user, "id", "");
                        v2rayConfig.addProperty("uuid", id);
                        v2rayConfig.addProperty("id", id);
                    }
                } else if (settings.has("servers") && settings.get("servers").isJsonArray() && !settings.getAsJsonArray("servers").isEmpty()) {
                    JsonObject srv = settings.getAsJsonArray("servers").get(0).getAsJsonObject();
                    v2rayConfig.addProperty("host", getStringOrDefault(srv, "address", ""));
                    v2rayConfig.addProperty("port", getIntOrDefault(srv, "port", 443));
                    v2rayConfig.addProperty("password", getStringOrDefault(srv, "password", ""));
                    if (srv.has("method")) {
                        v2rayConfig.addProperty("method", getStringOrDefault(srv, "method", "aes-256-gcm"));
                    }
                }
            }

            if (configObj.has("streamSettings") && configObj.get("streamSettings").isJsonObject()) {
                JsonObject ss = configObj.getAsJsonObject("streamSettings");
                String net = getStringOrDefault(ss, "network", "tcp");
                String sec = getStringOrDefault(ss, "security", "none");
                v2rayConfig.addProperty("network", net);
                v2rayConfig.addProperty("tls", "tls".equalsIgnoreCase(sec));
                if (ss.has("wsSettings") && ss.get("wsSettings").isJsonObject()) {
                    JsonObject ws = ss.getAsJsonObject("wsSettings");
                    v2rayConfig.addProperty("path", getStringOrDefault(ws, "path", "/"));
                    v2rayConfig.addProperty("wsHost", getStringOrDefault(ws, "host", ""));
                }
                if (ss.has("tlsSettings") && ss.get("tlsSettings").isJsonObject()) {
                    JsonObject tlsObj = ss.getAsJsonObject("tlsSettings");
                    v2rayConfig.addProperty("sni", getStringOrDefault(tlsObj, "serverName", ""));
                }
            }

            if (configObj.has("vortexTunnel") && !configObj.get("vortexTunnel").isJsonNull()) {
                JsonObject vt = configObj.getAsJsonObject("vortexTunnel");
                boolean usePayload = vt.has("usePayload") && vt.get("usePayload").getAsBoolean();
                boolean useProxy = vt.has("useProxy") && vt.get("useProxy").getAsBoolean();
                boolean useTls = vt.has("useTls") && vt.get("useTls").getAsBoolean();
                boolean allowInsecure = !vt.has("allowInsecure") || vt.get("allowInsecure").getAsBoolean();
                String payload = getStringOrDefault(vt, "customPayload", "");
                String remoteProxy = getStringOrDefault(vt, "remoteProxy", "");
                String sni = getStringOrDefault(vt, "sni", "");

                injectConfig.addProperty("enabled", usePayload || useProxy || useTls);
                injectConfig.addProperty("mode", usePayload && useTls ? "SSL_PAYLOAD" : (useTls ? "SSL" : "PAYLOAD"));
                injectConfig.addProperty("serverNameIndication", sni);
                injectConfig.addProperty("payload", payload);
                injectConfig.addProperty("allowInsecure", allowInsecure);

                if (!remoteProxy.isEmpty()) {
                    String[] parts = remoteProxy.split(":", 2);
                    injectConfig.addProperty("proxyHost", parts[0]);
                    try {
                        injectConfig.addProperty("proxyPort", parts.length > 1 ? Integer.parseInt(parts[1]) : 80);
                    } catch (NumberFormatException ignored) {
                        injectConfig.addProperty("proxyPort", 80);
                    }
                }
            }

            root.add("v2rayConfig", v2rayConfig);
            root.add("injectConfig", injectConfig);

            String json = new Gson().toJson(root);
            String b64 = Base64.encodeToString(json.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
            return "darktunnel://" + b64;
        } catch (Exception e) {
            throw new MarshalProxyException("Failed to marshal darktunnel link: " + e.getMessage());
        }
    }
}
