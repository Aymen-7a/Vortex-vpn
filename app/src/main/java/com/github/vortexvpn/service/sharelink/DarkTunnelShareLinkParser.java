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

    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        if (!uri.startsWith("darktunnel://")) {
            throw new BadShareLinkException("Not a darktunnel URI: " + uri);
        }

        try {
            String b64 = uri.substring("darktunnel://".length()).trim();
            b64 = b64.replace('-', '+').replace('_', '/').replace("\n", "").replace("\r", "");
            int remainder = b64.length() % 4;
            if (remainder == 2) b64 += "==";
            else if (remainder == 3) b64 += "=";

            byte[] decoded = Base64.decode(b64, Base64.DEFAULT);
            String jsonStr = new String(decoded, StandardCharsets.UTF_8);
            JsonObject root = JsonParser.parseString(jsonStr).getAsJsonObject();

            String name = root.has("name") ? root.get("name").getAsString() : (root.has("remarks") ? root.get("remarks").getAsString() : "DarkTunnel");
            String type = root.has("type") ? root.get("type").getAsString().toUpperCase() : "VMESS";

            JsonObject v2rayConfig = root.has("v2rayConfig") ? root.getAsJsonObject("v2rayConfig") : new JsonObject();
            JsonObject injectConfig = root.has("injectConfig") ? root.getAsJsonObject("injectConfig") : new JsonObject();

            String host = v2rayConfig.has("host") ? v2rayConfig.get("host").getAsString() : "";
            int port = v2rayConfig.has("port") ? v2rayConfig.get("port").getAsInt() : 443;
            String uuid = v2rayConfig.has("uuid") ? v2rayConfig.get("uuid").getAsString() : (v2rayConfig.has("id") ? v2rayConfig.get("id").getAsString() : "");
            String password = v2rayConfig.has("password") ? v2rayConfig.get("password").getAsString() : uuid;
            boolean tls = v2rayConfig.has("tls") && v2rayConfig.get("tls").getAsBoolean();
            boolean mux = !v2rayConfig.has("mux") || v2rayConfig.get("mux").getAsBoolean();
            String path = v2rayConfig.has("path") ? v2rayConfig.get("path").getAsString() : "/";
            String network = v2rayConfig.has("network") ? v2rayConfig.get("network").getAsString() : "ws";

            boolean injectEnabled = injectConfig.has("enabled") && injectConfig.get("enabled").getAsBoolean();
            String injectMode = injectConfig.has("mode") ? injectConfig.get("mode").getAsString() : "";
            String sni = injectConfig.has("serverNameIndication") ? injectConfig.get("serverNameIndication").getAsString() : (v2rayConfig.has("sni") ? v2rayConfig.get("sni").getAsString() : host);
            String proxyHost = injectConfig.has("proxyHost") ? injectConfig.get("proxyHost").getAsString() : "";
            String proxyPort = injectConfig.has("proxyPort") ? injectConfig.get("proxyPort").getAsString() : "";
            String payload = injectConfig.has("payload") ? injectConfig.get("payload").getAsString() : "";

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = injectEnabled && !payload.isEmpty();
            vt.remoteProxy = (!proxyHost.isEmpty() && !proxyPort.isEmpty()) ? (proxyHost + ":" + proxyPort) : proxyHost;
            vt.useProxy = injectEnabled && !vt.remoteProxy.isEmpty();
            vt.proxyEnabled = vt.useProxy;
            vt.useTls = tls || injectMode.toUpperCase().contains("SSL");
            vt.sni = sni;
            vt.customPayload = payload;
            vt.allowInsecure = false;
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
                user.id = uuid;
                user.encryption = "none";
                user.flow = "";
                server.users.add(user);
                outbound.settings.vnext.add(server);

                outbound.streamSettings = buildStreamSettings(network, path, host, vt.useTls, sni);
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

                outbound.streamSettings = buildStreamSettings(network, path, host, vt.useTls, sni);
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
                server.method = v2rayConfig.has("method") ? v2rayConfig.get("method").getAsString() : "aes-256-gcm";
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
                user.id = uuid;
                user.security = "auto";
                user.level = 0;
                server.users.add(user);
                outbound.settings.vnext.add(server);

                outbound.streamSettings = buildStreamSettings(network, path, host, vt.useTls, sni);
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

    private StreamSettings buildStreamSettings(String network, String path, String host, boolean tls, String sni) {
        StreamSettings ss = new StreamSettings();
        ss.network = network != null ? network : "tcp";
        if ("ws".equals(network)) {
            ss.wsSettings = new WsSettings();
            ss.wsSettings.path = path != null ? path : "/";
            ss.wsSettings.host = host != null ? host : "";
        }
        if (tls) {
            ss.security = "tls";
            ss.tlsSettings = new TLSSettings();
            ss.tlsSettings.serverName = (sni != null && !sni.isEmpty()) ? sni : host;
            ss.tlsSettings.alpn = new String[]{"h2", "http/1.1"};
            ss.tlsSettings.fingerprint = "chrome";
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

            if (configObj.has("vortexTunnel") && !configObj.get("vortexTunnel").isJsonNull()) {
                JsonObject vt = configObj.getAsJsonObject("vortexTunnel");
                boolean usePayload = vt.has("usePayload") && vt.get("usePayload").getAsBoolean();
                boolean useTls = vt.has("useTls") && vt.get("useTls").getAsBoolean();
                String payload = vt.has("customPayload") ? vt.get("customPayload").getAsString() : "";
                String remoteProxy = vt.has("remoteProxy") ? vt.get("remoteProxy").getAsString() : "";
                String sni = vt.has("sni") ? vt.get("sni").getAsString() : "";

                injectConfig.addProperty("enabled", usePayload || useTls);
                injectConfig.addProperty("mode", usePayload && useTls ? "SSL_PAYLOAD" : (useTls ? "SSL" : "PAYLOAD"));
                injectConfig.addProperty("serverNameIndication", sni);
                injectConfig.addProperty("payload", payload);

                if (!remoteProxy.isEmpty()) {
                    String[] parts = remoteProxy.split(":", 2);
                    injectConfig.addProperty("proxyHost", parts[0]);
                    injectConfig.addProperty("proxyPort", parts.length > 1 ? Integer.parseInt(parts[1]) : 80);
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
