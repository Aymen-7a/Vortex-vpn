package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.TrojanServerSettings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;

/**
 * Trojan share link parser and marshaler.
 * <p>
 * Format: {@code trojan://password@host:port?params#label}
 */
public class TrojanShareLinkParser extends BaseVMessVLessParser {

    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        uri = ShareLinkRegistry.sanitizeShareUri(uri);
        if (uri.isEmpty() || !uri.toLowerCase(Locale.ROOT).startsWith("trojan://")) {
            throw new IllegalArgumentException("not a trojan URI: " + uri);
        }

        try {
            URI parsed = new URI(uri);

            Proxy proxy = new Proxy();
            String rawFragment = parsed.getRawFragment();
            if (rawFragment != null && !rawFragment.isEmpty()) {
                proxy.label = URLDecoder.decode(rawFragment.replace("+", "%2B"), "UTF-8");
            } else {
                proxy.label = "Trojan";
            }
            proxy.protocol = "trojan";

            Map<String, String> query = new LinkedHashMap<>(splitQuery(parsed.getRawQuery()));

            // Normalize common Trojan URI query aliases (Shadowrocket / NekoBox / v2rayNG / Clash)
            if (!query.containsKey("type")) {
                String obfs = query.get("obfs");
                if ("websocket".equalsIgnoreCase(obfs) || "ws".equalsIgnoreCase(obfs)) {
                    query.put("type", "ws");
                } else if ("grpc".equalsIgnoreCase(obfs)) {
                    query.put("type", "grpc");
                }
            }
            if (!query.containsKey("host")) {
                String obfsParam = query.get("obfsParam");
                if (obfsParam == null || obfsParam.isEmpty()) {
                    obfsParam = query.get("wsHost");
                }
                if (obfsParam != null && !obfsParam.isEmpty()) {
                    query.put("host", obfsParam);
                }
            }
            if (!query.containsKey("sni")) {
                String peer = query.get("peer");
                if (peer != null && !peer.isEmpty()) {
                    query.put("sni", peer);
                }
            }
            // Standard Trojan links default to TLS unless explicitly set to none/reality or using plain HTTP port 80 / HTTP header obfuscation
            if (!query.containsKey("security") || query.get("security") == null || query.get("security").trim().isEmpty()) {
                if (parsed.getPort() == 80 || "http".equalsIgnoreCase(query.get("headerType"))) {
                    query.put("security", "none");
                } else {
                    query.put("security", "tls");
                }
            }

            Outbound<TrojanSettings> outbound = new Outbound<>();
            outbound.protocol = "trojan";
            outbound.settings = new TrojanSettings();
            outbound.settings.servers = new ArrayList<>();

            TrojanServerSettings server = new TrojanServerSettings();
            server.address = parsed.getHost();
            server.port = parsed.getPort() > 0 ? parsed.getPort() : 443;

            String rawUserInfo = parsed.getRawUserInfo();
            if (rawUserInfo != null) {
                server.password = URLDecoder.decode(rawUserInfo.replace("+", "%2B"), "UTF-8");
            } else {
                server.password = nullable(parsed.getUserInfo(), "");
            }

            outbound.settings.servers.add(server);
            outbound.streamSettings = parseStreamSettings(query, server.address);

            boolean allowInsecure = true;
            String insecureParam = query.get("allowInsecure");
            if (insecureParam == null) {
                insecureParam = query.get("insecure");
            }
            if (insecureParam != null && !insecureParam.trim().isEmpty()) {
                String trimmed = insecureParam.trim();
                allowInsecure = "1".equals(trimmed) || "true".equalsIgnoreCase(trimmed);
            }

            if (outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null) {
                if (insecureParam != null && !insecureParam.trim().isEmpty()) {
                    if (allowInsecure) {
                        outbound.streamSettings.tlsSettings.migrateAllowInsecureToPcsAndVcn(server.address);
                    } else {
                        outbound.streamSettings.tlsSettings.allowInsecure = false;
                    }
                }
            }

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.allowInsecure = allowInsecure;
            if (outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null
                    && outbound.streamSettings.tlsSettings.serverName != null) {
                vt.sni = outbound.streamSettings.tlsSettings.serverName;
            }
            outbound.vortexTunnel = vt;

            proxy.config = new GsonBuilder().setPrettyPrinting().create().toJson(outbound);
            return proxy;
        } catch (Exception e) {
            throw new BadShareLinkException("Invalid Trojan link: " + e.getMessage(), e);
        }
    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<TrojanSettings> outbound = new Gson().fromJson(proxy.config, new TypeToken<Outbound<TrojanSettings>>() {}.getType());
        if (outbound == null || outbound.settings == null || outbound.settings.servers == null || outbound.settings.servers.isEmpty()) {
            throw new MarshalProxyException("Trojan server settings are missing");
        }

        TrojanServerSettings server = outbound.settings.servers.get(0);
        StreamSettings streamSettings = outbound.streamSettings != null ? outbound.streamSettings : new StreamSettings();
        if (streamSettings.network == null || streamSettings.network.isEmpty()) {
            streamSettings.network = "tcp";
        }
        if (streamSettings.security == null || streamSettings.security.isEmpty()) {
            streamSettings.security = "tls";
            if (streamSettings.tlsSettings == null) {
                streamSettings.tlsSettings = new TLSSettings();
                streamSettings.tlsSettings.serverName = server.address;
            }
        }

        Map<String, String> streamQueries = marshalStreamSettingsQueries(streamSettings);
        Map<String, String> queries = new LinkedHashMap<>();

        queries.put("type", streamQueries.remove("type"));

        for (String key : new String[]{"headerType", "host", "path", "seed", "serviceName", "mode", "authority", "extra"}) {
            if (streamQueries.containsKey(key)) {
                queries.put(key, streamQueries.remove(key));
            }
        }

        queries.putAll(streamQueries);

        boolean allowInsecure = true;
        if (outbound.vortexTunnel != null) {
            allowInsecure = outbound.vortexTunnel.allowInsecure;
        } else if (streamSettings.tlsSettings != null && streamSettings.tlsSettings.allowInsecure != null) {
            allowInsecure = streamSettings.tlsSettings.allowInsecure;
        }
        queries.put("allowInsecure", allowInsecure ? "1" : "0");

        return "trojan://"
                + quote(nullable(server.password, ""))
                + "@" + quoteHost(nullable(server.address, "")) + ":" + server.port
                + queryFromMap(queries)
                + "#" + quote(nullable(proxy.label, "Trojan"));
    }
}
