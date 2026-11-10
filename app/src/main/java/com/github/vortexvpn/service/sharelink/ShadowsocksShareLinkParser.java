package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.ShadowsocksServerSettings;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;

public class ShadowsocksShareLinkParser extends BaseVMessVLessParser {
    @Override
    public Proxy parse(String line) throws BadShareLinkException {
        try {
            Proxy proxy = new Proxy();
            proxy.protocol = "shadowsocks";

            String sanitized = ShareLinkRegistry.sanitizeShareUri(line);
            // Support legacy whole-body Base64 ss://BASE64(method:password@host:port)#tag
            String bodyAfterScheme = sanitized.substring(5);
            int hashIdx = bodyAfterScheme.indexOf('#');
            String mainPart = hashIdx >= 0 ? bodyAfterScheme.substring(0, hashIdx) : bodyAfterScheme;
            String fragPart = hashIdx >= 0 ? bodyAfterScheme.substring(hashIdx) : "";
            if (!mainPart.contains("@")) {
                String decodedMain = decodeFlexibleBase64ToString(mainPart);
                if (decodedMain.contains("@")) {
                    sanitized = "ss://" + decodedMain + fragPart;
                }
            }

            URI uri = URI.create(ShareLinkRegistry.sanitizeShareUri(sanitized));

            String userInfo = nullable(uri.getRawUserInfo(), "");
            String hostname = uri.getHost();
            int port = uri.getPort();
            String label = nullable(uri.getRawFragment(), "SS");

            if (hostname == null || hostname.isEmpty() || port <= 0) {
                throw new BadShareLinkException("Invalid Shadowsocks host or port");
            }

            Outbound<ShadowsocksSettings> outbound = new Outbound<>();
            outbound.settings = new ShadowsocksSettings();
            outbound.protocol = "shadowsocks";

            Map<String, String> query = splitQuery(uri.getRawQuery());
            applySip002PluginIfPresent(query);

            if (query.isEmpty() || (!query.containsKey("type") && !query.containsKey("security") && !query.containsKey("fm"))) {
                outbound.streamSettings = new StreamSettings();
                outbound.streamSettings.network = "tcp";
                outbound.streamSettings.security = "none";
            } else {
                outbound.streamSettings = parseStreamSettings(query, hostname);
                if (outbound.streamSettings.tlsSettings != null
                        && Boolean.FALSE.equals(outbound.streamSettings.tlsSettings.allowInsecure)) {
                    VortexTunnelSettings vt = new VortexTunnelSettings();
                    vt.allowInsecure = false;
                    outbound.vortexTunnel = vt;
                }
            }

            ShadowsocksServerSettings server = new ShadowsocksServerSettings();
            outbound.settings.servers.add(server);

            if (!userInfo.contains(":")) {
                userInfo = decodeFlexibleBase64ToString(userInfo);
            } else {
                userInfo = URLDecoder.decode(userInfo.replace("+", "%2B"), "UTF-8");
            }

            String[] parts = userInfo.split(":", 2);
            if (parts.length != 2) {
                throw new BadShareLinkException("bad userinfo");
            }

            server.method = parts[0];
            server.password = parts[1];
            server.address = hostname;
            server.port = port;
            server.out = false;

            if (label != null && !label.isEmpty()) {
                proxy.label = URLDecoder.decode(label.replace("+", "%2B"), "UTF-8");
            } else {
                proxy.label = "SS";
            }
            proxy.config = new Gson().toJson(outbound);

            return proxy;
        } catch (BadShareLinkException e) {
            throw e;
        } catch (Exception e) {
            throw new BadShareLinkException(e);
        }
    }

    private static void applySip002PluginIfPresent(Map<String, String> query) {
        String plugin = query.get("plugin");
        if (plugin == null || plugin.isEmpty()) {
            return;
        }
        String[] opts = plugin.split(";");
        if (opts.length == 0) return;
        String pluginName = opts[0].trim().toLowerCase(java.util.Locale.ROOT);
        if (pluginName.contains("v2ray-plugin") || pluginName.contains("xray-plugin") || pluginName.contains("obfs")) {
            if (!query.containsKey("type")) {
                query.put("type", "ws");
            }
            for (int i = 1; i < opts.length; i++) {
                String opt = opts[i].trim();
                if (opt.equalsIgnoreCase("tls")) {
                    query.putIfAbsent("security", "tls");
                } else {
                    int eq = opt.indexOf('=');
                    if (eq > 0) {
                        String k = opt.substring(0, eq).trim();
                        String v = opt.substring(eq + 1).trim();
                        if ("mode".equalsIgnoreCase(k)) {
                            if ("grpc".equalsIgnoreCase(v)) {
                                query.put("type", "grpc");
                                query.putIfAbsent("mode", "gun");
                            } else if ("websocket".equalsIgnoreCase(v) || "ws".equalsIgnoreCase(v)) {
                                query.put("type", "ws");
                            }
                        } else if ("host".equalsIgnoreCase(k)) {
                            query.putIfAbsent("host", v);
                        } else if ("path".equalsIgnoreCase(k)) {
                            query.putIfAbsent("path", v);
                        } else if ("serviceName".equalsIgnoreCase(k)) {
                            query.putIfAbsent("serviceName", v);
                        } else if ("sni".equalsIgnoreCase(k)) {
                            query.putIfAbsent("sni", v);
                        }
                    }
                }
            }
        }
    }

    static String decodeFlexibleBase64ToString(String rawB64) {
        String b64 = rawB64.replaceAll("\\s+", "").replace('-', '+').replace('_', '/');
        int rem = b64.length() % 4;
        if (rem == 2) b64 += "==";
        else if (rem == 3) b64 += "=";
        byte[] decoded = Base64.getDecoder().decode(b64.getBytes(StandardCharsets.US_ASCII));
        return new String(decoded, StandardCharsets.UTF_8);
    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<ShadowsocksSettings> outbound = new Gson().fromJson(proxy.config, new TypeToken<Outbound<ShadowsocksSettings>>() {}.getType());
        ShadowsocksServerSettings server = outbound.settings.servers.get(0);

        String queryStr = "";
        if (outbound.streamSettings != null) {
            String net = nullable(outbound.streamSettings.network, "tcp");
            String sec = nullable(outbound.streamSettings.security, "none");
            boolean hasTcpHeader = "tcp".equals(net)
                    && outbound.streamSettings.rawSettings != null
                    && outbound.streamSettings.rawSettings.header != null
                    && "http".equalsIgnoreCase(outbound.streamSettings.rawSettings.header.type);
            if (!"tcp".equals(net) || !"none".equals(sec) || hasTcpHeader || outbound.streamSettings.finalmask != null) {
                Map<String, String> queries = marshalStreamSettingsQueries(outbound.streamSettings);
                if (outbound.vortexTunnel != null && !outbound.vortexTunnel.allowInsecure
                        && "tls".equals(outbound.streamSettings.security)) {
                    queries.put("allowInsecure", "0");
                }
                queryStr = queryFromMap(queries);
            }
        }

        return "ss://"
                + quote(nullable(server.method, "aes-256-gcm")) + ":" + quote(nullable(server.password, ""))
                + "@" + quoteHost(nullable(server.address, "")) + ":" + server.port
                + queryStr
                + "#" + quote(nullable(proxy.label, "SS"));
    }
}
