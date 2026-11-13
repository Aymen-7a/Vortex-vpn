package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.github.vortexvpn.xrayconfig.FinalMask;
import com.github.vortexvpn.xrayconfig.FinalMaskKCPLegacy;
import com.github.vortexvpn.xrayconfig.FinalMaskUDP;
import com.github.vortexvpn.xrayconfig.GRPCSettings;
import com.github.vortexvpn.xrayconfig.HttpUpgradeSettings;
import com.github.vortexvpn.xrayconfig.KcpSettings;
import com.github.vortexvpn.xrayconfig.RealitySettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.WsSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;

public abstract class BaseVMessVLessParser implements ShareLinkParser {


    protected static String quote(String s) {
        try {
            // same as v2rayng
            return URLEncoder.encode(s, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
    }

    protected static Map<String, String> splitQuery(String query) throws UnsupportedEncodingException {
        Map<String, String> queryPairs = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) {
            return queryPairs;
        }
        String[] pairs = query.split("&");
        for (String pair : pairs) {
            int idx = pair.indexOf("=");
            if (idx < 0) continue;
            queryPairs.put(
                    URLDecoder.decode(pair.substring(0, idx).replace("+", "%2B"), "UTF-8"),
                    URLDecoder.decode(pair.substring(idx + 1).replace("+", "%2B"), "UTF-8")
            );
        }
        return queryPairs;
    }

    protected static String queryFromMap(Map<String, String> queries) {
        StringBuilder s = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> entry : queries.entrySet()) {
            if (entry.getValue() == null || entry.getValue().isEmpty()) {
                continue;
            }
            if (first) {
                first = false;
                s.append("?");
            } else {
                s.append("&");
            }
            s.append(quote(entry.getKey()));
            s.append("=");
            s.append(quote(entry.getValue()));
        }
        return s.toString();
    }

    protected static String nullable(String s, String defaultValue) {
        if (defaultValue == null) throw new NullPointerException("defaultValue must not be null");
        return s == null ? defaultValue : s;
    }

    protected static String quoteHost(String host) {
        if (host.indexOf(':') >= 0 && !host.startsWith("[") && !host.endsWith("]")) {
            return "[" + host + "]";
        }
        return host;
    }

    protected static void rejectUnsupportedParams(Map<String, String> query, String... keys) {
        for (String key : keys) {
            String value = query.get(key);
            if (value != null && !value.isEmpty()) {
                throw new UnsupportedOperationException("unsupported share link parameter: " + key);
            }
        }
    }


    protected StreamSettings parseStreamSettings(Map<String, String> query, String remoteHost) {
        StreamSettings streamSettings = new StreamSettings();

        // transport
        String type = query.getOrDefault("type", "tcp");
        assert type != null;
        parseTransportSettings(streamSettings, query, type);

        // security
        parseSecuritySettings(streamSettings, query, remoteHost);

        // finalmask
        if (query.containsKey("fm")) {
            streamSettings.finalmask = new GsonBuilder().setPrettyPrinting().create().fromJson(query.get("fm"), JsonObject.class);
        }

        return streamSettings;
    }

    private void parseTransportSettings(StreamSettings ss, Map<String, String> query, String type) {
        ss.network = type;

        switch (type) {
            case "tcp":
                if ("http".equalsIgnoreCase(query.get("headerType"))) {
                    ss.rawSettings = new com.github.vortexvpn.xrayconfig.RawSettings();
                    ss.rawSettings.header = new com.github.vortexvpn.xrayconfig.RawHeader();
                    ss.rawSettings.header.type = "http";
                    ss.rawSettings.header.request = new com.github.vortexvpn.xrayconfig.RawHttpHeaderRequest();
                    String httpHost = query.getOrDefault("host", "");
                    if (httpHost != null && !httpHost.trim().isEmpty()) {
                        ss.rawSettings.header.request.headers.put("Host", httpHost.trim());
                    }
                    String httpPath = query.getOrDefault("path", "");
                    if (httpPath != null && !httpPath.trim().isEmpty()) {
                        java.util.List<String> pathList = new java.util.ArrayList<>();
                        for (String p : httpPath.split(",")) {
                            String trimmed = p.trim();
                            if (!trimmed.isEmpty()) {
                                pathList.add(trimmed.startsWith("/") ? trimmed : ("/" + trimmed));
                            }
                        }
                        if (!pathList.isEmpty()) {
                            ss.rawSettings.header.request.path = pathList;
                        }
                    }
                }
                break;

            case "ws":
                ss.wsSettings = new WsSettings();
                ss.wsSettings.path = query.getOrDefault("path", "/");
                ss.wsSettings.host = query.getOrDefault("host", "");
                break;

            case "grpc":
                ss.grpcSettings = new GRPCSettings();
                ss.grpcSettings.serviceName = query.getOrDefault("serviceName", "");
                String grpcAuth = nullable(query.get("authority"), "");
                if (grpcAuth.isEmpty()) {
                    grpcAuth = nullable(query.get("host"), "");
                }
                ss.grpcSettings.authority = grpcAuth;

                String grpcMode = query.getOrDefault("mode", "gun");
                switch (Objects.requireNonNullElse(grpcMode, "gun")) {
                    case "gun":
                        ss.grpcSettings.multiMode = false;
                        break;
                    case "multi":
                        ss.grpcSettings.multiMode = true;
                        break;
                    default:
                        throw new UnsupportedOperationException("unsupported gRPC mode: " + grpcMode);
                }
                break;

            case "httpupgrade":
                ss.httpupgradeSettings = new HttpUpgradeSettings();
                ss.httpupgradeSettings.path = query.getOrDefault("path", "/");
                ss.httpupgradeSettings.host = query.getOrDefault("host", "");
                break;

            case "xhttp":
            case "splithttp":
                ss.network = "xhttp";
                ss.xHttpSettings = new XHttpSettings();
                ss.xHttpSettings.path = query.getOrDefault("path", "/");
                ss.xHttpSettings.host = query.getOrDefault("host", "");
                ss.xHttpSettings.mode = query.getOrDefault("mode", "auto");

                // parse extra JSON if present
                String extra = query.get("extra");
                if (extra != null && !extra.isEmpty()) {
                    ss.xHttpSettings.extra = new Gson().fromJson(extra, JsonObject.class);
                }
                break;

            case "h2":
            case "http":
                ss.network = "xhttp";
                ss.xHttpSettings = new XHttpSettings();
                ss.xHttpSettings.path = query.getOrDefault("path", "/");
                ss.xHttpSettings.host = query.getOrDefault("host", "");
                ss.xHttpSettings.mode = query.getOrDefault("mode", "stream-one");
                break;

            case "kcp":
                ss.kcpSettings = new KcpSettings();
                ss.kcpSettings.mtu = 1300;
                ss.kcpSettings.tti = 50;
                ss.kcpSettings.uplinkCapacity = 5;
                ss.kcpSettings.downlinkCapacity = 20;
                ss.kcpSettings.congestion = true;

                FinalMask fm = new FinalMask();

                String headerTypeQuery = query.getOrDefault("headerType", "none");
                if (!"none".equals(headerTypeQuery)) {
                    FinalMaskUDP e = new FinalMaskUDP();
                    e.type = "mkcp-legacy";
                    FinalMaskKCPLegacy mckpLegacy = new FinalMaskKCPLegacy();
                    e.settings = mckpLegacy;
                    if ("wechat-video".equals(headerTypeQuery)) {
                        mckpLegacy.header = "wechat";
                    } else if ("dns".equals(headerTypeQuery)) {
                        mckpLegacy.header = "dns";
                        mckpLegacy.value = query.getOrDefault("host", "example.com");
                    } else {
                        mckpLegacy.header = headerTypeQuery;
                    }
                    fm.udp.add(e);
                }
                if (Objects.requireNonNull(query.getOrDefault("seed", "")).isEmpty()) {
                    FinalMaskUDP e = new FinalMaskUDP();
                    e.type = "mkcp-legacy";
                    fm.udp.add(e);
                } else {
                    FinalMaskUDP e = new FinalMaskUDP();
                    e.type = "mkcp-legacy";
                    FinalMaskKCPLegacy settings = new FinalMaskKCPLegacy();
                    settings.header = "";
                    settings.value = query.getOrDefault("seed", "");
                    e.settings = settings;
                    fm.udp.add(e);
                }

                ss.finalmask = new Gson().toJsonTree(fm).getAsJsonObject();

                break;

            default:
                throw new IllegalArgumentException("unknown transport type: " + type);
        }
    }

    private void parseSecuritySettings(StreamSettings ss, Map<String, String> query, String remoteHost) {
        String security = query.getOrDefault("security", "none");
        ss.security = security;

        switch (nullable(security, "none")) {
            case "none":
                break;

            case "tls":
                rejectUnsupportedParams(query, "ech");

                ss.tlsSettings = new TLSSettings();
                String sni = query.get("sni");
                if (sni == null || sni.trim().isEmpty()) {
                    sni = query.get("host");
                }
                if (sni == null || sni.trim().isEmpty()) {
                    sni = remoteHost;
                }
                ss.tlsSettings.serverName = sni;
                ss.tlsSettings.fingerprint = query.getOrDefault("fp", "chrome");

                String[] parsedAlpn = TLSSettings.parseAlpnCsv(query.get("alpn"));
                if (parsedAlpn != null && parsedAlpn.length > 0) {
                    ss.tlsSettings.alpn = parsedAlpn;
                } else if ("grpc".equalsIgnoreCase(ss.network)) {
                    ss.tlsSettings.alpn = new String[]{"h2"};
                } else {
                    ss.tlsSettings.alpn = new String[]{"h2", "http/1.1"};
                }

                // pinnedPeerCertSha256 (pcs)
                String pcs = nullable(query.get("pcs"), "");
                if (pcs.isEmpty()) {
                    pcs = nullable(query.get("pinnedPeerCertSha256"), "");
                }
                ss.tlsSettings.pinnedPeerCertSha256 = pcs.isEmpty() ? null : pcs;

                // verifyPeerCertByName (vcn)
                String vcn = nullable(query.get("vcn"), "");
                if (vcn.isEmpty()) {
                    vcn = nullable(query.get("verifyPeerCertByName"), "");
                }
                ss.tlsSettings.verifyPeerCertByName = vcn.isEmpty() ? null : vcn;

                String insecureQuery = query.get("allowInsecure");
                if (insecureQuery == null) {
                    insecureQuery = query.get("insecure");
                }
                if (insecureQuery != null && !insecureQuery.trim().isEmpty()) {
                    String trimmed = insecureQuery.trim();
                    boolean isAllowInsecure = "1".equals(trimmed) || "true".equalsIgnoreCase(trimmed);
                    if (isAllowInsecure) {
                        ss.tlsSettings.migrateAllowInsecureToPcsAndVcn(remoteHost);
                    } else {
                        ss.tlsSettings.allowInsecure = false;
                    }
                } else {
                    ss.tlsSettings.allowInsecure = true;
                }
                break;

            case "reality":

                ss.realitySettings = new RealitySettings();
                ss.realitySettings.serverName = query.getOrDefault("sni", remoteHost);
                ss.realitySettings.fingerprint = query.getOrDefault("fp", "chrome");
                ss.realitySettings.publicKey = query.getOrDefault("pbk", "");
                ss.realitySettings.shortId = query.getOrDefault("sid", "");

                String spx = nullable(query.get("spx"), "");
                ss.realitySettings.spiderX = spx.isEmpty() ? null : spx;

                // mldsa65Verify (pqv)
                String pqv = nullable(query.get("pqv"), "");
                ss.realitySettings.mldsa65Verify = pqv.isEmpty() ? null : pqv;
                break;

            default:
                throw new UnsupportedOperationException("unsupported security type: " + security);
        }
    }

    // ========================
    // Transport settings marshaling
    // ========================

    /**
     * Build query parameters from a StreamSettings object.
     * Populates transport-specific and security-specific params.
     *
     * @param streamSettings the stream settings to marshal
     * @return ordered map of query key-value pairs
     */
    protected Map<String, String> marshalStreamSettingsQueries(StreamSettings streamSettings) throws MarshalProxyException {
        Map<String, String> queries = new LinkedHashMap<>();

        // transport type
        queries.put("type", nullable(streamSettings.network, "tcp"));

        // transport-specific params
        marshalTransportQueries(queries, streamSettings);

        // security
        queries.put("security", nullable(streamSettings.security, "none"));

        // security-specific params
        marshalSecurityQueries(queries, streamSettings);

        // finalmask
        if (streamSettings.finalmask != null) {
            queries.put("fm", new Gson().toJson(streamSettings.finalmask));
        }

        return queries;
    }

    private void marshalTransportQueries(Map<String, String> queries, StreamSettings ss) throws MarshalProxyException {
        String network = nullable(ss.network, "tcp");

        switch (network) {
            case "tcp":
                if (ss.rawSettings != null && ss.rawSettings.header != null
                        && "http".equalsIgnoreCase(ss.rawSettings.header.type)) {
                    queries.put("headerType", "http");
                    if (ss.rawSettings.header.request != null) {
                        if (ss.rawSettings.header.request.headers != null) {
                            String h = ss.rawSettings.header.request.headers.get("Host");
                            if (h != null && !h.isEmpty()) {
                                queries.put("host", h);
                            }
                        }
                        if (ss.rawSettings.header.request.path != null && !ss.rawSettings.header.request.path.isEmpty()) {
                            queries.put("path", String.join(",", ss.rawSettings.header.request.path));
                        }
                    }
                }
                break;
            case "kcp":
                break;

            case "ws":
                if (ss.wsSettings != null) {
                    queries.put("host", nullable(ss.wsSettings.host, ""));
                    queries.put("path", nullable(ss.wsSettings.path, "/"));
                }
                break;

            case "grpc":
                if (ss.grpcSettings != null) {
                    queries.put("serviceName", nullable(ss.grpcSettings.serviceName, ""));
                    queries.put("mode", ss.grpcSettings.multiMode ? "multi" : "gun");
                    queries.put("authority", nullable(ss.grpcSettings.authority, ""));
                }
                break;

            case "httpupgrade":
                if (ss.httpupgradeSettings != null) {
                    queries.put("host", nullable(ss.httpupgradeSettings.host, ""));
                    queries.put("path", nullable(ss.httpupgradeSettings.path, "/"));
                }
                break;

            case "xhttp":
                if (ss.xHttpSettings != null) {
                    queries.put("host", nullable(ss.xHttpSettings.host, ""));
                    queries.put("path", nullable(ss.xHttpSettings.path, "/"));
                    queries.put("mode", nullable(ss.xHttpSettings.mode, "auto"));

                    // marshal extra JSON if downloadSettings is present
                    String extraJson = marshalXHttpExtra(ss.xHttpSettings);
                    if (extraJson != null) {
                        queries.put("extra", extraJson);
                    }
                }
                break;

            default:
                throw new MarshalProxyException("unsupported transport: " + network);
        }
    }

    /**
     * Marshal XHttpSettings extra fields back into a JSON string for the extra query param.
     * Returns null if there are no extra fields to marshal.
     */
    private String marshalXHttpExtra(XHttpSettings xHttpSettings) {
        if (xHttpSettings.extra != null) {
            return xHttpSettings.extra.toString();
        }

        return null;
    }

    private void marshalSecurityQueries(Map<String, String> queries, StreamSettings ss) throws MarshalProxyException {
        String security = nullable(ss.security, "none");

        switch (security) {
            case "none":
                break;

            case "tls":
                if (ss.tlsSettings != null) {
                    queries.put("sni", nullable(ss.tlsSettings.serverName, ""));
                    queries.put("fp", nullable(ss.tlsSettings.fingerprint, "chrome"));
                    queries.put("alpn", ss.tlsSettings.alpn != null ? String.join(",", ss.tlsSettings.alpn) : "");
                    queries.put("pcs", nullable(ss.tlsSettings.pinnedPeerCertSha256, ""));
                    queries.put("vcn", nullable(ss.tlsSettings.verifyPeerCertByName, ""));
                    if (Boolean.FALSE.equals(ss.tlsSettings.allowInsecure)) {
                        queries.put("allowInsecure", "0");
                    }
                }
                break;

            case "reality":
                if (ss.realitySettings != null) {
                    queries.put("sni", nullable(ss.realitySettings.serverName, ""));
                    queries.put("fp", nullable(ss.realitySettings.fingerprint, "chrome"));
                    queries.put("pbk", nullable(ss.realitySettings.publicKey, ""));
                    queries.put("sid", nullable(ss.realitySettings.shortId, ""));
                    queries.put("spx", nullable(ss.realitySettings.spiderX, ""));
                    queries.put("pqv", nullable(ss.realitySettings.mldsa65Verify, ""));
                }
                break;

            default:
                throw new MarshalProxyException("unsupported security: " + security);
        }
    }
}
