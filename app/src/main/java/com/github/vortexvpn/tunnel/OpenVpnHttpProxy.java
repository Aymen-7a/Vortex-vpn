package com.github.vortexvpn.tunnel;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Transport metadata for one OpenVPN TCP relay. Never forwarded to OpenVPN or stored as a second profile. */
public final class OpenVpnHttpProxy {
    private static final Pattern WORD = Pattern.compile("\"([^\"\\\\]*)\"|'([^'\\\\]*)'|([^\\s\"'\\\\]+)");
    private static final Pattern FIELD = Pattern.compile("user-agent|accept|accept-language|proxy-connection|x-client-version|x-platform");
    private final Map<String, String> headers = new LinkedHashMap<>();
    private String version;
    private String endpoint;

    private OpenVpnHttpProxy() {}

    static boolean handles(String name) {
        return name.equals("http-proxy") || name.startsWith("http-proxy-");
    }

    private static IOException invalid() {
        return new IOException("Invalid OpenVPN HTTP proxy");
    }

    static OpenVpnHttpProxy parse(List<OvpnParser.Directive> options) throws IOException {
        OpenVpnHttpProxy proxy = null;
        boolean retry = false;
        int length = 0;
        for (var option : options) {
            if (!handles(option.name)) continue;
            if (option.inline || (length += option.value.length()) > 4096) throw invalid();
            if (proxy == null) proxy = new OpenVpnHttpProxy();
            List<String> words = words(option.value);
            switch (option.name) {
                case "http-proxy" -> {
                    // Profile files must never open paths or prompt for proxy credentials.
                    if (proxy.endpoint != null || words.size() < 2 || words.size() > 3
                            || (words.size() == 3 && !words.get(2).equalsIgnoreCase("none"))) throw invalid();
                    proxy.endpoint = address(words.get(0)) + ":" + OvpnParser.port(words.get(1));
                }
                case "http-proxy-retry" -> {
                    // The service already owns retries for the entire session.
                    if (retry || !words.isEmpty()) throw invalid();
                    retry = true;
                }
                case "http-proxy-option" -> proxy.option(words);
                default -> throw invalid();
            }
        }
        if (proxy != null && proxy.endpoint == null) throw invalid();
        return proxy;
    }

    private static String address(String host) throws IOException {
        if (host.length() > 255) throw invalid();
        if (host.matches("[A-Za-z0-9_][A-Za-z0-9._-]*") && !host.contains("..")) return host;
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        if (!host.contains(":") || !host.matches("[0-9a-fA-F:.]+")) throw invalid();
        try {
            // Validate IPv6 syntax without resolving an imported name.
            URI.create("http://[" + host + "]/");
            return "[" + host + "]";
        } catch (IllegalArgumentException malformed) {
            throw invalid();
        }
    }

    private static List<String> words(String value) throws IOException {
        List<String> tokens = new ArrayList<>();
        Matcher matcher = WORD.matcher(value);
        for (int i = 0; i < value.length();) {
            char c = value.charAt(i);
            if (c == '#' || c == ';') break;
            if (c == ' ' || c == '\t') { i++; continue; }
            if (!matcher.region(i, value.length()).lookingAt() || tokens.size() >= 3) throw invalid();
            String token = matcher.group(1) != null ? matcher.group(1)
                    : matcher.group(2) != null ? matcher.group(2) : matcher.group(3);
            if (!token.matches("[\\x20-\\x7e]{1,1024}")) throw invalid();
            tokens.add(token);
            i = matcher.end();
            if (i < value.length() && value.charAt(i) != ' ' && value.charAt(i) != '\t') throw invalid();
        }
        return tokens;
    }

    private void option(List<String> words) throws IOException {
        if (words.size() < 2) throw invalid();
        String key = words.get(0).toLowerCase(Locale.ROOT);
        String value = words.get(1);
        if (key.equals("version")) {
            if (version != null || words.size() != 2 || !(value.equals("1.0") || value.equals("1.1"))) throw invalid();
            version = value;
            return;
        }
        if (key.equals("custom-header")) {
            if (words.size() != 3) throw invalid();
            key = value.toLowerCase(Locale.ROOT);
            value = words.get(2);
        } else {
            if (words.size() != 2) throw invalid();
            if (key.equals("agent")) key = "user-agent";
        }
        // CONNECT owns the destination, authentication, hop and framing headers.
        if (!FIELD.matcher(key).matches()
                || (key.equals("proxy-connection") && !value.equalsIgnoreCase("keep-alive"))
                || value.trim().isEmpty() || headers.putIfAbsent(key, value) != null) throw invalid();
    }

    String endpoint() { return endpoint; }

    /** A standalone .ovpn has no app-specific opt-out or proxy override fields. */
    public static String forExport(String raw, boolean disabled, VortexTunnelSettings tunnel) throws IOException {
        if (!raw.toLowerCase(Locale.ROOT).contains("http-proxy")) return raw;
        List<OvpnParser.Directive> options = OvpnParser.directives(raw);
        OpenVpnHttpProxy original = parse(options);
        if (original == null) return raw;
        String replacement = "";
        if (!disabled) {
            if (tunnel == null || !tunnel.isProxyActive()) return raw;
            String spec = tunnel.remoteProxy.trim();
            if (original.endpoint.equalsIgnoreCase(spec)) return raw;
            String target = spec.replaceFirst("(?i)^http://", "");
            int colon = target.lastIndexOf(':');
            if (colon < 1) throw invalid();
            // Only a plain HTTP endpoint can replace a file proxy. Never copy app credentials.
            replacement = "http-proxy " + address(target.substring(0, colon)) + " "
                    + OvpnParser.port(target.substring(colon + 1));
        }
        String[] lines = raw.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        for (var option : options) {
            if (handles(option.name)) lines[option.sourceLine] = option.name.equals("http-proxy") ? replacement : "";
        }
        return String.join("\n", lines);
    }

    VortexTunnelSettings apply(VortexTunnelSettings settings) {
        if (settings == null) {
            settings = new VortexTunnelSettings();
            settings.allowInsecure = false;
        }
        settings.normalizeAndMigrate();
        // An explicitly configured destination owns its own proxy options.
        String address = settings.remoteProxy.trim();
        if (settings.useProxy && !address.isEmpty() && !endpoint.equalsIgnoreCase(address)) return settings;
        settings.remoteProxy = endpoint;
        settings.proxyEnabled = settings.useProxy = true;
        // A custom payload is the handshake. Do not send an extra CONNECT before it.
        settings.openVpnHttpProxy = settings.usePayload ? null : this;
        return settings;
    }

    String connectRequest(String destination, String defaultAgent) {
        StringBuilder request = new StringBuilder("CONNECT ").append(destination).append(" HTTP/")
                .append(version == null ? "1.1" : version).append("\r\nHost: ").append(destination).append("\r\n")
                .append("User-Agent: ").append(headers.getOrDefault("user-agent", defaultAgent)).append("\r\n");
        headers.forEach((name, value) -> {
            if (!name.equals("user-agent")) request.append(name).append(": ").append(value).append("\r\n");
        });
        return request.append("\r\n").toString();
    }
}
