package com.github.vortexvpn.tunnel;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.github.vortexvpn.xrayconfig.OpenVpnSettings;

public class OvpnParser {

    public static class ParsedOvpn {
        public String remoteHost = "";
        public int remotePort = 1194;
        public String proto = "tcp";
        public String username = "";
        public String password = "";
        public boolean hasInlineCertAndKey = false;
        public boolean requiresUserPass = false;
        public String rawConfig = "";
        public boolean invalidProxy;
        OpenVpnHttpProxy httpProxy;

        public String getHttpProxy() {
            return httpProxy == null ? "" : httpProxy.endpoint();
        }

        public VortexTunnelSettings importedTunnel() {
            return httpProxy != null && "tcp".equals(proto) ? httpProxy.apply(null) : null;
        }

        public String getRemoteHostPort() {
            if (remoteHost == null || remoteHost.isEmpty()) {
                return "";
            }
            if (remoteHost.contains(":") && !remoteHost.startsWith("[")) {
                return "[" + remoteHost + "]:" + remotePort;
            }
            return remoteHost + ":" + remotePort;
        }
    }

    public static boolean looksLikeOvpnConfig(String text) {
        if (text == null || text.trim().isEmpty()) {
            return false;
        }
        String lower = text.toLowerCase(Locale.ROOT).replace('\t', ' ');
        return (lower.contains("remote ") && (lower.contains("dev tun") || lower.contains("client") || lower.contains("<ca>") || lower.contains("proto ")))
                || lower.contains("<auth-user-pass>");
    }

    // The editor and the core must agree about the first remote and the
    // credentials. Neither reads external files referenced by an import.
    static final class Directive {
        final String name;
        final String value;
        final boolean inline;
        final int sourceLine;

        Directive(String name, String value, boolean inline, int sourceLine) {
            this.name = name;
            this.value = value;
            this.inline = inline;
            this.sourceLine = sourceLine;
        }

        // Only used for simple options, e.g. remote, proto and port.
        String[] words() {
            String[] result = value.replaceFirst("[ \\t]+[#;].*$", "").split("[ \\t]+");
            for (int i = 0; i < result.length; ++i) {
                String token = result[i];
                if (token.length() >= 2 && (token.startsWith("\"") || token.startsWith("'"))
                        && token.charAt(0) == token.charAt(token.length() - 1)) {
                    result[i] = token.substring(1, token.length() - 1);
                }
            }
            return result;
        }
    }

    private static final Pattern OPTION = Pattern.compile("(?:--)?([a-zA-Z0-9_-]+)(?:[ \\t]+(.*))?");
    private static final Pattern INLINE = Pattern.compile("<([a-zA-Z0-9_-]+)>(.*)");

    static List<Directive> directives(String text) throws IOException {
        if (text.indexOf('\0') >= 0) throw new IOException("Invalid OpenVPN profile");
        List<Directive> options = new ArrayList<>();
        String[] lines = text.replaceFirst("^\\uFEFF", "").replace("\r\n", "\n").replace('\r', '\n').split("\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
            Matcher open = INLINE.matcher(line);
            if (!open.matches()) {
                Matcher option = OPTION.matcher(line);
                if (!option.matches()) throw new IOException("Invalid OpenVPN directive");
                options.add(new Directive(option.group(1).toLowerCase(Locale.ROOT),
                        option.group(2) == null ? "" : option.group(2), false, i));
                continue;
            }
            String name = open.group(1).toLowerCase(Locale.ROOT);
            String end = "</" + name + ">";
            String rest = open.group(2);
            StringBuilder body = new StringBuilder();
            if (rest.toLowerCase(Locale.ROOT).endsWith(end)) {
                body.append(rest, 0, rest.length() - end.length());
            } else {
                if (!rest.isEmpty()) throw new IOException("Invalid OpenVPN inline block");
                while (++i < lines.length && !lines[i].trim().equalsIgnoreCase(end)) {
                    body.append(lines[i]).append('\n');
                }
                if (i == lines.length) throw new IOException("Incomplete OpenVPN inline block");
            }
            options.add(new Directive(name, body.toString(), true, -1));
        }
        return options;
    }

    static int port(String token) throws IOException {
        if (token.matches("[0-9]{1,5}")) {
            int value = Integer.parseInt(token);
            if (value >= 1 && value <= 65535) return value;
        }
        throw new IOException("Invalid OpenVPN port");
    }

    static String protocol(String token) throws IOException {
        String proto = token.toLowerCase(Locale.ROOT);
        if (proto.matches("tcp[46]?(-client)?")) return "tcp";
        if (proto.matches("udp[46]?")) return "udp";
        throw new IOException("Unsupported OpenVPN client transport");
    }

    static ParsedOvpn parseOptions(List<Directive> options) throws IOException {
        ParsedOvpn result = new ParsedOvpn();
        String[] firstRemote = null;
        boolean cert = false, key = false, hasLogin = false;
        for (Directive option : options) {
            if (option.inline) {
                if (option.name.equals("cert")) cert = true;
                if (option.name.equals("key")) key = true;
                if (option.name.equals("auth-user-pass")) {
                    if (hasLogin) throw new IOException("Duplicate OpenVPN credentials");
                    hasLogin = true;
                    result.requiresUserPass = true;
                    // The second line may start with # or ; and may contain spaces.
                    String[] pair = option.value.split("\n", 3);
                    result.username = pair[0].trim();
                    if (pair.length > 1) result.password = pair[1];
                }
                continue;
            }
            switch (option.name) {
                case "proto": result.proto = protocol(option.words()[0]); break;
                case "port":
                case "rport": result.remotePort = port(option.words()[0]); break;
                case "remote":
                    if (firstRemote == null) firstRemote = option.words();
                    break;
                case "auth-user-pass": result.requiresUserPass = true; break;
            }
        }
        // Per-remote port and protocol override global defaults regardless of order.
        if (firstRemote != null) {
            if (firstRemote.length > 3 || firstRemote[0].isEmpty()) throw new IOException("Invalid OpenVPN remote");
            result.remoteHost = firstRemote[0];
            if (result.remoteHost.startsWith("[") && result.remoteHost.endsWith("]")) {
                result.remoteHost = result.remoteHost.substring(1, result.remoteHost.length() - 1);
            }
            if (firstRemote.length >= 2) result.remotePort = port(firstRemote[1]);
            if (firstRemote.length >= 3) result.proto = protocol(firstRemote[2]);
        }
        result.hasInlineCertAndKey = cert && key;
        // Keep the remote and the original text editable on an unsupported proxy.
        // Both the editor and connection path must reject it before dialing.
        try {
            result.httpProxy = OpenVpnHttpProxy.parse(options);
        } catch (IOException invalid) {
            result.invalidProxy = true;
        }
        return result;
    }

    public static ParsedOvpn parse(String ovpnText) {
        if (ovpnText == null) return new ParsedOvpn();
        ParsedOvpn result;
        try {
            result = parseOptions(directives(ovpnText));
        } catch (IOException malformed) {
            // Keep the text editable. Connection-time validation reports the error.
            result = new ParsedOvpn();
        }
        result.rawConfig = ovpnText;
        return result;
    }

    public static void applyToSettings(ParsedOvpn parsed, OpenVpnSettings settings) {
        if (parsed == null || settings == null) return;
        if (!parsed.remoteHost.isEmpty()) {
            settings.remoteHostPort = parsed.getRemoteHostPort();
        }
        settings.proto = parsed.proto;
        settings.username = parsed.username;
        settings.password = parsed.password;
        settings.ovpnConfig = parsed.rawConfig;
        settings.ignoreFileProxy = false;
    }

    public static PairHostPort splitHostPort(String hostPort, int defaultPort) {
        PairHostPort res = new PairHostPort();
        res.port = defaultPort;
        if (hostPort == null || hostPort.trim().isEmpty()) {
            res.host = "";
            return res;
        }
        String s = hostPort.trim();
        if (s.startsWith("[")) {
            int closeIdx = s.indexOf(']');
            if (closeIdx > 0) {
                res.host = s.substring(1, closeIdx);
                int colonIdx = s.indexOf(':', closeIdx);
                if (colonIdx > closeIdx && colonIdx + 1 < s.length()) {
                    try {
                        res.port = Integer.parseInt(s.substring(colonIdx + 1).trim());
                    } catch (NumberFormatException ignored) {
                    }
                }
                return res;
            }
        }
        int lastColon = s.lastIndexOf(':');
        if (lastColon > 0 && lastColon < s.length() - 1) {
            res.host = s.substring(0, lastColon).trim();
            try {
                res.port = Integer.parseInt(s.substring(lastColon + 1).trim());
            } catch (NumberFormatException ignored) {
            }
        } else {
            res.host = s;
        }
        return res;
    }

    public static class PairHostPort {
        public String host = "";
        public int port = 1194;
    }
}
