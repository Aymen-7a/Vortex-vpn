package com.github.vortexvpn.tunnel;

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
        String lower = text.toLowerCase(Locale.ROOT);
        return (lower.contains("remote ") && (lower.contains("dev tun") || lower.contains("client") || lower.contains("<ca>") || lower.contains("proto ")))
                || lower.contains("<auth-user-pass>");
    }

    public static ParsedOvpn parse(String ovpnText) {
        ParsedOvpn result = new ParsedOvpn();
        if (ovpnText == null) {
            return result;
        }
        result.rawConfig = ovpnText;

        // 1. Extract <auth-user-pass> ... </auth-user-pass> anywhere in the file
        Pattern authBlockPattern = Pattern.compile("(?is)<auth-user-pass>(.*?)</auth-user-pass>");
        Matcher authMatcher = authBlockPattern.matcher(ovpnText);
        if (authMatcher.find()) {
            result.requiresUserPass = true;
            String inner = authMatcher.group(1);
            if (inner != null) {
                // Inside an auth block, '#' and ';' can be password characters.
                String[] rawLines = inner.replaceFirst("^\\r?\\n", "").split("\\r?\\n", -1);
                result.username = rawLines[0].trim();
                if (rawLines.length > 1) result.password = rawLines[1];
            }
        }

        // 2. Check for inline <cert> and <key> blocks
        String lowerAll = ovpnText.toLowerCase(Locale.ROOT);
        if (lowerAll.contains("<cert>") && lowerAll.contains("</cert>")
                && lowerAll.contains("<key>") && lowerAll.contains("</key>")) {
            result.hasInlineCertAndKey = true;
        }

        // 3. Scan line-by-line outside XML tags for remote, proto, and auth-user-pass directives
        boolean insideTag = false;
        result.proto = "udp"; // OpenVPN default if neither proto nor remote specifies it
        boolean remoteProto = false;
        boolean remotePort = false;
        boolean remoteFound = false;

        String[] lines = ovpnText.split("\\r?\\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) {
                continue;
            }
            if (line.equalsIgnoreCase("<connection>") || line.equalsIgnoreCase("</connection>")) continue;
            if (line.startsWith("<") && !line.startsWith("</")) {
                if (!line.contains("</")) {
                    insideTag = true;
                }
                continue;
            }
            if (line.startsWith("</")) {
                insideTag = false;
                continue;
            }
            if (insideTag) {
                continue;
            }

            // Strip inline comments (# or ;)
            int hashIdx = line.indexOf('#');
            if (hashIdx >= 0) {
                line = line.substring(0, hashIdx).trim();
            }
            int semiIdx = line.indexOf(';');
            if (semiIdx >= 0) {
                line = line.substring(0, semiIdx).trim();
            }
            if (line.isEmpty()) {
                continue;
            }

            String[] tokens = line.split("\\s+");
            String directive = tokens[0].toLowerCase(Locale.ROOT);

            if ("proto".equals(directive) && tokens.length >= 2 && !remoteProto) {
                String p = tokens[1].toLowerCase(Locale.ROOT);
                if (p.startsWith("udp")) {
                    result.proto = "udp";
                } else if (p.startsWith("tcp")) {
                    result.proto = "tcp";
                }
            } else if (("port".equals(directive) || "rport".equals(directive)) && tokens.length >= 2 && !remotePort) {
                try { result.remotePort = Integer.parseInt(tokens[1]); } catch (NumberFormatException ignored) {}
            } else if ("remote".equals(directive) && tokens.length >= 2 && !remoteFound) {
                result.remoteHost = tokens[1].replace("\"", "").replace("[", "").replace("]", "");
                if (tokens.length >= 3) {
                    try {
                        result.remotePort = Integer.parseInt(tokens[2]);
                        remotePort = true;
                    } catch (NumberFormatException ignored) {
                    }
                }
                if (tokens.length >= 4) {
                    String rp = tokens[3].toLowerCase(Locale.ROOT);
                    remoteProto = rp.startsWith("udp") || rp.startsWith("tcp");
                    if (rp.startsWith("udp")) {
                        result.proto = "udp";
                    } else if (rp.startsWith("tcp")) {
                        result.proto = "tcp";
                    }
                }
                remoteFound = true;
            } else if ("auth-user-pass".equals(directive)) {
                result.requiresUserPass = true;
            }
        }

        return result;
    }

    public static void applyToSettings(ParsedOvpn parsed, OpenVpnSettings settings) {
        if (parsed == null || settings == null) return;
        if (!parsed.remoteHost.isEmpty()) {
            settings.remoteHostPort = parsed.getRemoteHostPort();
        }
        settings.proto = parsed.proto;
        if (!parsed.username.isEmpty()) {
            settings.username = parsed.username;
        }
        if (!parsed.password.isEmpty()) {
            settings.password = parsed.password;
        }
        settings.ovpnConfig = parsed.rawConfig;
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
        if (lastColon > 0 && lastColon == s.indexOf(':') && lastColon < s.length() - 1) {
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
