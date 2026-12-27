package com.github.vortexvpn.tunnel;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/** Untrusted, session-only plain text. Notices have no role in authentication or routing. */
final class TunnelNotice {
    private TunnelNotice() {}

    private static final int MAX_INPUT = 4096;
    private static final int MAX_TEXT = 640;
    private static final Pattern UNSAFE = Pattern.compile(
            "(?i)<\\s*(?:script|style|iframe|form|input|img|object|html|!doctype)\\b"
                    + "|SSH-[12]\\.|HTTP/\\d|Authorization\\s*:|(?:password|passwd|token|secret|cookie|username)\\s*[:=]"
                    + "|-----BEGIN|://|\\b[^\\s:@]+:[^\\s@]+@");
    private static final Pattern BREAK = Pattern.compile("(?i)<(?:br\\s*/?|/p|/div|/center)\\s*>");
    private static final Pattern TAG = Pattern.compile("<[^<>]{1,256}>");
    private static final Pattern CONTROL = Pattern.compile(
            "\\x1b\\[[0-9;]*[a-zA-Z]|[\\p{Cf}\\p{Cc}&&[^\\n\\r\\t]]");

    // Called only for a validated HTTP tunnel opening. Read the status line
    // and explicit message fields, never cookies, arbitrary headers or a body.
    static String proxy(String header) {
        if (header == null) return "";
        int end = header.indexOf("\r\n");
        if (end < 12 || !(header.startsWith(" 101", 8) || header.startsWith(" 200", 8))) return "";
        String field = null;
        int start = end + 2;
        while (start < header.length()) {
            int next = header.indexOf("\r\n", start);
            if (next <= start) break;
            String line = header.substring(start, next);
            int colon = line.indexOf(':');
            if (colon > 0) {
                switch (line.substring(0, colon).toLowerCase(Locale.ROOT)) {
                    case "x-ssh-message", "x-ssh-banner", "x-proxy-message", "x-message" -> {
                        if (field != null) return "";
                        field = line.substring(colon + 1).trim();
                    }
                }
            }
            start = next + 2;
        }
        String raw = field == null ? header.substring(12, end).trim() : field;
        if (raw.isEmpty() || raw.length() > MAX_INPUT) return "";
        // HTTP is read as octets mapped one-to-one to Latin-1. Recover UTF-8
        // notices (including Arabic) without changing the relay's byte stream.
        String utf8 = new String(raw.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
        String text = plain(utf8.indexOf('\uFFFD') < 0 ? utf8 : raw);
        return switch (text.toLowerCase(Locale.ROOT)) {
            case "ok", "connection established", "connection successful", "switching protocols",
                    "websocket protocol handshake", "web socket protocol handshake", "upgrade" -> "";
            default -> text;
        };
    }

    static String plain(String raw) {
        if (raw == null || raw.isEmpty() || raw.length() > MAX_INPUT || UNSAFE.matcher(raw).find()) return "";
        String text = BREAK.matcher(raw).replaceAll("\n");
        text = TAG.matcher(text).replaceAll("").replace("&nbsp;", " ").replace("&amp;", "&")
                .replace("&quot;", "\"").replace("&#39;", "'");
        text = CONTROL.matcher(text).replaceAll("").replace("\r\n", "\n").replace('\r', '\n')
                .replaceAll("[ \\t]+", " ").replaceAll(" *\\n[ \\n]*", "\n").trim();
        if (text.isEmpty() || text.contains("<") || text.contains(">") || UNSAFE.matcher(text).find()
                || !text.equals(VortexLogManager.redactSensitive(text))) return "";
        if (text.codePointCount(0, text.length()) <= MAX_TEXT) return text;
        return text.substring(0, text.offsetByCodePoints(0, MAX_TEXT - 1)) + "…";
    }
}
