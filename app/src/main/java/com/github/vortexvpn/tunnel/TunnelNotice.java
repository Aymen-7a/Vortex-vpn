package com.github.vortexvpn.tunnel;

import android.text.SpannableStringBuilder;
import android.text.SpannedString;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Untrusted, session-only display text. Notices have no role in authentication or routing. */
final class TunnelNotice {
    private TunnelNotice() {}

    private static final int MAX_INPUT = 4096;
    private static final int MAX_HTML = 8192;
    private static final int MAX_TEXT = 640;
    private static final Pattern UNSAFE = Pattern.compile(
            "(?i)<\\s*(?:script|style|iframe|form|input|img|object|html|!doctype)\\b"
                    + "|SSH-[12]\\.|HTTP/\\d|Authorization\\s*:|(?:password|passwd|token|secret|cookie|username)\\s*[:=]"
                    + "|-----BEGIN|://|\\b[^\\s:@]+:[^\\s@]+@");
    // Match the visible label after HTML/entity decoding, including common Arabic account notices.
    private static final Pattern ACCOUNT = Pattern.compile(
            "(?i)^(?:login|user)\\b|\\b(?:login|user)\\s*[:=：]|\\b(?:user[ _-]?(?:name|id)|"
                    + "pass(?:word|wd|code)?|pwd|token|secret|cookie|"
                    + "authorization|bearer|otp|(?:api|private|access)[ _-]?key)\\b"
                    + "|(?:اسم\\s*)?المستخدم|كلم[ةه]\\s*(?:ال)?(?:مرور|سر)|الرمز\\s*السري|اليوزر|الباسورد");
    private static final Pattern SINGLE_VALUE = Pattern.compile("[^\\s:=：]+");
    private static final Pattern LABEL_END = Pattern.compile("[\\s:=：-]*");
    private static final Pattern KEY_BLOCK = Pattern.compile(
            "(?i)-----\\s*(?:BEGIN|END)|</?(?:auth-user-pass|ca|cert|key|tls-auth|tls-crypt(?:-v2)?)>");
    private static final Pattern OPAQUE = Pattern.compile(
            "(?:[A-Za-z0-9_+/=-]{32,}|\\b[^\\s@]+@[^\\s@]+\\.[^\\s@]+)");
    private static final Pattern LOG_PREFIX = Pattern.compile("^\\[\\d\\d:\\d\\d:\\d\\d]\\s*\\[");
    private static final Pattern BREAK = Pattern.compile("(?i)<(?:br\\s*/?|/p|/div|/center)\\s*>");
    private static final Pattern TAG = Pattern.compile("<[^<>]{1,256}>");
    private static final Pattern CONTROL = Pattern.compile(
            "\\x1b\\[[0-9;]*[a-zA-Z]|[\\p{Cf}\\p{Cc}&&[^\\n\\r\\t]]");

    // Called only for a validated HTTP tunnel opening. Read the status line
    // and explicit message fields, never cookies, arbitrary headers or a body.
    static String proxy(String header) {
        return proxyDisplay(header).toString();
    }

    static CharSequence proxyDisplay(String header) {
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
        String source = raw;
        if (StandardCharsets.ISO_8859_1.newEncoder().canEncode(raw)) {
            String utf8 = new String(raw.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
            if (utf8.indexOf('\uFFFD') < 0) source = utf8;
        }
        // Keep the strict status-line policy. Only explicit notice headers may wrap
        // a greeting in a full HTML document, never an arbitrary HTTP body.
        if (field == null && plain(source).isEmpty()) return "";
        CharSequence message = serverMessage(source, null);
        return switch (message.toString().toLowerCase(Locale.ROOT)) {
            case "ok", "connection established", "connection successful", "switching protocols",
                    "websocket protocol handshake", "web socket protocol handshake", "upgrade" -> "";
            default -> message;
        };
    }

    /** Discard markup before checking visible text. CSS and link targets are never displayed. */
    static CharSequence serverMessage(String raw, String password) {
        if (raw == null || raw.isEmpty() || raw.length() > MAX_HTML
                || (raw.length() > MAX_INPUT && !TAG.matcher(raw).find()) || KEY_BLOCK.matcher(raw).find()) return "";
        try {
            String body = raw.replaceFirst("(?i)^\\s*<!doctype\\s+html[^>]*>", "");
            return safeLines(com.github.vortexvpn.ui.SafeRichText.render(body), password);
        } catch (RuntimeException malformed) {
            // A malformed notice must never fail an otherwise valid login.
            return "";
        }
    }

    // Both proxy parsers produce an HTTP Basic header. A server may echo just
    // the encoded value, too short to match the general opaque-token filter.
    static String basicToken(String header) {
        return header != null && header.startsWith("Basic ") ? header.substring(6) : header;
    }

    /** Only safe rows, preserving the formatting spans of the original greeting. */
    static CharSequence safeLines(CharSequence rendered, String... credentials) {
        if (rendered == null || rendered.length() == 0) return "";
        String visible = rendered.toString();
        if (visible.length() > MAX_HTML || KEY_BLOCK.matcher(visible).find()) return "";
        // Normalize each account once, not once per line while completing a handshake.
        String normalizedVisible = normalized(visible);
        String joined = normalizedVisible.replace("\n", "").replace("\r", "");
        List<String> secrets = new ArrayList<>(credentials.length);
        for (String credential : credentials) {
            if (credential == null || credential.isEmpty()) continue;
            String value = normalized(credential);
            if (value.isEmpty()) continue;
            if (splitAcrossRows(normalizedVisible, joined, value)) return "";
            secrets.add(value);
        }
        SpannableStringBuilder out = new SpannableStringBuilder();
        boolean skipValue = false;
        int start = 0;
        while (start < visible.length()) {
            int end = visible.indexOf('\n', start);
            if (end < 0) end = visible.length();
            String row = visible.substring(start, end);
            String check = normalized(row);
            if (!check.isEmpty()) {
                var label = ACCOUNT.matcher(check);
                boolean account = label.find();
                // A credential can end in a word such as "-pass". Hide that row,
                // but only let an actual or ambiguous label hide the next row too.
                boolean knownValue = account && label.start() > 0 && label.end() == check.length()
                        && secrets.contains(check) && SINGLE_VALUE.matcher(check).matches();
                boolean valueFollows = account && !knownValue
                        && LABEL_END.matcher(check).region(label.end(), check.length()).matches();
                if (!skipValue && !account && !LOG_PREFIX.matcher(check).find()
                        && !OPAQUE.matcher(check).find() && !plain(check).isEmpty()
                        && !containsCredential(check, secrets)) {
                    if (out.length() != 0) out.append('\n');
                    out.append(rendered, start, end);
                }
                skipValue = valueFollows;
            }
            start = end + 1;
        }
        if (out.length() == 0) return "";
        return new SpannedString(out);
    }

    /** Apply only after removing actual account values, including those across the cut point. */
    static CharSequence bounded(CharSequence safe) {
        if (Character.codePointCount(safe, 0, safe.length()) <= MAX_TEXT) return safe;
        SpannableStringBuilder out = new SpannableStringBuilder(safe);
        int cut = Character.offsetByCodePoints(out, 0, MAX_TEXT - 1);
        out.delete(cut, out.length()).append("…");
        return new SpannedString(out);
    }

    private static String normalized(String text) {
        return CONTROL.matcher(Normalizer.normalize(text, Normalizer.Form.NFKC)).replaceAll("")
                .trim().toLowerCase(Locale.ROOT);
    }

    // Joining rows must never reveal an extra occurrence, even if a different
    // row already echoed the same value intact. Include overlapping matches.
    private static boolean splitAcrossRows(String text, String joined, String value) {
        if (value.length() < 2 || text.length() == joined.length()) return false;
        int intact = -1;
        for (int i = joined.indexOf(value); i >= 0; i = joined.indexOf(value, i + 1)) {
            intact = text.indexOf(value, intact + 1);
            if (intact < 0) return true;
        }
        return false;
    }

    private static boolean containsCredential(String check, List<String> secrets) {
        for (String secret : secrets) if (check.contains(secret)) return true;
        return false;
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
