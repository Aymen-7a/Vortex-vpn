package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.rejectedStage;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PAYLOAD_HTTP_FORBIDDEN;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/** HTTP/1.x boundaries on a staged payload socket, before the native protocol takes over. */
final class PayloadHttp {
    private PayloadHttp() {}

    // Only fixed local reasons and numbers can reach the connection log.
    static final class StageFailure extends TunnelException {
        StageFailure(int index, int total, int status, String header, String reason) {
            super(status == 403 ? PAYLOAD_HTTP_FORBIDDEN : LocalTunnelEngine.rejectedStageCode(status),
                    "Stage " + (index + 1) + "/" + total + " HTTP " + status + " (" + reason + ")",
                    status, LocalTunnelEngine.parseRetryAfterMs(header));
        }
    }

    record Response(String header, int code) {
        boolean established() {
            return code == 200 && "Connection established".equalsIgnoreCase(
                    header.substring(12, header.indexOf("\r\n")).trim());
        }
    }

    static Response readResponse(InputStream in) throws IOException {
        for (int i = 0; i < 9; i++) {
            String header = LocalTunnelEngine.readSingleHttpHeader(in);
            int code = LocalTunnelEngine.responseStatus(header);
            if (code == 101 || code >= 200) return new Response(header, code);
            requireOpenStream(header, code);
            checkEmptyTunnelResponse(header);
        }
        throw new TunnelException(PROXY_CONNECT_REJECTED, "Too many informational replies");
    }

    static void requireOpenStream(String header, int code) throws TunnelException {
        if (LocalTunnelEngine.closesConnection(header)
                || hasAny(header, "Proxy-Authenticate", "WWW-Authenticate", "Location",
                        "Retry-After", "Proxy-Status", "CF-Mitigated", "Refresh")) {
            throw rejectedStage(code, header);
        }
        unique(header, "Connection");
        unique(header, "Proxy-Connection");
    }

    static void validateHandoff(String header, int code) throws TunnelException {
        checkEmptyTunnelResponse(header);
        String type = unique(header, "Content-Type");
        if (type != null && !type.equalsIgnoreCase("application/octet-stream")) {
            throw rejectedStage(code, header);
        }
    }

    static boolean redirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    static boolean isResourcePage(int code, String header) throws TunnelException {
        if (code != 200 && code != 404 && code != 409) return false;
        String type = unique(header, "Content-Type");
        return type != null && type.toLowerCase(Locale.ROOT).contains("html");
    }

    // A separate, anonymous GET or HEAD can finish with its own status.
    // Never follow Location, retry the resource or change the socket target.
    static String resourceFailure(List<String> stages, int index, String request, String header, int status,
                                  InputStream in, Predicate<String> serviceHost) {
        if (index + 1 >= stages.size() || (status == 403 && index != 0)) {
            return "no independent request pending";
        }
        try {
            String next = V2RayTemplate.unmarked(stages.get(index + 1));
            String path = resourcePath(request, true);
            String service = resourcePath(next, false);
            // A plain resource and the listener's upgrade may both use "/".
            // This exception is limited to inert pages, never a repeated denial.
            if (path == null || service == null || !serviceHost.test(unique(next, "Host"))
                    || (path.equalsIgnoreCase(service)
                        && (!isResourcePage(status, header) || !hasUpgrade(next)))) {
                return "no independent request";
            }
            String location = unique(header, "Location");
            if ((location != null && !redirect(status))
                    || hasAny(header, "Proxy-Authenticate", "WWW-Authenticate", "Proxy-Status", "Retry-After",
                    "Refresh", "Set-Cookie", "CF-Mitigated")) {
                return "access policy or challenge";
            }
            if (!header.startsWith("HTTP/1.1 ") || hasAny(header, "Upgrade", "Content-Encoding", "Trailer")) {
                return "unsupported HTTP response";
            }
            // Fail closed on duplicate connection directives as well as close.
            if (!persistent(header)) return "connection not reusable";
            boolean head = request.startsWith("HEAD ");
            if (!head && !hasAny(header, "Content-Length", "Transfer-Encoding")) return "unknown body length";
            drainIntermediate(in, header, status, head, true);
            // No subsequent request has been sent yet.
            if (in.available() != 0) return "unexpected data after response";
            return null;
        } catch (java.io.EOFException truncated) {
            return "truncated response body";
        } catch (java.net.SocketTimeoutException timeout) {
            return "response body timed out";
        } catch (UnsafeResource unsafePage) {
            return "policy or unrecognized resource page";
        } catch (IOException unsafe) {
            return "invalid response framing or content";
        }
    }

    // A resource can have its own HTTP authority. This only checks syntax and
    // does no DNS lookup. The next request must still address this profile.
    static boolean validAuthority(String authority) {
        if (authority == null || authority.isEmpty() || authority.length() > 261 || authority.endsWith(":")
                || authority.indexOf('%') >= 0) return false;
        try {
            URI uri = new URI("http://" + authority).parseServerAuthority();
            return uri.getHost() != null && uri.getRawUserInfo() == null && "".equals(uri.getRawPath())
                    && uri.getRawQuery() == null && uri.getRawFragment() == null
                    && uri.getPort() != 0 && uri.getPort() <= 65535;
        } catch (URISyntaxException invalid) {
            return false;
        }
    }

    // Some clients repeat an Upgrade field. An empty field does not change the operation.
    private static boolean hasUpgrade(String request) {
        boolean found = false;
        for (String line : request.split("\r\n")) {
            if (!line.regionMatches(true, 0, "Upgrade:", 0, 8)) continue;
            if (line.substring(8).trim().isEmpty()) return false;
            found = true;
        }
        return found;
    }

    private static String resourcePath(String request, boolean preliminary) throws TunnelException {
        int end = request.indexOf("\r\n");
        if (end < 0) return null;
        String[] parts = request.substring(0, end).split(" ", -1);
        String authority = unique(request, "Host");
        if (parts.length != 3 || !parts[2].equals("HTTP/1.1") || !parts[0].matches("[A-Za-z][A-Za-z0-9_-]*")
                || parts[0].equalsIgnoreCase("CONNECT")
                || (preliminary && !validAuthority(authority))
                || hasAny(request, "Authorization", "Proxy-Authorization", "Cookie", "Content-Length",
                          "Transfer-Encoding", "Expect", "Proxy-Connection")) return null;
        if (preliminary && (!(parts[0].equals("GET") || parts[0].equals("HEAD")) || !persistent(request)
                || hasAny(request, "Upgrade", "Sec-WebSocket-Key"))) return null;
        int query = parts[1].indexOf('?');
        String path = query < 0 ? parts[1] : parts[1].substring(0, query);
        return path.matches("/[A-Za-z0-9._~/-]*") && !path.contains("//")
                && !path.contains("/.") ? path : null;
    }

    static boolean persistent(String header) throws TunnelException {
        String value = unique(header, "Connection");
        String proxy = unique(header, "Proxy-Connection");
        return (value == null || value.equalsIgnoreCase("keep-alive"))
                && (proxy == null || proxy.equalsIgnoreCase("keep-alive"));
    }

    static boolean hasAny(String text, String... names) throws TunnelException {
        for (String line : text.substring(text.indexOf("\r\n") + 2).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon < 1 || line.charAt(0) <= ' ') throw invalid();
            String field = line.substring(0, colon).trim();
            for (String name : names) if (field.equalsIgnoreCase(name)) return true;
        }
        return false;
    }

    private static TunnelException invalid() {
        return new TunnelException(PROXY_CONNECT_REJECTED, "Ambiguous or incomplete proxy reply");
    }

    static String unique(String headers, String name) throws TunnelException {
        String result = null;
        for (String line : headers.substring(headers.indexOf("\r\n") + 2).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon < 1 || line.charAt(0) <= ' ') throw invalid();
            if (!line.substring(0, colon).trim().equalsIgnoreCase(name)) continue;
            if (result != null) throw invalid();
            result = line.substring(colon + 1).trim();
        }
        return result;
    }

    static void checkEmptyTunnelResponse(String header) throws TunnelException {
        String length = unique(header, "Content-Length");
        String type = unique(header, "Content-Type");
        if ((length != null && !length.equals("0")) || unique(header, "Transfer-Encoding") != null
                || (type != null && type.toLowerCase(Locale.ROOT).contains("text/html"))) {
            throw invalid();
        }
    }

    private static final class UnsafeResource extends IOException {}

    static void drainIntermediate(InputStream in, String headers, int status, boolean head,
                                  boolean resource) throws IOException {
        String encoding = unique(headers, "Transfer-Encoding");
        String size = unique(headers, "Content-Length");
        String type = unique(headers, "Content-Type");
        // A page is never a tunnel response or evidence of a native handshake.
        boolean page = type != null && type.toLowerCase(Locale.ROOT).contains("html");
        if (page && (!resource || !type.split(";", 2)[0].trim().equalsIgnoreCase("text/html"))) {
            throw invalid();
        }
        if (encoding != null && (size != null || !encoding.equalsIgnoreCase("chunked"))) throw invalid();
        if (head) return;
        if (status == 204 || status == 205) {
            checkEmptyTunnelResponse(headers);
            return;
        }
        DataInputStream data = new DataInputStream(in);
        byte[] buffer;
        int used = 0;
        if (encoding != null) {
            buffer = new byte[LocalTunnelEngine.MAX_STAGE_BODY_DRAIN_BYTES];
            int metadata = 0;
            for (int chunks = 0; ; chunks++) {
                if (chunks > 256) throw invalid();
                String chunk = line(data);
                metadata += chunk.length() + 2;
                if (metadata > 16 * 1024) throw invalid();
                int n = chunkSize(chunk);
                if (n == 0) {
                    int trailers = 0;
                    String field;
                    while (!(field = line(data)).isEmpty()) {
                        metadata += field.length() + 2;
                        if (resource || ++trailers > 32 || metadata > 16 * 1024 || restrictedTrailer(field)) {
                            throw invalid();
                        }
                    }
                    break;
                }
                if (n > buffer.length - used) throw invalid();
                data.readFully(buffer, used, n);
                used += n;
                if (!line(data).isEmpty()) throw invalid();
            }
        } else {
            if (size == null || !size.matches("[0-9]{1,6}")) throw invalid();
            used = Integer.parseInt(size);
            if (used > LocalTunnelEngine.MAX_STAGE_BODY_DRAIN_BYTES) throw invalid();
            buffer = new byte[used];
            data.readFully(buffer, 0, used);
        }
        if (resource) {
            String text = new String(buffer, 0, used, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
            if (text.indexOf('\0') >= 0 || text.contains("http/") || text.contains("challenge")
                    || text.contains("captcha") || text.contains("cf-chl-") || text.contains("access denied")
                    || text.contains("blocked") || text.contains("authentication required")
                    || (page && !(used == 0 && redirect(status)) && !staticResourcePage(text.trim()))) {
                throw new UnsafeResource();
            }
        }
        if (!page && used > 0 && LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(buffer, 0, used)) {
            throw invalid();
        }
    }

    // Discard only a bounded, inert status document. Never render it, follow
    // links, handle challenges or treat bytes inside the document as HTTP.
    private static final Pattern NON_STATIC_TAG = Pattern.compile(
            "<(?!/?(?:html|head|title|body|center|h[1-6]|p|hr|br|b|strong|div|span|pre|small|em)\\s*/?>"
                    + "|!doctype\\s+html\\s*>|!--)");

    private static final Pattern PRESENTATION = Pattern.compile(
            "\\s(?:lang|dir|bgcolor|align|color)=(?:\"[#a-z0-9-]{1,32}\"|'[#a-z0-9-]{1,32}')");

    private static boolean staticResourcePage(String page) {
        String text = PRESENTATION.matcher(page).replaceAll("");
        if (NON_STATIC_TAG.matcher(text).find()) return false;
        String doctype = "<!doctype html>";
        if (text.startsWith(doctype)) text = text.substring(doctype.length()).trim();
        // Some HTTP servers append padding comments to short status pages.
        int end = text.indexOf("</html>");
        if (!text.startsWith("<html>") || end <= 6) return false;
        int pos = end + 7;
        while (pos < text.length()) {
            if (Character.isWhitespace(text.charAt(pos))) {
                pos++;
            } else if (text.startsWith("<!--", pos)) {
                int close = text.indexOf("-->", pos + 4);
                if (close < 0) return false;
                pos = close + 3;
            } else {
                return false;
            }
        }
        return true;
    }

    // RFC 9112 section 7.1. Only the hex prefix contributes to the byte count.
    // Parse extensions one at a time to keep work bounded on untrusted lines.
    private static final String TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]++";
    private static final Pattern EXTENSION = Pattern.compile(
            "[ \\t]*+;[ \\t]*+" + TOKEN + "(?:[ \\t]*+=[ \\t]*+(?:" + TOKEN
                    + "|\"(?:[\\t !\\x23-\\x5b\\x5d-\\x7e\\x80-\\xff]|\\\\[\\t -~\\x80-\\xff])*+\"))?");

    private static boolean restrictedTrailer(String field) {
        int colon = field.indexOf(':');
        if (colon < 1 || field.charAt(0) <= ' ') return true;
        return switch (field.substring(0, colon).trim().toLowerCase(Locale.ROOT)) {
            case "content-length", "transfer-encoding", "connection", "proxy-connection", "upgrade",
                 "location", "retry-after", "www-authenticate", "proxy-authenticate", "proxy-status",
                 "cf-mitigated", "set-cookie", "content-type", "content-encoding", "refresh" -> true;
            default -> false;
        };
    }

    private static int chunkSize(String text) throws TunnelException {
        int end = 0;
        while (end < text.length() && Character.digit(text.charAt(end), 16) >= 0) end++;
        if (end == 0 || end > 6) throw invalid();
        if (end != text.length()) {
            var extension = EXTENSION.matcher(text);
            int offset = end;
            while (offset < text.length()) {
                if (!extension.region(offset, text.length()).lookingAt()) throw invalid();
                offset = extension.end();
            }
        }
        return Integer.parseInt(text.substring(0, end), 16);
    }

    private static String line(DataInputStream data) throws IOException {
        StringBuilder text = new StringBuilder();
        while (text.length() <= 4096) {
            int c = data.readUnsignedByte();
            if (c == '\r') {
                if (data.readUnsignedByte() != '\n') throw invalid();
                return text.toString();
            }
            if (c == '\n') throw invalid();
            text.append((char) c);
        }
        throw invalid();
    }
}
