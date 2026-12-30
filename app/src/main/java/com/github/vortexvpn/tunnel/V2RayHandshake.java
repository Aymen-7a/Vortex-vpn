package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.rejectedStage;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PAYLOAD_HTTP_FORBIDDEN;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.HandshakeResult;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.function.IntConsumer;
import java.util.regex.Pattern;

/** Negotiate only the outer HTTP hop. The native client still must authenticate and pass data. */
final class V2RayHandshake {
    private V2RayHandshake() {}

    static HandshakeResult exchange(V2RayPayload.Requests requests, InputStream in,
                                    V2RayTemplate.Writer out, V2RayTemplate.Delay delay,
                                    boolean verbose) throws IOException, InterruptedException {
        return exchange(requests, in, out, delay, verbose, true, ignored -> {});
    }

    static HandshakeResult exchange(V2RayPayload.Requests requests, InputStream in,
                                    V2RayTemplate.Writer out, V2RayTemplate.Delay delay,
                                    boolean verbose, boolean nativeHttp, IntConsumer stageCompleted)
            throws IOException, InterruptedException {
        for (int i = 0; i < requests.stages.size(); i++) {
            String stage = requests.stages.get(i);
            String request = V2RayTemplate.unmarked(stage);
            boolean connect = V2RayPayload.isConnect(request);
            boolean proxyOnly = i == 0 && requests.forwardConnect;
            if (verbose) VortexLogManager.log("Payload", "Sending stage " + (i + 1));
            V2RayTemplate.send(stage, i > 0, out, delay);

            String header;
            int code;
            int information = 0;
            do {
                header = LocalTunnelEngine.readSingleHttpHeader(in);
                code = LocalTunnelEngine.responseStatus(header);
                if (++information > 9 || LocalTunnelEngine.closesConnection(header)) {
                    if (nativeHttp) throw new StageFailure(i, requests.stages.size(), code, header,
                            information > 9 ? "too many informational replies" : "connection not reusable");
                    if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1)
                            + " response " + code + " cannot continue on this socket");
                    throw rejectedStage(code, header);
                }
            } while (code < 200 && code != 101);
            if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1) + " response " + code);
            // Each final response consumes exactly the request already written.
            // Never scan an error body (or later unsolicited bytes) for an upgrade.
            if (nativeHttp && needsResourceCheck(code, header)) {
                String stop = resourceFailure(requests, i, request, header, code, in);
                if (stop != null) throw new StageFailure(i, requests.stages.size(), code, header, stop);
                if (verbose) VortexLogManager.log("Payload",
                        "Resource response complete. Sending the next configured request");
                stageCompleted.accept(i + 1);
                continue;
            }
            // The listener strips exactly one header. Do not send a second one
            // after it has opened the stream, including when a proxy URI points
            // directly at that listener and its CONNECT already received 101.
            if (code == 101) {
                LocalTunnelEngine.validatePrefaceResponse(header, code);
                return ready(code, i, header);
            }
            if (proxyOnly) {
                if (!validConnect(code)) throw rejectedStage(code, header);
                checkEmptyTunnelResponse(header);
                stageCompleted.accept(i + 1);
                continue;
            }
            if (connect && validConnect(code)) {
                checkEmptyTunnelResponse(header);
                return ready(code, i, header);
            }
            if (code == 200 && header.substring(12, header.indexOf("\r\n")).trim()
                    .equalsIgnoreCase("Connection established")) {
                checkEmptyTunnelResponse(header);
                return ready(code, i, header);
            }

            // A conflict belongs to this request only. Do not follow redirects
            // or scan the body for a status. Continue only on a reusable socket
            // with another authored request and a complete, bounded reply.
            boolean last = i + 1 == requests.stages.size();
            if (last || connect || (code / 100 != 2 && code != 404 && !(nativeHttp && code == 409))
                    || unique(header, "Proxy-Authenticate") != null
                    || unique(header, "WWW-Authenticate") != null
                    || unique(header, "Location") != null) {
                if (nativeHttp) throw new StageFailure(i, requests.stages.size(), code, header,
                        last ? "no tunnel handoff" : "request rejected");
                throw rejectedStage(code, header);
            }
            if (nativeHttp && hasAny(header, "Retry-After", "Proxy-Status", "CF-Mitigated", "Refresh")) {
                throw new StageFailure(i, requests.stages.size(), code, header, "policy or cooldown");
            }
            if (code == 409 && unique(header, "Retry-After") != null) {
                throw new TunnelException(PROXY_CONNECT_REJECTED, "Conflict with cooldown",
                        code, LocalTunnelEngine.parseRetryAfterMs(header));
            }
            try {
                drainIntermediate(in, header, code, request.trim().regionMatches(true, 0, "HEAD ", 0, 5), false);
            } catch (IOException incomplete) {
                if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1)
                        + " stopped on an unsafe or incomplete HTTP body");
                throw new TunnelException(PROXY_CONNECT_REJECTED, "Invalid intermediate reply", code, 0, incomplete);
            }
            stageCompleted.accept(i + 1);
        }
        throw invalid();
    }

    private static boolean validConnect(int code) {
        return code / 100 == 2 && code != 204 && code != 205 && code != 206;
    }

    // Only fixed local reasons and numbers can reach the connection log.
    static final class StageFailure extends TunnelException {
        private StageFailure(int index, int total, int status, String header, String reason) {
            super(status == 403 ? PAYLOAD_HTTP_FORBIDDEN : LocalTunnelEngine.rejectedStageCode(status),
                    "Stage " + (index + 1) + "/" + total + " HTTP " + status + " (" + reason + ")",
                    status, LocalTunnelEngine.parseRetryAfterMs(header));
        }
    }

    private static boolean redirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static boolean needsResourceCheck(int code, String header) throws TunnelException {
        if (code == 400 || code == 403 || redirect(code)) return true;
        if (code != 200 && code != 404 && code != 409) return false;
        String type = unique(header, "Content-Type");
        return type != null && type.toLowerCase(Locale.ROOT).contains("html");
    }

    // A separate, anonymous GET or HEAD can finish with its own status.
    // Never follow Location, retry the resource or change the socket target.
    private static String resourceFailure(V2RayPayload.Requests requests, int index, String request,
                                          String header, int status, InputStream in) {
        if (index + 1 >= requests.stages.size() || !requests.anonymousListener()
                || (status == 403 && index != 0)) {
            return "no independent request pending";
        }
        try {
            String next = V2RayTemplate.unmarked(requests.stages.get(index + 1));
            String path = resourcePath(requests, request, true);
            String service = resourcePath(requests, next, false);
            if (path == null || service == null || path.equalsIgnoreCase(service)) {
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
    private static boolean validAuthority(String authority) {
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

    private static String resourcePath(V2RayPayload.Requests requests, String request, boolean preliminary)
            throws TunnelException {
        int end = request.indexOf("\r\n");
        if (end < 0) return null;
        String[] parts = request.substring(0, end).split(" ", -1);
        String authority = unique(request, "Host");
        if (parts.length != 3 || !parts[2].equals("HTTP/1.1") || !parts[0].matches("[A-Za-z][A-Za-z0-9_-]*")
                || parts[0].equalsIgnoreCase("CONNECT")
                || !(preliminary ? validAuthority(authority) : requests.configuredHost(authority))
                || hasAny(request, "Authorization", "Proxy-Authorization", "Cookie", "Content-Length",
                          "Transfer-Encoding", "Expect", "Proxy-Connection")) return null;
        if (preliminary && (!(parts[0].equals("GET") || parts[0].equals("HEAD")) || !persistent(request)
                || hasAny(request, "Upgrade", "Sec-WebSocket-Key"))) return null;
        int query = parts[1].indexOf('?');
        String path = query < 0 ? parts[1] : parts[1].substring(0, query);
        return path.matches("/[A-Za-z0-9._~/-]*") && !path.contains("//")
                && !path.contains("/.") ? path : null;
    }

    private static boolean persistent(String header) throws TunnelException {
        String value = unique(header, "Connection");
        String proxy = unique(header, "Proxy-Connection");
        return (value == null || value.equalsIgnoreCase("keep-alive"))
                && (proxy == null || proxy.equalsIgnoreCase("keep-alive"));
    }

    private static boolean hasAny(String text, String... names) throws TunnelException {
        for (String line : text.substring(text.indexOf("\r\n") + 2).split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon < 1 || line.charAt(0) <= ' ') throw invalid();
            String field = line.substring(0, colon).trim();
            for (String name : names) if (field.equalsIgnoreCase(name)) return true;
        }
        return false;
    }

    private static HandshakeResult ready(int status, int index, String headers) {
        return new HandshakeResult(false, status, headers.substring(0, 8),
                "PAYLOAD_" + (index + 1), "PENDING_CORE_AUTH", index + 1, headers);
    }

    private static TunnelException invalid() {
        return new TunnelException(PROXY_CONNECT_REJECTED, "Ambiguous or incomplete proxy reply");
    }

    private static String unique(String headers, String name) throws TunnelException {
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

    private static void checkEmptyTunnelResponse(String header) throws TunnelException {
        String length = unique(header, "Content-Length");
        String type = unique(header, "Content-Type");
        if ((length != null && !length.equals("0")) || unique(header, "Transfer-Encoding") != null
                || (type != null && type.toLowerCase(Locale.ROOT).contains("text/html"))) {
            throw invalid();
        }
    }

    private static final class UnsafeResource extends IOException {}

    private static void drainIntermediate(InputStream in, String headers, int status, boolean head,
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
            for (int chunks = 0; ; chunks++) {
                if (chunks > 256) throw invalid();
                String chunk = line(data);
                String hex = resource ? chunk : chunk.split(";", 2)[0].trim();
                if (!hex.matches("[0-9a-fA-F]{1,6}")) throw invalid();
                int n = Integer.parseInt(hex, 16);
                if (n == 0) {
                    int trailers = 0;
                    while (!line(data).isEmpty()) if (resource || ++trailers > 32) throw invalid();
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
