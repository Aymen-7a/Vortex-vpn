package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.rejectedStage;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.HandshakeResult;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.function.IntConsumer;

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
                    if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1)
                            + " response " + code + " cannot continue on this socket");
                    throw rejectedStage(code, header);
                }
            } while (code < 200 && code != 101);
            if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1) + " response " + code);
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
                throw rejectedStage(code, header);
            }
            if (code == 409 && unique(header, "Retry-After") != null) {
                throw new TunnelException(PROXY_CONNECT_REJECTED, "Conflict with cooldown",
                        code, LocalTunnelEngine.parseRetryAfterMs(header));
            }
            try {
                drainIntermediate(in, header, code, request.trim().regionMatches(true, 0, "HEAD ", 0, 5));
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

    private static HandshakeResult ready(int status, int index, String headers) {
        return new HandshakeResult(false, status, headers.substring(0, 8),
                "PAYLOAD_" + (index + 1), "PENDING_CORE_AUTH", index + 1);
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

    private static void drainIntermediate(InputStream in, String headers, int status, boolean head) throws IOException {
        String encoding = unique(headers, "Transfer-Encoding");
        String size = unique(headers, "Content-Length");
        String type = unique(headers, "Content-Type");
        if (type != null && type.toLowerCase(Locale.ROOT).contains("text/html")) throw invalid();
        if (size != null && encoding != null) throw invalid();
        if (head) return;
        if (status == 204 || status == 205) {
            checkEmptyTunnelResponse(headers);
            return;
        }
        DataInputStream data = new DataInputStream(in);
        byte[] buffer;
        int used = 0;
        if (encoding != null && encoding.equalsIgnoreCase("chunked")) {
            buffer = new byte[LocalTunnelEngine.MAX_STAGE_BODY_DRAIN_BYTES];
            for (int chunks = 0; ; chunks++) {
                if (chunks > 256) throw invalid();
                String hex = line(data).split(";", 2)[0].trim();
                if (!hex.matches("[0-9a-fA-F]{1,6}")) throw invalid();
                int n = Integer.parseInt(hex, 16);
                if (n == 0) {
                    int trailers = 0;
                    while (!line(data).isEmpty()) if (++trailers > 32) throw invalid();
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
            if (used == 0) return;
            buffer = new byte[used];
            data.readFully(buffer, 0, used);
        }
        if (used > 0 && LocalTunnelEngine.isContaminatedChallengeOrHtmlPayload(buffer, 0, used)) throw invalid();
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
