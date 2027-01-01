package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.rejectedStage;
import static com.github.vortexvpn.tunnel.V2RayHandshake.checkEmptyTunnelResponse;
import static com.github.vortexvpn.tunnel.V2RayHandshake.hasAny;
import static com.github.vortexvpn.tunnel.V2RayHandshake.unique;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.HandshakeResult;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;

/** Negotiate the outer stream. Only the native OpenVPN session can authenticate it. */
final class OpenVpnPayload {
    private OpenVpnPayload() {}

    // Observe only unambiguous wrong-service prefixes in the first read.
    // Never consume a byte, infer authentication, or log peer-provided text.
    static String unexpectedProtocol(byte[] b, int n) {
        if (n >= 4 && b[0] == 'S' && b[1] == 'S' && b[2] == 'H' && b[3] == '-') {
            return "Relay returned an SSH banner instead of OpenVPN";
        }
        if (n >= 5 && b[0] == 'H' && b[1] == 'T' && b[2] == 'T' && b[3] == 'P' && b[4] == '/') {
            return "Relay returned HTTP instead of OpenVPN";
        }
        return null;
    }

    // Keep write boundaries separate from HTTP request boundaries. In particular,
    // a split in the middle of a header must never wait for a server response.
    private static List<String> stages(String payload) throws IOException {
        if (payload.indexOf('\001') >= 0 || payload.indexOf('\002') >= 0) throw V2RayTemplate.invalid();
        Matcher split = LocalTunnelEngine.SPLITS.matcher(payload);
        StringBuffer marked = new StringBuffer();
        while (split.find()) {
            String token = split.group().toLowerCase(Locale.ROOT);
            boolean pause = token.equals("[delay]") || token.equals("[delay_split]") || token.equals("[split_delay]");
            split.appendReplacement(marked, pause ? V2RayTemplate.PAUSE : V2RayTemplate.FLUSH);
        }
        return V2RayTemplate.splitStages(split.appendTail(marked).toString());
    }

    static HandshakeResult exchange(String payload, InputStream in, V2RayTemplate.Writer out,
            V2RayTemplate.Delay delay, boolean verbose) throws IOException, InterruptedException {
        List<String> requests = stages(payload);
        for (int i = 0; i < requests.size(); i++) {
            String stage = requests.get(i);
            String request = V2RayTemplate.unmarked(stage).trim() + "\r\n\r\n";
            V2RayTemplate.send(stage, i > 0, out, delay);
            Response response = readResponse(in);
            String header = response.header;
            int code = response.code;
            int number = i + 1;
            if (verbose) VortexLogManager.log("HTTP", "Server response [" + number + "/" + requests.size() + "] " + code);
            boolean explicitWebSocket = request.toLowerCase(Locale.ROOT).contains("sec-websocket")
                    && unique(request, "Sec-WebSocket-Key") != null && unique(request, "Sec-WebSocket-Version") != null;
            if (explicitWebSocket && code / 100 == 2) {
                throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Missing WebSocket acceptance", code, 0L);
            }

            // A one-header listener forwards every subsequent byte to OpenVPN.
            // Never pipeline the next HTTP request into its binary control channel.
            boolean last = number == requests.size();
            boolean connect = V2RayPayload.isConnect(request);
            if (code == 101 || (code >= 200 && code <= 203 && (last || connect
                    || header.substring(12, header.indexOf("\r\n")).trim().equalsIgnoreCase("Connection established")))) {
                validateHandoff(header, code);
                boolean framed = code == 101 && websocket(request, header, explicitWebSocket);
                String state = framed ? "RFC6455_VERIFIED" : code == 101 ? "RAW_101_UPGRADE" : "RAW_STREAM";
                return new HandshakeResult(framed, code, header.substring(0, 8),
                        "PAYLOAD_" + number, state, number, header);
            }
            if (last || connect || (code / 100 != 2 && code != 404 && code != 409)) {
                throw rejectedStage(code, header);
            }
            V2RayHandshake.drainIntermediate(in, header, code, request.regionMatches(true, 0, "HEAD ", 0, 5), false);
        }
        throw V2RayTemplate.invalid();
    }

    private record Response(String header, int code) {}

    private static Response readResponse(InputStream in) throws IOException {
        for (int i = 0; i < 9; i++) {
            String header = LocalTunnelEngine.readSingleHttpHeader(in);
            int code = LocalTunnelEngine.responseStatus(header);
            requireOpenStream(header, code);
            if (code == 101 || code >= 200) return new Response(header, code);
            checkEmptyTunnelResponse(header);
        }
        throw new TunnelException(ErrorCode.PROXY_CONNECT_REJECTED, "Too many informational replies");
    }

    static HandshakeResult readConnectResponse(InputStream in) throws IOException {
        Response reply = readResponse(in);
        if (reply.code < 200 || reply.code > 203) throw rejectedStage(reply.code, reply.header);
        validateHandoff(reply.header, reply.code);
        return new HandshakeResult(false, reply.code, reply.header.substring(0, 8),
                "PROXY", "PENDING_CORE_AUTH", 1, reply.header);
    }

    static void requireOpenStream(String header, int code) throws TunnelException {
        if (LocalTunnelEngine.closesConnection(header)
                || hasAny(header, "Proxy-Authenticate", "WWW-Authenticate", "Location",
                        "Retry-After", "Proxy-Status", "CF-Mitigated", "Refresh")) {
            throw rejectedStage(code, header);
        }
    }

    static void validateHandoff(String header, int code) throws TunnelException {
        checkEmptyTunnelResponse(header);
        String type = unique(header, "Content-Type");
        if (type != null && !type.equalsIgnoreCase("application/octet-stream")) {
            throw rejectedStage(code, header);
        }
    }

    private static boolean websocket(String request, String header, boolean explicit) throws TunnelException {
        // Plain TCP listeners also use 101 and Upgrade: websocket. Only the
        // response to this exact request's nonce negotiates RFC 6455 framing.
        if (!header.startsWith("HTTP/1.1 ") || hasAny(header, "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions")) {
            throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Unsupported WebSocket upgrade", 101, 0L);
        }
        if (unique(header, "Sec-WebSocket-Accept") == null) {
            if (explicit) throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Missing WebSocket acceptance", 101, 0L);
            return false;
        }
        String key = unique(request, "Sec-WebSocket-Key");
        if (!request.startsWith("GET ") || key == null || !key.matches("[A-Za-z0-9+/]{22}==")
                || !"13".equals(unique(request, "Sec-WebSocket-Version"))
                || !LocalTunnelEngine.containsHeaderToken(unique(request, "Connection"), "upgrade")
                || !LocalTunnelEngine.containsHeaderToken(unique(request, "Upgrade"), "websocket")) {
            throw new TunnelException(ErrorCode.WS_UPGRADE_REJECTED, "Unexpected WebSocket response", 101, 0L);
        }
        LocalTunnelEngine.validateWebSocketUpgrade(header, LocalTunnelEngine.computeWebSocketAccept(key));
        return true;
    }
}
