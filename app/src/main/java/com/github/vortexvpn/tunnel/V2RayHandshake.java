package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.rejectedStage;
import static com.github.vortexvpn.tunnel.PayloadHttp.checkEmptyTunnelResponse;
import static com.github.vortexvpn.tunnel.PayloadHttp.hasAny;
import static com.github.vortexvpn.tunnel.PayloadHttp.persistent;
import static com.github.vortexvpn.tunnel.PayloadHttp.unique;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.HandshakeResult;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.PayloadHttp.StageFailure;

import java.io.IOException;
import java.io.InputStream;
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

            PayloadInput.beginResponse(in);
            var response = PayloadHttp.readResponse(in);
            String header = response.header();
            int code = response.code();
            if (LocalTunnelEngine.closesConnection(header)) {
                if (nativeHttp) throw new StageFailure(i, requests.stages.size(), code, header, "connection not reusable");
                throw rejectedStage(code, header);
            }
            if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1) + " response " + code);
            // Each final response consumes exactly the request already written.
            // Never scan an error body (or later unsolicited bytes) for an upgrade.
            boolean page = PayloadHttp.isResourcePage(code, header);
            if (page || (nativeHttp && (code == 400 || code == 403 || PayloadHttp.redirect(code)))) {
                if (!requests.anonymousListener() && !(page && requests.direct())) {
                    throw new StageFailure(i, requests.stages.size(), code, header, "no independent request pending");
                }
                String stop = PayloadHttp.resourceFailure(requests.stages, i, request, header, code, in,
                        authority -> requests.configuredHost(authority, page));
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
                PayloadHttp.requireOpenStream(header, code);
                if ((requests.anonymousListener() || requests.direct())
                        && !connect && isRelayAcknowledgement(request, header)) {
                    PayloadHttp.validateHandoff(header, code);
                    return readRelayConfirmation(in, i, requests.stages.size(), verbose);
                }
                LocalTunnelEngine.validatePrefaceResponse(header, code);
                return ready(code, i, header);
            }
            if (proxyOnly) {
                if (!validConnect(code)) throw rejectedStage(code, header);
                PayloadHttp.requireOpenStream(header, code);
                checkEmptyTunnelResponse(header);
                stageCompleted.accept(i + 1);
                continue;
            }
            if ((connect && validConnect(code)) || response.established()) {
                PayloadHttp.requireOpenStream(header, code);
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
                PayloadHttp.drainIntermediate(in, header, code, request.trim().regionMatches(true, 0, "HEAD ", 0, 5), false);
            } catch (IOException incomplete) {
                if (verbose) VortexLogManager.log("Payload", "Stage " + (i + 1)
                        + " stopped on an unsafe or incomplete HTTP body");
                throw new TunnelException(PROXY_CONNECT_REJECTED, "Invalid intermediate reply", code, 0, incomplete);
            }
            stageCompleted.accept(i + 1);
        }
        throw V2RayTemplate.invalid();
    }

    private static boolean validConnect(int code) {
        return code / 100 == 2 && code != 204 && code != 205 && code != 206;
    }

    // A raw listener may acknowledge the request with an empty, non-upgrading
    // 101. Only a separate, explicit CONNECT confirmation can finish that pair.
    // A real Upgrade takes the normal path and leaves every native byte intact.
    private static boolean isRelayAcknowledgement(String request, String header) throws TunnelException {
        return header.startsWith("HTTP/1.1 ") && "0".equals(unique(header, "Content-Length"))
                && !hasAny(request, "Authorization", "Proxy-Authorization", "Sec-WebSocket-Key",
                           "Sec-WebSocket-Version", "Cookie")
                && !hasAny(header, "Upgrade", "Content-Type", "Content-Encoding", "Content-Range", "Trailer",
                           "Set-Cookie", "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions")
                && persistent(header);
    }

    private static HandshakeResult readRelayConfirmation(InputStream in, int index, int total, boolean verbose)
            throws IOException {
        var response = PayloadHttp.readResponse(in);
        String header = response.header();
        int code = response.code();
        if (!response.established() || !persistent(header)
                || hasAny(header, "Upgrade", "Content-Encoding", "Content-Range", "Trailer", "Set-Cookie",
                          "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions")) {
            throw new StageFailure(index, total, code, header, "no relay confirmation");
        }
        PayloadHttp.requireOpenStream(header, code);
        PayloadHttp.validateHandoff(header, code);
        if (verbose) VortexLogManager.log("Payload", "Relay HTTP 200 after HTTP 101, awaiting native session");
        return ready(code, index, header);
    }

    private static HandshakeResult ready(int status, int index, String headers) {
        return new HandshakeResult(false, status, headers.substring(0, 8),
                "PAYLOAD_" + (index + 1), "PENDING_CORE_AUTH", index + 1, headers);
    }
}
