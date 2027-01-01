package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.V2RayHandshake.hasAny;
import static com.github.vortexvpn.tunnel.V2RayHandshake.unique;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/** Only the beginning of a raw HTTP relay may contain another proxy response. */
final class OpenVpnHandoff {
    private static final String HTTP = "HTTP/";
    private static final String[] PAGE_PREFIXES = {
            "<html", "<!doctype html", "<head", "<script", "<body", "<iframe", "<title", "<form"
    };
    private static final int MAX_HEADERS = 4;
    private static final int MAX_BYTES = 16 * 1024;
    private static final int MAX_WAIT_MS = 5_000;

    private OpenVpnHandoff() {}

    // Decode the first downlink only, after the client-to-relay pump has started.
    // Use the pump's own buffer so no bytes read past a header can be lost.
    static int readFirst(InputStream in, Socket socket, byte[] data, int outer, int timeoutMs)
            throws IOException {
        int n = HevSocks5Pipeline.readCoalescedBurst(in, data);
        if (n <= 0 || (data[0] != 'H' && data[0] != '<')) return n;

        int previous = socket.getSoTimeout();
        int budget = Math.min(MAX_WAIT_MS, timeoutMs);
        if (previous > 0) budget = Math.min(previous, budget);
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budget);
        int headers = 0, consumed = 0, scanned = 0, last = 0;
        boolean informational = false;
        try {
            nextHeader:
            while (true) {
                if (n == 0 && !informational) {
                    // A complete reply ends the HTTP deadline. The native session
                    // owns the wait for the first OpenVPN control packet.
                    socket.setSoTimeout(previous);
                    n = HevSocks5Pipeline.readCoalescedBurst(in, data);
                    if (n <= 0) throw failure(outer, last, "closed before OpenVPN data", 0);
                    deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budget);
                }
                if (n > 0 && data[0] == '<') {
                    String start = new String(data, 0, Math.min(16, n), StandardCharsets.ISO_8859_1)
                            .toLowerCase(Locale.ROOT);
                    boolean partial = false;
                    for (String tag : PAGE_PREFIXES) {
                        if (start.startsWith(tag)) throw failure(outer, last, "unexpected page", 0);
                        if (tag.startsWith(start)) partial = true;
                    }
                    if (!partial) {
                        if (informational) throw failure(outer, last, "missing final response", 0);
                        return n;
                    }
                    scanned = n;
                }
                for (; scanned < n; scanned++) {
                    if (scanned < HTTP.length() && data[scanned] != HTTP.charAt(scanned)) {
                        if (informational) throw failure(outer, last, "missing final response", 0);
                        // Preserve the complete first packet. Never search inside binary traffic.
                        return n;
                    }
                    if (consumed + scanned >= MAX_BYTES || headers >= MAX_HEADERS) {
                        throw failure(outer, last, "response limit exceeded", 0);
                    }
                    if (scanned == 0) last = 0;
                    if (scanned < 3 || data[scanned] != '\n' || data[scanned - 1] != '\r') continue;
                    if (last == 0) {
                        try {
                            last = LocalTunnelEngine.responseStatus(
                                    new String(data, 0, scanned + 1, StandardCharsets.ISO_8859_1));
                        } catch (TunnelException malformed) {
                            throw failure(outer, 0, "invalid status", 0);
                        }
                    }
                    if (data[scanned - 2] != '\n' || data[scanned - 3] != '\r') continue;

                    int end = scanned + 1;
                    String header = new String(data, 0, end, StandardCharsets.ISO_8859_1);
                    try {
                        validate(header, last);
                    } catch (TunnelException invalid) {
                        throw failure(outer, last, "rejected", invalid.retryAfterMs);
                    }
                    informational = last < 200 && last != 101;
                    VortexLogManager.log("OpenVPN", "Relay HTTP " + last + " after HTTP " + outer
                            + ", awaiting native session");
                    headers++;
                    consumed += end;
                    n -= end;
                    System.arraycopy(data, end, data, 0, n);
                    scanned = 0;
                    continue nextHeader;
                }

                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw failure(outer, last, "incomplete response", 0);
                if (n == data.length) throw failure(outer, last, "response limit exceeded", 0);
                socket.setSoTimeout((int) Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remaining)));
                int read = in.read(data, n, data.length - n);
                if (read < 0) throw failure(outer, last, "premature end of stream", 0);
                n += read;
            }
        } catch (SocketTimeoutException timeout) {
            throw failure(outer, last, "incomplete response", 0);
        } catch (Failure failed) {
            throw failed;
        } catch (IOException closed) {
            throw failure(outer, last, "connection closed", 0);
        } finally {
            if (!socket.isClosed() && socket.getSoTimeout() != previous) socket.setSoTimeout(previous);
        }
    }

    // This is the only exception whose diagnostic may cross into the user log.
    static final class Failure extends TunnelException {
        private Failure(ErrorCode code, String message, int status, long retry) {
            super(code, message, status, retry);
        }
    }

    private static Failure failure(int outer, int status, String reason, long retry) {
        ErrorCode error = status == 403 ? ErrorCode.PAYLOAD_HTTP_FORBIDDEN
                : LocalTunnelEngine.rejectedStageCode(status);
        String label = status == 0 ? "HTTP response" : "HTTP " + status;
        return new Failure(error, "Relay " + label + " after HTTP " + outer + " (" + reason + ")",
                status, retry);
    }

    private static void validate(String header, int status) throws TunnelException {
        if (status >= 300) throw LocalTunnelEngine.rejectedStage(status, header);
        OpenVpnPayload.requireOpenStream(header, status);
        OpenVpnPayload.validateHandoff(header, status);
        String connection = unique(header, "Connection");
        unique(header, "Proxy-Connection");
        String upgrade = unique(header, "Upgrade");
        if (hasAny(header, "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
                "Content-Encoding", "Content-Range", "Trailer")) {
            throw LocalTunnelEngine.rejectedStage(status, header);
        }
        if (status == 101 && header.startsWith("HTTP/1.1 ")
                && LocalTunnelEngine.containsHeaderToken(connection, "upgrade")
                && ("websocket".equalsIgnoreCase(upgrade) || "tcp".equalsIgnoreCase(upgrade)
                || "openvpn".equalsIgnoreCase(upgrade))) return;
        if (upgrade == null) {
            if (status == 100 || status == 102 || status == 103) return;
            if (status == 200 && "Connection established".equalsIgnoreCase(
                    header.substring(12, header.indexOf("\r\n")).trim())) return;
        }
        throw LocalTunnelEngine.rejectedStage(status, header);
    }
}
