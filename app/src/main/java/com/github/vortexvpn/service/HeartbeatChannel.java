package com.github.vortexvpn.service;

import com.github.vortexvpn.tunnel.HeartbeatChecks;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * One non-pipelined HTTPS stream, scoped to a single live verifier. Ordinary
 * user streams never carry these requests. A fresh route is required every
 * minute even if the existing stream is still healthy.
 */
final class HeartbeatChannel {
    enum Response { INVALID, CLOSE, REUSE }

    final Socket wire;
    final Socket tls;
    final HeartbeatChecks owner;
    private final String host;
    private final long created;
    private final BufferedInputStream in;
    private final OutputStream out;

    HeartbeatChannel(Socket wire, Socket tls, String host, HeartbeatChecks owner, long now) throws IOException {
        this.wire = wire;
        this.tls = tls;
        this.host = host;
        this.owner = owner;
        created = now;
        in = new BufferedInputStream(tls.getInputStream());
        out = tls.getOutputStream();
    }

    boolean matches(HeartbeatChecks current, String target, long now) {
        return owner == current && current != null && current.current() && host.equals(target)
                && now >= created && now - created < 60_000L && !wire.isClosed() && !tls.isClosed();
    }

    Response exchange(String path) throws IOException {
        // Never credit a queued response from a previous exchange.
        if (in.available() != 0) return Response.INVALID;
        String request = "GET " + path + " HTTP/1.1\r\nHost: " + host
                + "\r\nUser-Agent: Mozilla/5.0\r\nConnection: "
                + (owner != null ? "keep-alive" : "close") + "\r\n\r\n";
        out.write(request.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        Response response = readResponse(in);
        return in.available() == 0 ? response : Response.INVALID;
    }

    void close() {
        // Closing the underlying socket first also interrupts blocked TLS I/O.
        try { wire.close(); } catch (IOException ignored) {}
        if (tls != wire) try { tls.close(); } catch (IOException ignored) {}
    }

    static Response readResponse(InputStream input) throws IOException {
        boolean status = true;
        boolean reuse = false;
        StringBuilder line = new StringBuilder();
        for (int count = 0; count < 8192; count++) {
            int b = input.read();
            if (b == -1 || b == 0 || b == '\n') return Response.INVALID;
            if (b != '\r') {
                line.append((char) b);
                continue;
            }
            if (++count >= 8192 || input.read() != '\n') return Response.INVALID;
            if (status) {
                if (!line.toString().matches("HTTP/1[.][01] 204(?: .*)?")) return Response.INVALID;
                reuse = line.charAt(7) == '1';
                status = false;
            } else if (line.length() == 0) {
                return reuse ? Response.REUSE : Response.CLOSE;
            } else {
                int sep = line.indexOf(":");
                if (sep <= 0) return Response.INVALID;
                String name = line.substring(0, sep).trim();
                String value = line.substring(sep + 1).trim();
                if (name.equalsIgnoreCase("transfer-encoding")
                        || (name.equalsIgnoreCase("content-length") && !"0".equals(value))) {
                    return Response.INVALID;
                }
                if (name.equalsIgnoreCase("connection") && !"keep-alive".equalsIgnoreCase(value)) {
                    reuse = false;
                }
            }
            line.setLength(0);
        }
        return Response.INVALID;
    }
}
