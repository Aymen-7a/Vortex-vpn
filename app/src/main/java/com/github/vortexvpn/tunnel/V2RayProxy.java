package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_AUTH_REQUIRED;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PROXY_CONNECT_REJECTED;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Locale;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** One explicitly configured hop. Never use proxy credentials in the inner transport. */
final class V2RayProxy {
    enum Type { LISTENER, HTTP, HTTPS, SOCKS4, SOCKS4A, SOCKS5 }

    final Type type;
    final String host;
    final int port;
    final String authorization;
    private final byte[] user;
    private final byte[] password;

    private V2RayProxy(Type type, String host, int port, String info) throws TunnelException {
        this.type = type;
        this.host = host;
        this.port = port;
        int split = info.indexOf(':');
        user = (split < 0 ? info : info.substring(0, split)).getBytes(StandardCharsets.UTF_8);
        password = (split < 0 ? "" : info.substring(split + 1)).getBytes(StandardCharsets.UTF_8);
        if (info.length() > 4096 || info.chars().anyMatch(Character::isISOControl)
                || (!info.isEmpty() && user.length == 0)
                || (isSocks() && (user.length > 255 || password.length > 255))
                || (type == Type.SOCKS5 && user.length > 0 && password.length == 0)
                || ((type == Type.SOCKS4 || type == Type.SOCKS4A) && password.length > 0)) {
            throw new TunnelException(PROXY_AUTH_REQUIRED, "Invalid proxy authentication fields");
        }
        authorization = info.isEmpty() || isSocks() ? ""
                : "Basic " + Base64.getEncoder().encodeToString(info.getBytes(StandardCharsets.UTF_8));
    }

    CharSequence filterNotice(CharSequence notice) {
        return TunnelNotice.safeLines(notice, host, TunnelNotice.basicToken(authorization),
                new String(user, StandardCharsets.UTF_8), new String(password, StandardCharsets.UTF_8));
    }

    static V2RayProxy parse(String address, boolean ssl) throws TunnelException {
        String spec = address.trim();
        int at = spec.indexOf("://");
        Type type = at < 0 ? Type.LISTENER : switch (spec.substring(0, at).toLowerCase(Locale.ROOT)) {
            case "http" -> Type.HTTP;
            case "https" -> Type.HTTPS;
            case "socks", "socks5" -> Type.SOCKS5;
            case "socks4" -> Type.SOCKS4;
            case "socks4a" -> Type.SOCKS4A;
            default -> throw invalid();
        };
        try {
            URI uri = new URI(at < 0 ? "tcp://" + spec : spec).parseServerAuthority();
            String host = uri.getHost();
            if (host == null || host.isEmpty() || uri.getRawQuery() != null || uri.getRawFragment() != null
                    || !uri.getRawPath().isEmpty() || "".equals(uri.getRawUserInfo())) throw invalid();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            int port = uri.getPort();
            if (port == -1) port = switch (type) {
                case LISTENER -> ssl ? 443 : 80;
                case HTTP -> 80;
                case HTTPS -> 443;
                default -> 1080;
            };
            if (port < 1 || port > 65535) throw invalid();
            return new V2RayProxy(type, host, port, uri.getUserInfo() == null ? "" : uri.getUserInfo());
        } catch (URISyntaxException | IllegalArgumentException badAddress) {
            // URI exceptions may include the password.
            throw invalid();
        }
    }

    private static TunnelException invalid() {
        return new TunnelException(PROXY_CONNECT_REJECTED, "Invalid proxy endpoint");
    }

    boolean http() { return type == Type.HTTP || type == Type.HTTPS; }
    boolean isSocks() { return type == Type.SOCKS4 || type == Type.SOCKS4A || type == Type.SOCKS5; }

    /** HTTPS to the proxy is independent of the selected server's TLS policy and SNI. */
    SSLSocket secure(Socket socket, SSLSocketFactory factory, int timeout) throws IOException {
        if (factory == null) {
            try {
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, null, null);
                factory = ctx.getSocketFactory();
            } catch (GeneralSecurityException failed) {
                throw new IOException("Unable to initialize proxy TLS", failed);
            }
        }
        SSLSocket tls = (SSLSocket) factory.createSocket(socket, host, port, true);
        try {
            tls.setSoTimeout(timeout);
            SSLParameters params = tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            tls.setSSLParameters(params);
            tls.startHandshake();
            return tls;
        } catch (IOException | RuntimeException e) {
            try { tls.close(); } catch (IOException ignored) { }
            throw e;
        }
    }

    void openSocks(Socket socket, String server, int serverPort, SocketProtect protect) throws IOException {
        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        if (type == Type.SOCKS5) {
            int method = user.length == 0 ? 0 : 2;
            out.write(new byte[]{5, 1, (byte) method});
            out.flush();
            if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != method) throw authFailed();
            if (method == 2) {
                out.writeByte(1);
                writeField(out, user);
                writeField(out, password);
                out.flush();
                if (in.readUnsignedByte() != 1 || in.readUnsignedByte() != 0) throw authFailed();
            }
            out.write(new byte[]{5, 1, 0});
            if (server.contains(":") || server.matches("[0-9]+(?:\\.[0-9]+){3}")) {
                byte[] ip = InetAddress.getByName(server).getAddress();
                out.writeByte(ip.length == 4 ? 1 : 4);
                out.write(ip);
            } else {
                out.writeByte(3);
                writeField(out, server.getBytes(StandardCharsets.US_ASCII));
            }
            out.writeShort(serverPort);
            out.flush();
            if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != 0 || in.readUnsignedByte() != 0) {
                throw new TunnelException(PROXY_CONNECT_REJECTED, "SOCKS5 CONNECT rejected");
            }
            int size = switch (in.readUnsignedByte()) {
                case 1 -> 4;
                case 3 -> in.readUnsignedByte();
                case 4 -> 16;
                default -> 0;
            };
            if (size == 0) throw invalid();
            in.readFully(new byte[size + 2]);
            return;
        }
        boolean remoteDns = type == Type.SOCKS4A && !server.matches("[0-9]+(?:\\.[0-9]+){3}");
        if (server.contains(":")) throw invalid();
        byte[] address = remoteDns ? new byte[]{0, 0, 0, 1}
                : LocalTunnelEngine.resolveHostAddress(server, protect).getAddress();
        if (address.length != 4) throw invalid();
        out.writeByte(4);
        out.writeByte(1);
        out.writeShort(serverPort);
        out.write(address);
        out.write(user);
        out.writeByte(0);
        if (remoteDns) {
            out.write(server.getBytes(StandardCharsets.US_ASCII));
            out.writeByte(0);
        }
        out.flush();
        byte[] response = new byte[8];
        in.readFully(response);
        if (response[0] != 0 || response[1] != 90) {
            if (response[1] == 92 || response[1] == 93) throw authFailed();
            throw new TunnelException(PROXY_CONNECT_REJECTED, "SOCKS4 CONNECT rejected");
        }
    }

    private static void writeField(DataOutputStream out, byte[] bytes) throws IOException {
        if (bytes.length == 0 || bytes.length > 255) throw invalid();
        out.writeByte(bytes.length);
        out.write(bytes);
    }

    private static TunnelException authFailed() {
        return new TunnelException(PROXY_AUTH_REQUIRED, "SOCKS authentication failed");
    }
}
