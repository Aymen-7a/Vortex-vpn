package com.github.vortexvpn.tunnel;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Locale;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** One CONNECT and one bounded response on the selected core inbound. */
public final class TunnelVerifier {
    private TunnelVerifier() {}

    public static boolean probe(Socket socket, int socksPort, String host, byte[] address,
                                int port, String path, boolean tls, int timeout, String token) throws IOException {
        byte[] domain = host.getBytes(StandardCharsets.US_ASCII);
        if (domain.length == 0 || domain.length > 255 || !host.matches("[A-Za-z0-9._-]+")
                || !path.matches("/[^\\s]*") || timeout < 1 || port < 1 || port > 65535
                || socksPort < 1 || socksPort > 65535) return false;
        socket.connect(new InetSocketAddress("127.0.0.1", socksPort), Math.min(1500, timeout));
        socket.setSoTimeout(timeout);
        socket.setTcpNoDelay(true);
        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        boolean authenticate = token != null && !token.isEmpty();
        int method = authenticate ? 2 : 0;
        out.write(new byte[]{5, 1, (byte) method});
        out.flush();
        if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != method) return false;
        if (authenticate) {
            byte[] password = token.getBytes(StandardCharsets.US_ASCII);
            if (password.length > 255) return false;
            out.write(new byte[]{1, 1, 'v', (byte) password.length});
            out.write(password);
            out.flush();
            if (in.readUnsignedByte() != 1 || in.readUnsignedByte() != 0) return false;
        }
        out.write(new byte[]{5, 1, 0});
        if (address != null) {
            if (address.length != 4 && address.length != 16) return false;
            out.writeByte(address.length == 4 ? 1 : 4);
            out.write(address);
        } else {
            out.writeByte(3);
            out.writeByte(domain.length);
            out.write(domain);
        }
        out.writeShort(port);
        out.flush();
        if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != 0 || in.readUnsignedByte() != 0) return false;
        int atyp = in.readUnsignedByte();
        int size = atyp == 1 ? 4 : atyp == 4 ? 16 : atyp == 3 ? in.readUnsignedByte() : 0;
        if (size == 0) return false;
        in.readFully(new byte[size + 2]);

        if (!tls) return checkResponse(socket, host, path);
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        try (SSLSocket secure = (SSLSocket) factory.createSocket(socket, host, port, true)) {
            secure.setSoTimeout(timeout);
            SSLParameters params = secure.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(Collections.singletonList(new SNIHostName(host)));
            secure.setSSLParameters(params);
            secure.startHandshake();
            return checkResponse(secure, host, path);
        }
    }

    private static boolean checkResponse(Socket socket, String host, String path) throws IOException {
        String request = "GET " + path + " HTTP/1.1\r\nHost: " + host
                + "\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        return isNoContent(new BufferedInputStream(socket.getInputStream()));
    }

    public static boolean isNoContent(InputStream in) throws IOException {
        StringBuilder line = new StringBuilder();
        boolean status = true;
        for (int i = 0; i < 16384; i++) {
            int b = in.read();
            if (b < 0 || b == 0 || b == '\n') return false;
            if (b != '\r') {
                line.append((char) b);
                continue;
            }
            if (in.read() != '\n') return false;
            i++;
            if (status) {
                if (!line.toString().matches("HTTP/1\\.[01] 204(?: [^\\r\\n]*)?")) return false;
                status = false;
            } else if (line.length() == 0) {
                return true;
            } else {
                int colon = line.indexOf(":");
                if (colon < 1) return false;
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                if (name.equals("transfer-encoding") || name.equals("location") || name.equals("proxy-authenticate")
                        || (name.equals("content-length") && !line.substring(colon + 1).trim().equals("0"))) return false;
            }
            line.setLength(0);
        }
        return false;
    }
}
