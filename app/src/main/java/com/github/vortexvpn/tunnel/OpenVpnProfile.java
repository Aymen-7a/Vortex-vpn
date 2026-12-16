package com.github.vortexvpn.tunnel;

import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

import java.io.IOException;
import java.util.Locale;
import java.util.regex.Pattern;

/** In-memory input for the native OpenVPN 3 outbound. Never persist or log this object. */
@androidx.annotation.Keep
public final class OpenVpnProfile {
    public String host;
    public int port;
    public String proto;
    public String username;
    public String password;
    public String profile;
    public boolean clientCert;

    private static String value(String text) {
        return text == null ? "" : text;
    }

    private static boolean directive(String profile, String pattern) {
        return Pattern.compile("(?im)^[ \\t]*(?:" + pattern + ")(?:[ \\t]|$)").matcher(profile).find();
    }

    public static OpenVpnProfile prepare(OpenVpnSettings settings) throws IOException {
        if (settings == null) throw new IOException("Missing OpenVPN profile");
        String raw = value(settings.ovpnConfig).replace("\r\n", "\n").replace('\r', '\n');
        if (settings.customOptionsEnabled) raw += "\n" + value(settings.customOptions);
        if (raw.length() > 1024 * 1024 || raw.indexOf('\0') >= 0) throw new IOException("Invalid OpenVPN profile");
        OvpnParser.ParsedOvpn parsed = OvpnParser.parse(raw);
        boolean importedEndpoint = value(settings.remoteHostPort).trim().isEmpty();
        OvpnParser.PairHostPort endpoint = OvpnParser.splitHostPort(
                importedEndpoint ? parsed.getRemoteHostPort() : settings.remoteHostPort, parsed.remotePort);
        if (endpoint.host.isEmpty() || endpoint.host.matches("(?s).*\\s.*") || endpoint.port < 1 || endpoint.port > 65535) {
            throw new IOException("Invalid OpenVPN endpoint");
        }
        OpenVpnProfile result = new OpenVpnProfile();
        result.host = endpoint.host;
        result.port = endpoint.port;
        String proto = importedEndpoint || value(settings.proto).isEmpty() ? parsed.proto : settings.proto;
        proto = proto.trim().toLowerCase(Locale.ROOT);
        if (proto.startsWith("tcp")) result.proto = "tcp";
        else if (proto.startsWith("udp")) result.proto = "udp";
        else throw new IOException("Unsupported OpenVPN protocol");
        result.username = value(settings.username).isEmpty() ? parsed.username : settings.username;
        result.password = value(settings.password).isEmpty() ? parsed.password : settings.password;
        result.clientCert = parsed.hasInlineCertAndKey;

        // OpenVPN 3 evaluates the inline profile. Never read credentials from
        // filenames supplied in a profile or send them to a different protocol.
        raw = raw.replaceAll("(?is)<auth-user-pass>.*?</auth-user-pass>", "")
                .replaceAll("(?im)^[ \\t]*auth-user-pass(?:[ \\t]+[^\\r\\n]*)?$", "");
        if (!directive(raw, "<ca>|peer-fingerprint|<peer-fingerprint>")) {
            throw new IOException("OpenVPN requires an inline CA or peer fingerprint");
        }
        if (parsed.requiresUserPass && result.username.isEmpty()) throw new IOException("OpenVPN credentials required");
        StringBuilder text = new StringBuilder(raw.trim()).append('\n');
        if (!directive(raw, "client|tls-client")) text.append("client\n");
        if (!directive(raw, "dev")) text.append("dev tun\n");
        if (!directive(raw, "remote")) {
            text.append("remote ").append(result.host).append(' ').append(result.port).append(' ').append(result.proto).append('\n');
        }
        if (!directive(raw, "remote-cert-tls|remote-cert-ku|remote-cert-eku|verify-x509-name|peer-fingerprint|<peer-fingerprint>")) {
            text.append("remote-cert-tls server\n");
        }
        if (!result.username.isEmpty()) text.append("auth-user-pass\n");
        if (!directive(raw, "keepalive|ping")) text.append("ping 8\n");
        if (!directive(raw, "keepalive|ping-restart|ping-exit")) text.append("ping-restart 40\n");
        result.profile = text.toString();
        return result;
    }

    public Outbound<OpenVpnProfile> outbound(String tag) {
        Outbound<OpenVpnProfile> outbound = new Outbound<>();
        outbound.protocol = "openvpn";
        outbound.tag = tag;
        outbound.settings = this;
        return outbound;
    }
}
