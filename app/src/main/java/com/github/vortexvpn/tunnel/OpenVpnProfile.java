package com.github.vortexvpn.tunnel;

import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Runtime-only settings passed over the private stdin pipe to OpenVPN 3. */
public final class OpenVpnProfile {
    private static final int MAX_BYTES = 262144;
    public String profile, host, proto, username, password;
    public int port;
    public boolean clientCert, wrapped;
    private transient OpenVpnHttpProxy fileProxy;

    public VortexTunnelSettings resolveTunnel(VortexTunnelSettings configured) {
        if (configured != null) configured.openVpnHttpProxy = null;
        return fileProxy == null ? configured : fileProxy.apply(configured);
    }

    private static String value(String s) { return s == null ? "" : s; }

    public static final class CredentialsRequired extends IOException {
        private CredentialsRequired() { super("OpenVPN credentials required"); }
    }

    private static IOException invalid() { return new IOException("Invalid OpenVPN profile"); }

    public static OpenVpnProfile prepare(OpenVpnSettings settings) throws IOException {
        if (settings == null) throw invalid();
        String text = value(settings.ovpnConfig);
        String extra = settings.customOptionsEnabled ? value(settings.customOptions) : "";
        if ((long) text.length() + extra.length() > MAX_BYTES) throw invalid();
        List<OvpnParser.Directive> directives = OvpnParser.directives(text);
        // Custom options may tune the session, never replace a selected endpoint,
        // alter certificate trust, or read credentials from a file.
        for (OvpnParser.Directive option : OvpnParser.directives(extra)) {
            if (option.inline || !CUSTOM.contains(option.name)) throw invalid();
            directives.add(option);
        }
        OvpnParser.ParsedOvpn parsed = OvpnParser.parseOptions(directives);
        OpenVpnProfile p = new OpenVpnProfile();
        String endpoint = value(settings.remoteHostPort).trim();
        boolean imported = endpoint.isEmpty();
        if (imported) endpoint = parsed.getRemoteHostPort();
        if (!endpoint.matches("(?:[A-Za-z0-9._-]+|\\[[A-Fa-f0-9:.]+\\]):[0-9]{1,5}")) throw invalid();
        p.host = OvpnParser.splitHostPort(endpoint, 1194).host;
        p.port = OvpnParser.port(endpoint.substring(endpoint.lastIndexOf(':') + 1));
        p.proto = OvpnParser.protocol(imported || value(settings.proto).trim().isEmpty()
                ? parsed.proto : settings.proto.trim());
        if (parsed.invalidProxy) throw invalid();
        p.fileProxy = settings.ignoreFileProxy ? null : parsed.httpProxy;
        if (p.fileProxy != null && !"tcp".equals(p.proto)) throw invalid();

        boolean manual = !value(settings.username).isEmpty() || !value(settings.password).isEmpty();
        p.username = manual ? value(settings.username) : parsed.username;
        p.password = manual ? value(settings.password) : parsed.password;
        if (p.username.isEmpty() != p.password.isEmpty() || (parsed.requiresUserPass && p.username.isEmpty())
                || p.username.matches("(?s).*[\\r\\n\\x00].*") || p.password.matches("(?s).*[\\r\\n\\x00].*")) {
            throw new CredentialsRequired();
        }
        StringBuilder body = new StringBuilder("client\ndev tun\n");
        Set<String> inline = new HashSet<>();
        boolean checkPurpose = false, fingerprint = false, explicitPing = false;
        for (OvpnParser.Directive opt : directives) {
            String name = opt.name;
            // Only the relay negotiates the proxy, even if it shares the remote's address.
            if (name.equals("auth-user-pass") || OpenVpnHttpProxy.handles(name)) continue;
            if (opt.inline) {
                if (!INLINE.contains(name) || !inline.add(name) || opt.value.trim().isEmpty()) throw invalid();
                body.append('<').append(name).append(">\n").append(opt.value);
                if (!opt.value.endsWith("\n")) body.append('\n');
                body.append("</").append(name).append(">\n");
                continue;
            }
            switch (name) {
                case "keepalive": case "ping":
                    explicitPing = true;
                    break;
                case "dev":
                    if (!opt.words()[0].matches("tun[0-9]*")) throw invalid();
                    continue;
                case "client": case "remote": case "proto": case "port": case "rport":
                case "remote-random": case "remote-random-hostname":
                    continue;
                case "remote-cert-tls":
                    if (!"server".equals(opt.words()[0])) throw invalid();
                    checkPurpose = true;
                    break;
                case "peer-fingerprint":
                    fingerprint = true;
                    break;
                case "ca": case "cert": case "key": case "tls-auth": case "tls-crypt":
                case "tls-crypt-v2": case "extra-certs": case "crl-verify":
                    if (!"[inline]".equals(opt.value)) throw invalid();
                    continue;
                case "connection": case "config": case "cd": case "pkcs12": case "capath":
                case "askpass": case "secret": case "daemon": case "management":
                case "up": case "down": case "script-security": case "plugin":
                case "route-up": case "ipchange": case "tls-verify":
                case "socks-proxy": case "proto-force": case "setenv-safe": case "log": case "log-append":
                    throw invalid();
            }
            body.append(name);
            if (!opt.value.isEmpty()) body.append(' ').append(opt.value);
            body.append('\n');
        }
        if (!inline.contains("ca") && !fingerprint && !inline.contains("peer-fingerprint")) throw invalid();
        if (inline.contains("cert") != inline.contains("key")) throw invalid();
        p.clientCert = parsed.hasInlineCertAndKey;
        if (!p.clientCert && p.username.isEmpty()) throw new CredentialsRequired();
        if (inline.contains("ca") && !checkPurpose) body.append("remote-cert-tls server\n");
        // Native control traffic also covers a quiet data channel. Preserve
        // local intervals and let OpenVPN process server-pushed timers.
        if (!explicitPing) body.append("ping 5\n");
        if (!p.username.isEmpty()) body.append("auth-user-pass\n");
        body.append("proto ").append("tcp".equals(p.proto) ? "tcp-client" : "udp").append('\n');
        body.append("remote ").append(p.host).append(' ').append(p.port).append('\n');
        p.profile = body.toString();
        if (p.profile.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) throw invalid();
        return p;
    }

    private static final Set<String> INLINE = Set.of("ca","key","cert","tls-auth","tls-crypt",
            "tls-crypt-v2","extra-certs","crl-verify","peer-fingerprint");
    private static final Set<String> CUSTOM = Set.of("ping","ping-restart","keepalive","persist-key",
            "persist-tun","nobind","float","verb","tun-mtu","mssfix","sndbuf","rcvbuf","auth",
            "cipher","auth-nocache","data-ciphers","data-ciphers-fallback","tls-version-min",
            "tls-version-max","connect-retry","connect-timeout","resolv-retry","reneg-sec",
            "key-direction","explicit-exit-notify","route","route-ipv6","pull-filter","redirect-gateway",
            "dhcp-option","block-outside-dns","fast-io","tcp-nodelay");
}
