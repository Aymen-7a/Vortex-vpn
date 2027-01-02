package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.LocalTunnelEngine.formatHostPort;
import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.DNS_RESOLUTION_FAILED;

import com.github.vortexvpn.service.SocketProtect;
import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/** Per-session V2Ray payload. The same resolved endpoint is used by Xray and the relay. */
public final class V2RayPayload {
    // Two TCP profiles can have identical text but opposite TLS ordering. Only
    // stamp new TCP text, keeping published profiles on their original wire path.
    public static final String TEMPLATE_FORMAT = "custom-v1";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern EXTENDED = Pattern.compile(
            "(?i)\\\\[rn]|\\*\\d+|\\[(?:server|ip|ip_port|ssh\\w*|vpn\\w*|openvpn\\w*|v2ray\\w*|psiphon\\w*|"
            + "udp_?custom\\w*|slow\\w*|proxy\\w*|sni_\\w*|raw|real_raw|realdata|netdata|method|auth|lfcr|"
            + "splitnodelay|delay|delay_split|split_delay|ws-key|rotate|random)(?:\\]|=)");
    private static final Pattern AUTH_LINE = Pattern.compile("(?im)^[ \\t]*proxy-authorization[ \\t]*:");
    private final V2RayTemplate template;
    private final Endpoints endpoints;
    private final AtomicInteger sequence;

    public final String host;
    public final int port;
    public final String sni;
    final V2RayProxy proxy;

    public static boolean usesNativeTransport(String network, VortexTunnelSettings settings, String server) {
        if (settings == null || !settings.usePayload) return false;
        if (VortexTunnelSettings.hasNativeHttpTransport(network)) return true;
        if (!"tcp".equalsIgnoreCase(network) && !"raw".equalsIgnoreCase(network)) return false;
        // Keep the published TCP /outlet/ and TLS-first paths for existing templates.
        String address = settings.useProxy && settings.remoteProxy != null ? settings.remoteProxy.trim() : "";
        String payload = settings.customPayload == null ? "" : settings.customPayload;
        return TEMPLATE_FORMAT.equals(settings.payloadMode) || settings.isAcceptPayloads()
                || EXTENDED.matcher(payload).find()
                || (server != null && server.contains("["))
                || (!address.isEmpty() && (address.contains("://") || address.contains("@")
                || !address.matches(".*:[0-9]+") || address.contains("[")))
                || (settings.sni != null && settings.sni.contains("["));
    }

    public static boolean supports(String protocol) {
        return switch (protocol) {
            case "vless", "vmess", "trojan", "shadowsocks", "socks", "http" -> true;
            default -> false;
        };
    }

    // A bare listener with the TLS chip enabled receives the payload inside
    // TLS. Explicit proxy schemes and saved single-preface profiles retain
    // their existing TLS order. Never infer encryption just from the port.
    public static boolean usesListenerTls(String network, VortexTunnelSettings settings) {
        return VortexTunnelSettings.hasNativeHttpTransport(network) && settings != null
                && settings.usePayload && settings.useProxy && settings.useTls
                && !settings.isAcceptPayloads() && isBareListener(settings.remoteProxy);
    }

    public static boolean isBareListener(String address) {
        return address != null && !address.contains("://") && !address.trim().isEmpty();
    }

    public static void validate(String host, int port, String proxy, String sni, boolean tls, String text)
            throws TunnelException {
        // UI validation must not resolve a real hostname or start a network connection.
        try {
            V2RayPayload parsed = new V2RayPayload(host, port, proxy, sni, tls, text, 0,
                    ignored -> "192.0.2.1");
            for (String candidate : parsed.candidates()) {
                parsed.requests(candidate, 0, parsed.host, "/");
            }
        } catch (TunnelException invalid) {
            throw invalid;
        } catch (IOException invalid) {
            throw V2RayTemplate.invalid();
        }
    }

    public static V2RayPayload create(String host, int port, VortexTunnelSettings settings, String sni,
                                     boolean tls, int turn, SocketProtect protect) throws IOException {
        // The layer plan clears useTls when the native core owns the TLS card.
        boolean outer = settings.useTls && settings.useProxy && !settings.isAcceptPayloads()
                && isBareListener(settings.remoteProxy);
        if (outer && (sni == null || sni.trim().isEmpty())) sni = "[proxy_host]";
        return new V2RayPayload(host, port, settings.useProxy ? settings.remoteProxy : "",
                sni, tls || outer, settings.customPayload, turn,
                name -> LocalTunnelEngine.resolveHostAddress(name, protect).getHostAddress());
    }

    V2RayPayload(String server, int serverPort, String remote, String serverName,
                 boolean tls, String text, int turn, V2RayTemplate.Lookup resolve) throws IOException {
        this(new V2RayTemplate(text), new AtomicInteger(turn), new Endpoints(server, serverPort,
                V2RayTemplate.selectEndpoint(remote == null ? "" : remote, turn), serverName, tls, turn, resolve));
    }

    private V2RayPayload(V2RayTemplate template, AtomicInteger sequence, Endpoints endpoints) throws IOException {
        this.template = template;
        this.sequence = sequence;
        this.endpoints = endpoints;
        host = endpoints.server().host;
        port = endpoints.server().port;
        sni = endpoints.name().host;
        proxy = endpoints.proxy();
    }

    // Keep a random proxy choice fixed for the session, while resolving host,
    // port and SNI placeholders against the actual download endpoint.
    public V2RayPayload forDownload(String server, int port, String sni, boolean tls) throws IOException {
        return new V2RayPayload(template, sequence, new Endpoints(server, port,
                endpoints.remoteText, sni, tls, endpoints.turn, endpoints.resolve));
    }

    public String expandAuthority(String authority) throws IOException {
        if (authority == null || !authority.contains("[")) return authority;
        return V2RayTemplate.endpoint(authority, endpoints.turn, endpoints::value);
    }

    List<String> candidates() { return template.candidates(); }
    int nextTurn() { return sequence.getAndIncrement(); }

    final class Requests {
        final List<String> stages;
        final boolean forwardConnect;
        private final String transportAuthority;

        Requests(List<String> stages, boolean forwardConnect, String transportAuthority) {
            this.stages = stages;
            this.forwardConnect = forwardConnect;
            this.transportAuthority = transportAuthority.trim();
        }

        boolean anonymousListener() {
            return proxy != null && proxy.type == V2RayProxy.Type.LISTENER && proxy.authorization.isEmpty();
        }

        boolean direct() { return proxy == null; }

        boolean configuredHost(String authority, boolean resourcePage) {
            if (authority == null || (!direct() && !anonymousListener())) return false;
            if (proxy != null && (authority.equalsIgnoreCase(proxy.host)
                    || authority.equalsIgnoreCase(formatHostPort(proxy.host, proxy.port)))) return true;
            // A split XHTTP download can have its own IP and outer TLS name.
            // Match only the authority configured for this transport, never one from the response.
            if (resourcePage && authority.equalsIgnoreCase(transportAuthority)
                    && PayloadHttp.validAuthority(authority)) return true;
            return authority.equalsIgnoreCase(host) || authority.equalsIgnoreCase(formatHostPort(host, port))
                    || authority.equalsIgnoreCase(sni)
                    || authority.equalsIgnoreCase(formatHostPort(sni, direct() ? port : proxy.port));
        }
    }

    Requests requests(String candidate, int turn, String authority, String path) throws IOException {
        String target = formatHostPort(host, port);
        String line = "CONNECT " + target + " HTTP/1.1";
        String effectiveHost = authority == null || authority.trim().isEmpty() ? host : authority;
        String effectivePath = path == null || path.trim().isEmpty() ? "/" : path;
        String[] nonce = {null};
        List<String> stages = V2RayTemplate.stages(candidate, turn, name -> switch (name) {
            case "ws_host" -> effectiveHost;
            case "ws_path", "path" -> effectivePath;
            case "bug" -> endpoints.sniText.isEmpty() ? effectiveHost : sni;
            case "outlet" -> "/outlet/";
            case "method" -> "CONNECT";
            case "protocol" -> "HTTP/1.1";
            case "raw", "real_raw" -> line + "\r\nHost: " + target + "\r\n\r\n";
            case "realdata", "netdata" -> line;
            case "ua", "user_agent" -> LocalTunnelEngine.DEFAULT_USER_AGENT;
            case "ws_key" -> {
                if (nonce[0] == null) {
                    byte[] key = new byte[16];
                    RANDOM.nextBytes(key);
                    nonce[0] = Base64.getEncoder().encodeToString(key);
                }
                yield nonce[0];
            }
            default -> endpoints.value(name);
        });
        String first = V2RayTemplate.unmarked(stages.get(0));
        boolean forwardConnect = proxy != null && proxy.http() && !isConnect(first);
        List<String> result = new ArrayList<>();
        if (forwardConnect) {
            // HTTP(S) forward proxy precedes the payload listener. Never send
            // two CONNECTs when the first custom request already is CONNECT.
            result.add(authorize(line + "\r\nHost: " + target + "\r\n\r\n", proxy.authorization));
        }
        int size = 0;
        for (int i = 0; i < stages.size(); i++) {
            boolean proxyRequest = i == 0 && !forwardConnect && proxy != null && !proxy.isSocks();
            String stage = authorize(stages.get(i), proxyRequest ? proxy.authorization : "");
            size += V2RayTemplate.unmarked(stage).getBytes(StandardCharsets.UTF_8).length;
            if (size > V2RayTemplate.LIMIT) throw V2RayTemplate.invalid();
            result.add(stage);
        }
        return new Requests(result, forwardConnect, effectiveHost);
    }

    static boolean isConnect(String text) {
        return text.trim().regionMatches(true, 0, "CONNECT ", 0, 8);
    }

    private static String authorize(String stage, String auth) throws TunnelException {
        String wire = V2RayTemplate.unmarked(stage);
        var fields = AUTH_LINE.matcher(wire);
        boolean hasAuth = fields.find();
        if (hasAuth && fields.find()) throw V2RayTemplate.invalid();
        if (wire.contains(V2RayTemplate.AUTH)) {
            int idx = wire.indexOf(V2RayTemplate.AUTH);
            if (idx != wire.lastIndexOf(V2RayTemplate.AUTH)) throw V2RayTemplate.invalid();
            String before = wire.substring(wire.lastIndexOf('\n', idx) + 1, idx).trim();
            boolean standalone = before.isEmpty();
            if ((!standalone && !before.equalsIgnoreCase("Proxy-Authorization:"))
                    || !wire.startsWith("\r\n", idx + 1) || (standalone && hasAuth)
                    || wire.lastIndexOf('\n', idx) < 0) {
                throw V2RayTemplate.invalid();
            }
            if (auth.isEmpty()) {
                int position = stage.indexOf(V2RayTemplate.AUTH);
                return stage.substring(0, stage.lastIndexOf('\n', position) + 1)
                        + stage.substring(stage.indexOf('\n', position) + 1);
            }
            return stage.replace(V2RayTemplate.AUTH, standalone ? "Proxy-Authorization: " + auth : auth);
        }
        if (hasAuth) throw V2RayTemplate.invalid();
        if (auth.isEmpty()) return stage;
        int line = stage.indexOf('\n');
        if (line <= 0) throw V2RayTemplate.invalid();
        return stage.substring(0, line + 1) + "Proxy-Authorization: " + auth + "\r\n" + stage.substring(line + 1);
    }

    private static final class Address {
        final String host;
        final int port;

        Address(String text, int defaultPort) throws TunnelException {
            try {
                String spec = text.trim();
                if (spec.indexOf(':') != spec.lastIndexOf(':') && !spec.startsWith("[")) spec = "[" + spec + "]";
                URI uri = new URI("tcp://" + spec).parseServerAuthority();
                if (uri.getHost() == null || uri.getRawUserInfo() != null || !uri.getRawPath().isEmpty()
                        || uri.getRawQuery() != null || uri.getRawFragment() != null) throw invalidAddress();
                String h = uri.getHost();
                host = h.startsWith("[") && h.endsWith("]") ? h.substring(1, h.length() - 1) : h;
                port = uri.getPort() < 0 ? defaultPort : uri.getPort();
                if (port < 1 || port > 65535) throw invalidAddress();
            } catch (URISyntaxException | IllegalArgumentException e) {
                throw invalidAddress();
            }
        }
    }

    private static TunnelException invalidAddress() {
        return new TunnelException(DNS_RESOLUTION_FAILED, "Invalid or circular endpoint reference");
    }

    /** Resolve dependencies lazily. A host may refer to a literal SNI or proxy and vice versa. */
    private static final class Endpoints {
        final String serverText, remoteText, sniText;
        final int port, turn;
        final boolean tls;
        final V2RayTemplate.Lookup resolve;
        private Address server, sni;
        private String ip;
        private V2RayProxy proxy;
        private int resolving;

        Endpoints(String host, int port, String proxy, String sni, boolean tls, int turn,
                  V2RayTemplate.Lookup resolve) {
            this.serverText = host == null ? "" : host.trim();
            this.remoteText = proxy == null ? "" : proxy.trim();
            this.sniText = sni == null ? "" : sni.trim();
            this.tls = tls;
            this.port = port;
            this.turn = turn;
            this.resolve = resolve;
        }

        private String expand(int field, String text) throws IOException {
            if ((resolving & field) != 0) throw invalidAddress();
            resolving |= field;
            try {
                return V2RayTemplate.endpoint(text, turn, this::value);
            } finally {
                resolving &= ~field;
            }
        }

        Address server() throws IOException {
            if (server == null) server = new Address(expand(1, serverText), port);
            return server;
        }

        Address name() throws IOException {
            if (sni == null) sni = sniText.isEmpty() ? server() : new Address(expand(2, sniText), port);
            return sni;
        }

        V2RayProxy proxy() throws IOException {
            if (!remoteText.isEmpty() && proxy == null) {
                proxy = V2RayProxy.parse(expand(4, remoteText), tls || !sniText.isEmpty());
            }
            return proxy;
        }

        private synchronized String ip() throws IOException {
            if (ip == null) ip = resolve.value(server().host);
            return ip;
        }

        String value(String token) throws IOException {
            String name = token.replace("udpcustom", "udp_custom");
            if (name.equals("slow") || name.startsWith("slow_")) name = "slowdns" + name.substring(4);
            return switch (name) {
                case "host", "server", "server_host", "ssh_host", "vpn_host", "openvpn_host",
                        "v2ray_host", "psiphon_host", "udp_custom_host", "slowdns_host" -> server().host;
                case "port", "ssh_port", "vpn_port", "openvpn_port", "v2ray_port", "psiphon_port",
                        "udp_custom_port", "slowdns_port" -> Integer.toString((resolving & 1) != 0 ? port : server().port);
                case "host_port", "ssh", "vpn", "openvpn", "v2ray", "psiphon", "udp_custom", "slowdns" ->
                        formatHostPort(server().host, server().port);
                case "ip" -> ip();
                case "ip_port" -> formatHostPort(ip(), server().port);
                case "proxy" -> proxy() == null ? "" : formatHostPort(proxy.host, proxy.port);
                case "proxy_host" -> proxy() == null ? "" : proxy.host;
                case "proxy_port" -> proxy() == null ? "" : Integer.toString(proxy.port);
                case "sni", "sni_host" -> name().host;
                case "sni_port" -> Integer.toString(name().port);
                default -> throw V2RayTemplate.invalid();
            };
        }
    }
}
