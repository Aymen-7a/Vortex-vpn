package com.github.vortexvpn.service.sharelink;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.xrayconfig.FinalMask;
import com.github.vortexvpn.xrayconfig.FinalMaskUDP;
import com.github.vortexvpn.xrayconfig.HysteriaSettings;
import com.github.vortexvpn.xrayconfig.HysteriaTransportSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

public final class Hysteria2ShareLinkParser {
    private Hysteria2ShareLinkParser() {}

    public static Proxy parse(String link) throws BadShareLinkException {
        try {
            URI uri = new URI(link);
            String host = uri.getHost();
            if (host == null || uri.getRawAuthority().endsWith(":") || uri.getPort() == 0 || uri.getPort() > 65535) {
                throw new BadShareLinkException("Invalid Hysteria 2 endpoint or port");
            }
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            if (!uri.getPath().isEmpty() && !uri.getPath().equals("/")) {
                throw new BadShareLinkException("Unexpected path in Hysteria 2 link");
            }
            Map<String, String> params = BaseVMessVLessParser.splitQuery(uri.getRawQuery());
            Outbound<HysteriaSettings> outbound = new Outbound<>();
            outbound.protocol = "hysteria";
            outbound.settings = new HysteriaSettings();
            outbound.settings.address = host;
            outbound.settings.port = uri.getPort() == -1 ? 443 : uri.getPort();
            outbound.settings.version = 2;

            StreamSettings stream = new StreamSettings();
            outbound.streamSettings = stream;
            stream.network = "hysteria";
            stream.security = "tls";
            stream.hysteriaSettings = new HysteriaTransportSettings();
            stream.hysteriaSettings.auth = uri.getUserInfo() == null ? "" : uri.getUserInfo();
            if (stream.hysteriaSettings.auth.chars().anyMatch(c -> c < 32 || c == 127)) {
                throw new BadShareLinkException("Invalid control character in Hysteria 2 authentication");
            }
            stream.tlsSettings = new TLSSettings();
            String sni = params.get("sni");
            stream.tlsSettings.serverName = sni == null || sni.isEmpty() ? host : sni;
            if (stream.tlsSettings.serverName.contains(",") || stream.tlsSettings.serverName.isBlank()
                    || stream.tlsSettings.serverName.chars().anyMatch(c -> c <= 32 || c == 127)) {
                throw new BadShareLinkException("Invalid Hysteria 2 TLS server name");
            }
            stream.tlsSettings.alpn = new String[]{"h3"};
            String insecure = params.getOrDefault("insecure", "0");
            if (!insecure.matches("(?i)0|1|true|false")) throw new BadShareLinkException("Invalid Hysteria 2 insecure option");
            stream.tlsSettings.allowInsecure = "1".equals(insecure) || "true".equalsIgnoreCase(insecure);
            if (!stream.tlsSettings.allowInsecure) {
                stream.tlsSettings.verifyPeerCertByName = stream.tlsSettings.serverName;
            }
            String pin = params.get("pinSHA256");
            if (pin != null) {
                String hex = pin.replace(":", "");
                if (!hex.matches("[0-9a-fA-F]{64}")) throw new BadShareLinkException("Invalid Hysteria 2 certificate pin");
                stream.tlsSettings.pinnedPeerCertSha256 = hex;
            }
            String obfs = params.getOrDefault("obfs", "");
            if (!obfs.isEmpty()) {
                if (!"salamander".equalsIgnoreCase(obfs) && !"gecko".equalsIgnoreCase(obfs)) {
                    throw new BadShareLinkException("Unsupported Hysteria 2 obfuscation method");
                }
                String password = params.get("obfs-password");
                if (password == null || password.isEmpty()) throw new BadShareLinkException("Missing Hysteria 2 obfs-password");
                if (password.getBytes(StandardCharsets.UTF_8).length < 4) {
                    throw new BadShareLinkException("Hysteria 2 obfs-password must be at least four bytes");
                }
                FinalMaskUDP mask = new FinalMaskUDP();
                mask.type = "salamander";
                JsonObject settings = new JsonObject();
                settings.addProperty("password", password);
                // In Xray a Salamander mask with a packet size range selects the Gecko codec.
                if ("gecko".equalsIgnoreCase(obfs)) settings.addProperty("packetSize", "512-1200");
                mask.settings = settings;
                FinalMask finalMask = new FinalMask();
                finalMask.udp.add(mask);
                stream.finalmask = new Gson().toJsonTree(finalMask).getAsJsonObject();
            } else if (params.containsKey("obfs-password")) {
                throw new BadShareLinkException("Hysteria 2 obfs-password requires an obfuscation method");
            }
            Proxy proxy = new Proxy();
            proxy.protocol = outbound.protocol;
            proxy.label = uri.getFragment() == null || uri.getFragment().isEmpty() ? host : uri.getFragment();
            proxy.config = new Gson().toJson(outbound);
            return proxy;
        } catch (URISyntaxException | UnsupportedEncodingException | IllegalArgumentException e) {
            // URI exceptions can contain the entire link, including both credentials.
            throw new BadShareLinkException("Malformed Hysteria 2 share link");
        }
    }
}
