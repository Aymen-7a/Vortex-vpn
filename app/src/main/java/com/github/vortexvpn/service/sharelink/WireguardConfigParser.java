package com.github.vortexvpn.service.sharelink;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.WireguardPeer;
import com.github.vortexvpn.xrayconfig.WireguardSettings;
import com.google.gson.Gson;
import com.wireguard.config.BadConfigException;
import com.wireguard.config.Config;
import com.wireguard.config.InetNetwork;
import com.wireguard.config.Interface;
import com.wireguard.config.Peer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.util.regex.Pattern;

public final class WireguardConfigParser {
    private static final Pattern INTERFACE = Pattern.compile("(?im)^[\\t ]*\\[Interface][\\t ]*(?:#.*)?$");

    private WireguardConfigParser() {}

    public static boolean looksLikeConfig(String text) {
        return INTERFACE.matcher(text.startsWith("\uFEFF") ? text.substring(1) : text).find();
    }

    public static Proxy parse(String text) throws BadShareLinkException {
        Outbound<WireguardSettings> outbound = new Outbound<>();
        outbound.protocol = "wireguard";
        outbound.settings = readSettings(new BufferedReader(new StringReader(text)));
        Proxy proxy = new Proxy();
        proxy.protocol = outbound.protocol;
        proxy.label = "WireGuard";
        proxy.config = new Gson().toJson(outbound);
        return proxy;
    }

    public static WireguardSettings readSettings(BufferedReader reader) throws BadShareLinkException {
        Config config;
        try {
            reader.mark(1);
            if (reader.read() != '\uFEFF') reader.reset();
            config = Config.parse(reader);
        } catch (BadConfigException e) {
            throw new BadShareLinkException("Invalid WireGuard configuration (" + e.getSection().getName()
                    + " " + e.getLocation().getName() + ", " + e.getReason() + ")");
        } catch (IOException | IllegalArgumentException e) {
            throw new BadShareLinkException("Could not read WireGuard configuration");
        }
        Interface iface = config.getInterface();
        if (iface.getAddresses().isEmpty() || config.getPeers().isEmpty()) {
            throw new BadShareLinkException("WireGuard client configuration requires an interface address and a peer");
        }
        if (!iface.getExcludedApplications().isEmpty() || !iface.getIncludedApplications().isEmpty()) {
            throw new BadShareLinkException("WireGuard per-app routing must be configured in the VPN app settings");
        }
        WireguardSettings settings = new WireguardSettings();
        settings.secretKey = iface.getKeyPair().getPrivateKey().toBase64();
        settings.mtu = iface.getMtu().orElse(settings.mtu);
        for (InetNetwork addr : iface.getAddresses()) settings.address.add(addr.toString());
        for (Peer source : config.getPeers()) {
            if (!source.getEndpoint().isPresent() || source.getEndpoint().get().getPort() == 0) {
                throw new BadShareLinkException("A WireGuard client peer is missing its endpoint or port");
            }
            WireguardPeer peer = new WireguardPeer();
            peer.endpoint = source.getEndpoint().get().toString();
            peer.publicKey = source.getPublicKey().toBase64();
            source.getPreSharedKey().ifPresent(key -> peer.preSharedKey = key.toBase64());
            peer.keepAlive = source.getPersistentKeepalive().orElse(0);
            peer.allowedIPs = source.getAllowedIps().stream().map(InetNetwork::toString).toArray(String[]::new);
            settings.peers.add(peer);
        }
        return settings;
    }
}
