package com.github.vortexvpn.service.sharelink;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Objects;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;

public class ShareLinkRegistry {

    private static final LegacyVmessShareLinkParser legacyVmess = new LegacyVmessShareLinkParser();
    private static final VMessShareLinkParser vmess = new VMessShareLinkParser();
    private static final VLessShareLinkParser vless = new VLessShareLinkParser();
    private static final TrojanShareLinkParser trojan = new TrojanShareLinkParser();
    private static final ShadowsocksShareLinkParser shadowsocks = new ShadowsocksShareLinkParser();
    private static final DarkTunnelShareLinkParser darktunnel = new DarkTunnelShareLinkParser();

    /**
     * Parse a share link URI into a Proxy.
     *
     * @param uri the full share link (e.g. "vortexvpn://...", "darktunnel://...", "vless://uuid@host:port?params#label", "trojan://...")
     * @return the parsed Proxy
     * @throws BadShareLinkException if parsing fails
     */
    public static Proxy parse(String uri) throws BadShareLinkException {
        if (uri == null || uri.trim().isEmpty()) {
            throw new BadShareLinkException("Empty share link");
        }
        uri = uri.trim();
        // fix illegal url from v2rayng
        uri = uri.replace(" ", "%20").replace("|", "%7C");

        String lower = uri.toLowerCase();
        if (lower.startsWith("vortexvpn://")) {
            try {
                com.github.vortexvpn.service.sharing.SharePayload payload =
                        com.github.vortexvpn.service.sharing.VortexLinkCodec.decode(uri);
                List<Proxy> proxies = payload.toProxies();
                if (proxies.isEmpty()) {
                    throw new BadShareLinkException("Empty vortexvpn:// payload");
                }
                return proxies.get(0);
            } catch (ShareException e) {
                throw new BadShareLinkException(e.getMessage(), e);
            }
        } else if (lower.startsWith("darktunnel://")) {
            return darktunnel.parse(uri);
        } else if (lower.startsWith("vmess://")) {
            if (uri.lastIndexOf(':') > 6) {
                return vmess.parse(uri);
            } else {
                return legacyVmess.parse(uri);
            }
        } else if (lower.startsWith("vless://")) {
            return vless.parse(uri);
        } else if (lower.startsWith("trojan://")) {
            return trojan.parse(uri);
        } else if (lower.startsWith("ss://")) {
            return shadowsocks.parse(uri);
        }

        try {
            URI parsed = new URI(uri);
            String scheme = Objects.requireNonNullElse(parsed.getScheme(), "null");
            throw new BadShareLinkException("scheme " + scheme + " is not supported");
        } catch (URISyntaxException e) {
            throw new BadShareLinkException("Malformatted URI", e);
        }
    }

    /**
     * Marshal a Proxy into a lossless share link string.
     * Uses standard protocol URI when 100% lossless, or vortexvpn://import/v1/... otherwise.
     *
     * @param proxy the proxy to marshal
     * @return the share link string
     * @throws MarshalProxyException if the proxy cannot be marshaled
     */
    public static String marshal(Proxy proxy) throws MarshalProxyException {
        try {
            return ShareEngine.marshalBestLink(proxy, true);
        } catch (ShareException e) {
            throw new MarshalProxyException(e.getMessage());
        }
    }
}
