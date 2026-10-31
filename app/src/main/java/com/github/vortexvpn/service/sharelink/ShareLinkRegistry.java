package com.github.vortexvpn.service.sharelink;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Objects;

import com.github.vortexvpn.database.Proxy;

public class ShareLinkRegistry {

    private static final LegacyVmessShareLinkParser legacyVmess = new LegacyVmessShareLinkParser();
    private static final VMessShareLinkParser vmess = new VMessShareLinkParser();
    private static final VLessShareLinkParser vless = new VLessShareLinkParser();
    private static final ShadowsocksShareLinkParser shadowsocks = new ShadowsocksShareLinkParser();
    private static final DarkTunnelShareLinkParser darktunnel = new DarkTunnelShareLinkParser();

    /**
     * Parse a share link URI into a Proxy.
     *
     * @param uri the full share link (e.g. "darktunnel://...", "vless://uuid@host:port?params#label")
     * @return the parsed Proxy, or null if no parser handles this scheme
     * @throws BadShareLinkException if parsing fails
     */
    public static Proxy parse(String uri) throws BadShareLinkException {
        // fix illegal url from v2rayng
        uri = uri.replace(" ", "%20").replace("|", "%7C");

        if (uri.startsWith("darktunnel://")) {
            return darktunnel.parse(uri);
        } else if (uri.startsWith("vmess://")) {
            if (uri.lastIndexOf(':') > 6) {
                return vmess.parse(uri);
            } else {
                return legacyVmess.parse(uri);
            }
        } else if (uri.startsWith("vless://")) {
            return vless.parse(uri);
        } else if (uri.startsWith("ss://")) {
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
     * Marshal a Proxy into a share link string.
     *
     * @param proxy the proxy to marshal
     * @return the share link string
     * @throws MarshalProxyException if the proxy's protocol is not supported
     *                                                 or contains unsupported options
     */
    public static String marshal(Proxy proxy) throws MarshalProxyException {
        if (proxy.config != null && proxy.config.contains("\"vortexTunnel\"")) {
            return darktunnel.marshal(proxy);
        }

        if ("vmess".equals(proxy.protocol)) {
            return vmess.marshal(proxy);
        } else if ("vless".equals(proxy.protocol)) {
            return vless.marshal(proxy);
        } else if ("shadowsocks".equals(proxy.protocol)) {
            return shadowsocks.marshal(proxy);
        }
        throw new MarshalProxyException("unsupported proxy protocol: " + proxy.protocol);
    }
}
