package com.github.vortexvpn.service.sharing;

import java.nio.charset.StandardCharsets;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/** Public, immutable DEFLATE history for v2e. Changing a single byte requires a new link version. */
final class LinkDictionary {
    private LinkDictionary() {}

    // Schema names and common defaults only. No installation or profile data.
    static final String V2 = """
            {"protocol":"vless","settings":{"vnext":[{"address":"","port":443,"users":[{"id":"","encryption":"none","flow":""}]}]},
            {"protocol":"vmess","security":"auto","alterId":0,"level":0}
            {"protocol":"trojan","settings":{"servers":[{"address":"","port":443,"password":""}]}}
            "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"","allowInsecure":false,"alpn":["h2","http/1.1"],"fingerprint":"chrome"},
            "wsSettings":{"path":"/","headers":{"Host":""}},"grpcSettings":{"serviceName":"","multiMode":false},
            "httpupgradeSettings":{"host":"","path":"/"},"xhttpSettings":{"host":"","path":"/","mode":"auto"}
            "mux":{"enabled":false,"concurrency":8},"tag":"proxy"
            "protocol":"ssh","settings":{"hostPort":":22","username":"","password":"","privateKey":"","passphrase":""}
            client\\ndev tun\\nproto tcp-client\\nremote
             443\\nresolv-retry infinite\\nnobind\\npersist-key\\npersist-tun\\nremote-cert-tls server\\nauth-user-pass\\nverb 3\\n
            <ca>\\n-----BEGIN CERTIFICATE-----\\n-----END CERTIFICATE-----\\n</ca>\\n<cert>\\n</cert>\\n<key>\\n</key>\\n<tls-auth>\\n</tls-auth>\\n<tls-crypt>\\n</tls-crypt>\\n
            {"format":"vortex-share","schemaVersion":1,"kind":"profile","createdAt":0,"appVersion":"1.","includesCredentials":true,"lockedReadOnly":true,"expiresAtMillis":0,"checksumSha256":"","profiles":[{"label":"","protocol":"openvpn","subscription":"none","note":"","outboundConfig":{"protocol":"openvpn","settings":{"remoteHostPort":"","proto":"tcp","username":"","password":"","ovpnConfig":"client\\ndev tun\\nproto tcp\\nremote
            ","ignoreFileProxy":false,"customOptionsEnabled":false,"customOptions":""},"vortexTunnel":{"usePayload":false,"payloadMode":"legacy","useProxy":false,"proxyEnabled":false,"useTls":false,"customPayload":"","remoteProxy":"","sni":"","tlsVersion":"Default","allowInsecure":true,"pinnedCertSha256":"","verifyPeerCertByName":"","mux":false,"fragmentEnabled":false,"fragmentPackets":"tlshello","fragmentLength":"100-200","fragmentInterval":"10-20","payloadFragmentation":false}},"attachments":{}}],"subscriptions":[]}
            """;
    private static final byte[] BYTES = V2.getBytes(StandardCharsets.UTF_8);

    static void configure(Deflater deflater) {
        deflater.setDictionary(BYTES);
    }

    static void configure(Inflater inflater) {
        inflater.setDictionary(BYTES);
    }
}
