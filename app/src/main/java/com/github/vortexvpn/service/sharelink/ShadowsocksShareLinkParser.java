package com.github.vortexvpn.service.sharelink;

import static com.github.vortexvpn.service.sharelink.BaseVMessVLessParser.nullable;
import static com.github.vortexvpn.service.sharelink.BaseVMessVLessParser.quote;
import static com.github.vortexvpn.service.sharelink.BaseVMessVLessParser.quoteHost;

import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.ShadowsocksServerSettings;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;

public class ShadowsocksShareLinkParser implements ShareLinkParser {
    @Override
    public Proxy parse(String line) throws BadShareLinkException {

        try {
            Proxy proxy = new Proxy();
            proxy.protocol = "shadowsocks";

            URI uri = URI.create(line);

            String userInfo = nullable(uri.getRawUserInfo(), "");
            String hostname = uri.getHost();
            String port = String.valueOf(uri.getPort());
            String label = nullable(uri.getRawFragment(), "SS");

            Outbound<ShadowsocksSettings> outbound = new Outbound<>();
            outbound.settings = new ShadowsocksSettings();
            outbound.protocol = "shadowsocks";

            // network
            outbound.streamSettings = new StreamSettings();
            outbound.streamSettings.network = "tcp";
            outbound.streamSettings.security = "none";

            // shadowssocks server
            ShadowsocksServerSettings server = new ShadowsocksServerSettings();
            outbound.settings.servers.add(server);

            if (!userInfo.contains(":")) {
                String b64 = userInfo.replace('-', '+').replace('_', '/').trim();
                int rem = b64.length() % 4;
                if (rem == 2) b64 += "==";
                else if (rem == 3) b64 += "=";
                userInfo = new String(Base64.decode(b64, Base64.DEFAULT), StandardCharsets.UTF_8);
            } else {
                // userinfo is percent encoded if it is not base64 encoded
                userInfo = URLDecoder.decode(userInfo.replace("+", "%2B"), "UTF-8");
            }

            String[] parts = userInfo.split(":", 2);
            if (parts.length != 2) {
                throw new BadShareLinkException("bad userinfo");
            }

            server.method = parts[0];
            server.password = parts[1];

            server.address = hostname;
            server.port = Integer.parseInt(port);
            server.out = false;

            if (label != null && !label.isEmpty()) {
                proxy.label = URLDecoder.decode(label.replace("+", "%2B"), "UTF-8");
            } else {
                proxy.label = "SS";
            }
            proxy.config = new Gson().toJson(outbound);

            return proxy;
        } catch (Exception e) {
            throw new BadShareLinkException(e);
        }
    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<ShadowsocksSettings> outbound = new Gson().fromJson(proxy.config, new TypeToken<>() {});

        ShadowsocksServerSettings server = outbound.settings.servers.get(0);

        return "ss://"
                + quote(nullable(server.method, "aes-256-gcm")) + ":" + quote(nullable(server.password, ""))
                + "@" + quoteHost(nullable(server.address, "")) + ":" + server.port
                + "#" + quote(nullable(proxy.label, "SS"));
    }
}
