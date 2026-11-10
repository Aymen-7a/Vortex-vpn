package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.SubscriptionWork;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.VlessServerSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VlessUser;

/**
 * VLESS share link parser.
 * <p>
 * Format: {@code vless://uuid@host:port?params#label}
 */
public class VLessShareLinkParser extends BaseVMessVLessParser {


    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        uri = ShareLinkRegistry.sanitizeShareUri(uri);
        if (!uri.toLowerCase(java.util.Locale.ROOT).startsWith("vless://")) {
            throw new IllegalArgumentException("not a vless URI: " + uri);
        }

        try {

            URI parsed = new URI(uri);

            Proxy proxy = new Proxy();
            String rawFragment = parsed.getRawFragment();
            if (rawFragment != null && !rawFragment.isEmpty()) {
                proxy.label = URLDecoder.decode(rawFragment.replace("+", "%2B"), "UTF-8");
            } else {
                proxy.label = "VLESS";
            }
            proxy.protocol = "vless";

            Map<String, String> query = splitQuery(parsed.getRawQuery());

            // protocol settings
            Outbound<VlessSettings> outbound = new Outbound<>();
            outbound.protocol = "vless";
            outbound.settings = new VlessSettings();
            outbound.settings.vnext = new ArrayList<>();

            VlessServerSettings server = new VlessServerSettings();
            server.address = parsed.getHost();
            server.port = parsed.getPort();

            VlessUser vlessUser = new VlessUser();
            String rawUserInfo = parsed.getRawUserInfo();
            if (rawUserInfo != null) {
                vlessUser.id = URLDecoder.decode(rawUserInfo.replace("+", "%2B"), "UTF-8");
            } else {
                vlessUser.id = nullable(parsed.getUserInfo(), "");
            }
            vlessUser.encryption = query.getOrDefault("encryption", "none");
            vlessUser.flow = nullable(query.get("flow"), "");

            server.users.add(vlessUser);
            outbound.settings.vnext.add(server);

            // stream settings (transport + security)
            outbound.streamSettings = parseStreamSettings(query, parsed.getHost());

            proxy.config = new Gson().toJson(outbound);
            return proxy;
        } catch (Exception e) {
            throw new BadShareLinkException(e);
        }

    }

    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<VlessSettings> outbound = new Gson().fromJson(proxy.config, new TypeToken<>() {});

        VlessServerSettings server = outbound.settings.vnext.get(0);
        VlessUser vlessUser = server.users.get(0);
        StreamSettings streamSettings = outbound.streamSettings;

        // Build query params from stream settings
        Map<String, String> streamQueries = marshalStreamSettingsQueries(streamSettings);

        // Build final ordered query map
        Map<String, String> queries = new LinkedHashMap<>();

        // transport type first
        queries.put("type", streamQueries.remove("type"));

        // transport-specific params next
        for (String key : new String[]{"headerType", "host", "path", "seed", "serviceName", "mode", "authority", "extra"}) {
            if (streamQueries.containsKey(key)) {
                queries.put(key, streamQueries.remove(key));
            }
        }

        // VLESS-specific: encryption (omit if "none" per spec)
        String encryption = nullable(vlessUser.encryption, "none");
        if (!encryption.equals("none")) {
            queries.put("encryption", encryption);
        }

        // VLESS-specific: flow
        queries.put("flow", nullable(vlessUser.flow, ""));

        // security + security-specific params
        queries.putAll(streamQueries);

        return "vless://"
                + quote(nullable(vlessUser.id, ""))
                + "@" + quoteHost(nullable(server.address, "")) + ":" + server.port
                + queryFromMap(queries)
                + "#" + quote(nullable(proxy.label, "VLESS"));
    }
}
