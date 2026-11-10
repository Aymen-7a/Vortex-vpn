package com.github.vortexvpn.service.sharelink;

import android.util.Base64;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.SubscriptionWork;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.VmessServerSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.VmessShare;
import com.github.vortexvpn.xrayconfig.VmessUser;

/**
 * VMess share link parser.
 * <p>
 * Supports two formats for parsing:
 * <ul>
 *     <li>Standard URI format (per XTLS spec): {@code vmess://uuid@host:port?params#label}</li>
 *     <li>Legacy v2rayN format: {@code vmess://base64json}</li>
 * </ul>
 * <p>
 * Marshaling always outputs the standard URI format.
 */
public class VMessShareLinkParser extends BaseVMessVLessParser {


    @Override
    public Proxy parse(String line) throws BadShareLinkException {
        line = ShareLinkRegistry.sanitizeShareUri(line);
        if (!line.toLowerCase(java.util.Locale.ROOT).startsWith("vmess://")) {
            throw new IllegalArgumentException("not a vmess URI: " + line);
        }
        String afterScheme = line.substring(8);
        int hashIdx = afterScheme.indexOf('#');
        String mainPart = hashIdx >= 0 ? afterScheme.substring(0, hashIdx) : afterScheme;
        if (!mainPart.contains("@") || !mainPart.contains(":")) {
            return new LegacyVmessShareLinkParser().parse(line);
        }

        try {
            URI uri = new URI(line);

            Proxy proxy = new Proxy();
            String rawFragment = uri.getRawFragment();
            if (rawFragment != null && !rawFragment.isEmpty()) {
                proxy.label = URLDecoder.decode(rawFragment.replace("+", "%2B"), "UTF-8");
            } else {
                proxy.label = "VMess";
            }
            proxy.protocol = "vmess";

            Map<String, String> query = splitQuery(uri.getRawQuery());

            // protocol settings
            Outbound<VmessSettings> outbound = new Outbound<>();
            outbound.protocol = "vmess";
            outbound.settings = new VmessSettings();

            VmessServerSettings server = new VmessServerSettings();
            server.address = uri.getHost();
            server.port = uri.getPort();

            VmessUser vmessUser = new VmessUser();
            String rawUserInfo = uri.getRawUserInfo();
            if (rawUserInfo != null) {
                vmessUser.id = URLDecoder.decode(rawUserInfo.replace("+", "%2B"), "UTF-8");
            } else {
                vmessUser.id = nullable(uri.getUserInfo(), "");
            }
            vmessUser.security = query.getOrDefault("encryption", "auto");

            server.users.add(vmessUser);
            outbound.settings.vnext.add(server);

            // stream settings (transport + security)
            outbound.streamSettings = parseStreamSettings(query, uri.getHost());

            proxy.config = new Gson().toJson(outbound);
            return proxy;
        } catch (Exception e) {
            throw new BadShareLinkException(e);
        }
    }


    @Override
    public String marshal(Proxy proxy) throws MarshalProxyException {
        Outbound<VmessSettings> outbound = new Gson().fromJson(
                proxy.config, new TypeToken<Outbound<VmessSettings>>() {
                });

        VmessServerSettings server = outbound.settings.vnext.get(0);
        VmessUser vmessUser = server.users.get(0);
        StreamSettings streamSettings = outbound.streamSettings;

        // Build query params from stream settings
        Map<String, String> queries = marshalStreamSettingsQueries(streamSettings);

        // VMess-specific: encryption (omit if "auto" per spec recommendation)
        String encryption = nullable(vmessUser.security, "auto");
        if (!encryption.equals("auto")) {
            queries.put("encryption", encryption);
        }

        // Reorder: put encryption first, then the rest
        Map<String, String> orderedQueries = new LinkedHashMap<>();
        if (queries.containsKey("encryption")) {
            orderedQueries.put("encryption", queries.remove("encryption"));
        }
        orderedQueries.putAll(queries);

        return "vmess://"
                + quote(nullable(vmessUser.id, ""))
                + "@" + quoteHost(nullable(server.address, "")) + ":" + server.port
                + queryFromMap(orderedQueries)
                + "#" + quote(nullable(proxy.label, "VMess"));
    }
}
