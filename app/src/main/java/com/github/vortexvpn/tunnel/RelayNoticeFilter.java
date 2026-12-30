package com.github.vortexvpn.tunnel;

import com.github.vortexvpn.xrayconfig.HttpSettings;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.Socks5Settings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Match echoed values from the selected route before clipping a relay greeting. */
public final class RelayNoticeFilter {
    private final String[] accounts;

    private RelayNoticeFilter(List<String> values) {
        accounts = values.toArray(new String[0]);
    }

    /** Keep only the values needed at verification, never an entire profile or its key material. */
    public static RelayNoticeFilter forSettings(Object settings) {
        List<String> values = new ArrayList<>();
        if (settings instanceof OpenVpnProfile ovpn) {
            values.add(ovpn.username);
            values.add(ovpn.password);
        } else if (settings instanceof HttpSettings http) {
            values.add(http.user);
            values.add(http.pass);
        } else if (settings instanceof Socks5Settings socks) {
            values.add(socks.user);
            values.add(socks.pass);
        } else if (settings instanceof TrojanSettings trojan && trojan.servers != null) {
            for (var server : trojan.servers) if (server != null) values.add(server.password);
        } else if (settings instanceof ShadowsocksSettings ss && ss.servers != null) {
            for (var server : ss.servers) if (server != null) values.add(server.password);
        } else if (settings instanceof VlessSettings vless && vless.vnext != null) {
            for (var server : vless.vnext) {
                if (server == null || server.users == null) continue;
                for (var user : server.users) if (user != null) values.add(user.id);
            }
        } else if (settings instanceof VmessSettings vmess && vmess.vnext != null) {
            for (var server : vmess.vnext) {
                if (server == null || server.users == null) continue;
                for (var user : server.users) if (user != null) values.add(user.id);
            }
        } else {
            return null;
        }
        return new RelayNoticeFilter(values);
    }

    CharSequence display(CharSequence notice, String... transport) {
        if (notice == null || notice.length() == 0) return "";
        String[] redactions = Arrays.copyOf(accounts, accounts.length + transport.length);
        System.arraycopy(transport, 0, redactions, accounts.length, transport.length);
        return TunnelNotice.bounded(TunnelNotice.safeLines(notice, redactions));
    }
}
