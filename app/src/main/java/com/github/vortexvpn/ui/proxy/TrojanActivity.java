package com.github.vortexvpn.ui.proxy;

import com.github.vortexvpn.R;
import com.google.common.reflect.TypeToken;

import java.lang.reflect.Type;
import java.util.LinkedHashMap;

import com.github.vortexvpn.Utils;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.TrojanServerSettings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;

public class TrojanActivity extends ProxyActivity<TrojanSettings> {

    @Override
    protected boolean validateField(String key, String value) {
        switch (key) {
            case "ADDRESS":
            case "PASSWORD":
                return !value.isEmpty();
            case "PORT":
                return Utils.isValidPort(value);
        }
        return super.validateField(key, value);
    }

    @Override
    protected Type getType() {
        return new TypeToken<Outbound<TrojanSettings>>() {
        }.getType();
    }

    @Override
    protected TrojanSettings buildProtocolSettings(IProxyEditor adapter) {
        TrojanSettings trojanSettings = new TrojanSettings();

        TrojanServerSettings server = new TrojanServerSettings();
        server.address = adapter.getValue("ADDRESS");
        server.port = Integer.parseInt(adapter.getValue("PORT"));
        server.password = adapter.getValue("PASSWORD");
        trojanSettings.servers.add(server);

        return trojanSettings;
    }

    @Override
    protected LinkedHashMap<String, String> decodeOutboundConfig(Outbound<TrojanSettings> outbound) {
        LinkedHashMap<String, String> hashMap = super.decodeOutboundConfig(outbound);

        if (outbound != null && outbound.settings != null && outbound.settings.servers != null && !outbound.settings.servers.isEmpty()) {
            TrojanServerSettings trojanServerSettings = outbound.settings.servers.get(0);
            hashMap.put("PASSWORD", trojanServerSettings.password != null ? trojanServerSettings.password : "");
            hashMap.put("PORT", String.valueOf(trojanServerSettings.port > 0 ? trojanServerSettings.port : 443));
            hashMap.put("ADDRESS", trojanServerSettings.address != null ? trojanServerSettings.address : "");
        }

        return hashMap;
    }

    @Override
    protected String getProtocolName() {
        return "trojan";
    }

    @Override
    protected void initializeInputs(IProxyEditor adapter) {
        adapter.addInput("ADDRESS", getString(R.string.address));
        adapter.addInput("PORT", getString(R.string.port), "443");
        adapter.addInput("PASSWORD", getString(R.string.password_label));
    }

    @Override
    protected void afterInitializeInputs(IProxyEditor adapter) {
        super.afterInitializeInputs(adapter);
        adapter.setValue("SECURITY", "tls");
    }
}
