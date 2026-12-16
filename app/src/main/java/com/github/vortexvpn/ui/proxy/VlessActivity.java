package com.github.vortexvpn.ui.proxy;

import com.github.vortexvpn.R;
import com.google.common.reflect.TypeToken;

import java.lang.reflect.Type;
import java.util.LinkedHashMap;
import java.util.List;

import com.github.vortexvpn.Utils;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.VlessServerSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VlessUser;

public class VlessActivity extends ProxyActivity<VlessSettings> {

    @Override
    protected boolean validateField(String key, String value) {
        switch (key) {
            case "ADDRESS":
            case "UUID":
            case "VLESS_ENCRYPTION":
                return !value.isEmpty();
            case "PORT":
                return Utils.isValidPort(value);
        }
        return super.validateField(key, value);
    }

    @Override
    protected Type getType() {
        return new TypeToken<Outbound<VlessSettings>>() {
        }.getType();
    }

    @Override
    protected VlessSettings buildProtocolSettings(IProxyEditor adapter) {
        VlessSettings vlessSettings = new VlessSettings();

        VlessServerSettings vnext = new VlessServerSettings();
        vnext.address = adapter.getValue("ADDRESS");
        vnext.port = Integer.parseInt(adapter.getValue("PORT"));

        VlessUser user = new VlessUser();
        user.id = adapter.getValue("UUID");
        String flow = adapter.getValue("FLOW");
        if (!flow.equals("none")) {
            user.flow = flow;
        } else {
            user.flow = "";
        }
        user.encryption = adapter.getValue("VLESS_ENCRYPTION");
        vnext.users.add(user);

        vlessSettings.vnext.add(vnext);

        return vlessSettings;
    }

    @Override
    protected LinkedHashMap<String, String> decodeOutboundConfig(Outbound<VlessSettings> outbound) {
        LinkedHashMap<String, String> hashMap = super.decodeOutboundConfig(outbound);
        VlessServerSettings vnext = outbound.settings.vnext.get(0);
        hashMap.put("ADDRESS", vnext.address);
        hashMap.put("PORT", String.valueOf(vnext.port));
        String flow = vnext.users.get(0).flow;
        if (flow == null || flow.isEmpty()) {
            hashMap.put("FLOW", "none");
        } else {
            hashMap.put("FLOW", flow);
        }
        hashMap.put("VLESS_ENCRYPTION", vnext.users.get(0).encryption);
        hashMap.put("UUID", vnext.users.get(0).id);
        return hashMap;
    }

    @Override
    protected String getProtocolName() {
        return "vless";
    }

    @Override
    protected void initializeInputs(IProxyEditor adapter) {
        adapter.addInput("ADDRESS", getString(R.string.address));
        adapter.addInput("PORT", getString(R.string.port));
        adapter.addInput("FLOW", getString(R.string.ui_editor_flow), List.of("none", "xtls-rprx-vision", "xtls-rprx-vision-udp443"));
        adapter.addInput("UUID", "UUID");
        adapter.addInput("VLESS_ENCRYPTION", getString(R.string.ui_editor_vless_encryption));
    }
}
