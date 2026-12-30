package com.github.vortexvpn.ui.proxy;

import com.google.common.reflect.TypeToken;

import java.lang.reflect.Type;
import java.util.LinkedHashMap;

import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.XHttpSettings;

public class XHttpStreamActivity extends ProxyActivity<XHttpSettings> {

    // This child editor only exposes security and finalmask. Preserve the
    // separate download transport while the parent edits its address and port.
    private XHttpSettings downloadTransport;

    @Override
    protected Outbound<XHttpSettings> buildOutboundConfig(IProxyEditor editor) {
        Outbound<XHttpSettings> outbound = super.buildOutboundConfig(editor);
        outbound.streamSettings.network = "xhttp";
        outbound.streamSettings.xHttpSettings = downloadTransport;
        return outbound;
    }

    @Override
    protected XHttpSettings buildProtocolSettings(IProxyEditor adapter) {
        return new XHttpSettings();
    }

    @Override
    protected LinkedHashMap<String, String> decodeOutboundConfig(Outbound<XHttpSettings> outbound) {
        downloadTransport = outbound.streamSettings == null ? null : outbound.streamSettings.xHttpSettings;
        if (outbound.streamSettings != null) outbound.streamSettings.network = "xhttp";
        return super.decodeOutboundConfig(outbound);
    }

    @Override
    protected Type getType() {
        return new TypeToken<Outbound<XHttpSettings>>() {
        }.getType();
    }

    @Override
    protected String getProtocolName() {
        return "xhttpstream";
    }

    @Override
    protected void initializeInputs(IProxyEditor adapter) {
    }

    @Override
    protected void afterInitializeInputs(IProxyEditor adapter) {
        adapter.removeInputByPrefix("NETWORK");
        adapter.removeInputByPrefix("GROUP");
        adapter.removeInputByPrefix("MUX_");
    }

    @Override
    protected void onInputChanged(IProxyEditor adapter, String key, String value) {
        super.onInputChanged(adapter, key, value);
    }

}
