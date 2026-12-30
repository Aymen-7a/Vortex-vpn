package com.github.vortexvpn.ui.proxy;

import android.app.Activity;
import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.google.android.material.textfield.TextInputEditText;

/** Preserve the saved wire format when editing an existing SSH/OpenVPN profile. */
final class PayloadModeControl {
    private final TextInputEditText payload;
    private final TextInputEditText proxy;
    private String stored = VortexTunnelSettings.PAYLOAD_MODE_LEGACY;

    PayloadModeControl(Activity owner) {
        payload = owner.findViewById(R.id.edit_payload);
        proxy = owner.findViewById(R.id.edit_remote_proxy);
    }

    void restore(VortexTunnelSettings settings) {
        stored = settings != null && settings.payloadMode != null
                ? settings.payloadMode : VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
    }

    String selectedMode() {
        return stored;
    }

    boolean validate(boolean usePayload, boolean useProxy) {
        payload.setError(null);
        proxy.setError(null);
        boolean accept = usePayload && VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS.equals(stored);
        if (usePayload) {
            String header = payload.getText() == null ? "" : payload.getText().toString();
            if (header.trim().isEmpty()) {
                payload.setError(payload.getResources().getText(R.string.payload_required));
            } else if (accept) {
                try {
                    LocalTunnelEngine.validateAcceptPayload(header);
                } catch (LocalTunnelEngine.TunnelException invalid) {
                    payload.setError(payload.getResources().getText(R.string.payload_accept_invalid));
                }
            }
        }
        if (useProxy) {
            String address = proxy.getText() == null ? "" : proxy.getText().toString().trim();
            if (!ProxyActivity.isValidHostPortSpec(address)) {
                proxy.setError(proxy.getResources().getText(R.string.payload_proxy_required));
            } else if (accept) {
                try {
                    LocalTunnelEngine.validateAcceptProxy(address);
                } catch (LocalTunnelEngine.TunnelException invalid) {
                    proxy.setError(proxy.getResources().getText(R.string.payload_accept_proxy_invalid));
                }
            }
        }
        return payload.getError() == null && proxy.getError() == null;
    }
}
