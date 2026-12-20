package com.github.vortexvpn.ui.proxy;

import android.app.Activity;
import android.view.View;
import android.widget.RadioGroup;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.google.android.material.textfield.TextInputEditText;

/** One selector and the same wire-format validation for all three profile editors. */
final class PayloadModeControl {
    private final RadioGroup group;
    private final TextInputEditText payload;
    private final TextInputEditText proxy;

    PayloadModeControl(Activity owner) {
        group = owner.findViewById(R.id.payload_mode);
        payload = owner.findViewById(R.id.edit_payload);
        proxy = owner.findViewById(R.id.edit_remote_proxy);
        View hint = owner.findViewById(R.id.payload_mode_accept_hint);
        group.setOnCheckedChangeListener((buttons, checkedId) -> {
            hint.setVisibility(checkedId == R.id.payload_mode_accept ? View.VISIBLE : View.GONE);
            payload.setError(null);
            proxy.setError(null);
        });
    }

    void restore(VortexTunnelSettings settings) {
        boolean accept = settings != null
                && VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS.equals(settings.payloadMode);
        group.check(accept ? R.id.payload_mode_accept : R.id.payload_mode_legacy);
    }

    String selectedMode() {
        return isAcceptSelected() ? VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS
                : VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
    }

    boolean isAcceptSelected() {
        return group.getCheckedRadioButtonId() == R.id.payload_mode_accept;
    }

    boolean validate(boolean usePayload, boolean useProxy) {
        payload.setError(null);
        proxy.setError(null);
        boolean accept = usePayload && isAcceptSelected();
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
