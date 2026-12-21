package com.github.vortexvpn.ui.proxy;

import android.app.Activity;
import android.view.View;
import android.widget.Button;
import android.widget.RadioGroup;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.google.android.material.textfield.TextInputEditText;

/** One selector and the same wire-format validation for all three profile editors. */
final class PayloadModeControl {
    // CONNECT is opaque to this listener. Xray sends the real request after the 101.
    static final String SINGLE_HEADER =
            "CONNECT [host_port] HTTP/1.1[crlf]Host: [host_port][crlf][crlf]";
    private final RadioGroup group;
    private final TextInputEditText payload;
    private final TextInputEditText proxy;
    private final Button preset;
    private String previousPayload;
    private int previousMode;

    PayloadModeControl(Activity owner) {
        group = owner.findViewById(R.id.payload_mode);
        payload = owner.findViewById(R.id.edit_payload);
        proxy = owner.findViewById(R.id.edit_remote_proxy);
        preset = owner.findViewById(R.id.payload_single_header);
        if (preset != null) preset.setOnClickListener(v -> togglePreset());
        View hint = owner.findViewById(R.id.payload_mode_accept_hint);
        group.setOnCheckedChangeListener((buttons, checkedId) -> {
            hint.setVisibility(checkedId == R.id.payload_mode_accept ? View.VISIBLE : View.GONE);
            if (previousPayload != null && checkedId == R.id.payload_mode_legacy) {
                restoreDraft();
            }
            payload.setError(null);
            proxy.setError(null);
        });
    }

    void showPresetFor(String network) {
        if (preset != null) {
            preset.setVisibility(VortexTunnelSettings.hasNativeHttpTransport(network)
                    ? View.VISIBLE : View.GONE);
        }
    }

    // Explicit editor action only. Keep drafts in this editor and never infer
    // a proxy type from a 403/404 or silently drop a second request on the wire.
    private void togglePreset() {
        if (previousPayload != null) {
            int mode = previousMode;
            restoreDraft();
            group.check(mode);
            return;
        }
        previousMode = group.getCheckedRadioButtonId();
        // RadioGroup can report the old ID while unchecking it. Only arm
        // the undo action once the programmatic selection has finished.
        group.check(R.id.payload_mode_accept);
        previousPayload = payload.getText() == null ? "" : payload.getText().toString();
        payload.setText(SINGLE_HEADER);
        payload.setError(null);
        preset.setText(R.string.payload_restore_previous);
    }

    private void restoreDraft() {
        payload.setText(previousPayload);
        previousPayload = null;
        payload.setError(null);
        preset.setText(R.string.payload_single_header);
    }

    void restore(VortexTunnelSettings settings) {
        previousPayload = null;
        if (preset != null) preset.setText(R.string.payload_single_header);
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
