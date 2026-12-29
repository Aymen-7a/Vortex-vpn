package com.github.vortexvpn.ui.proxy;

import android.app.Activity;
import android.view.View;
import android.widget.TextView;

import com.github.vortexvpn.R;
import com.google.android.material.materialswitch.MaterialSwitch;

/** Presentation of supported options. Certificate policy is never changed here. */
final class TransportOptions {
    private TransportOptions() {}

    static MaterialSwitch bindMux(Activity editor, boolean supported) {
        MaterialSwitch mux = editor.findViewById(R.id.switch_mux);
        View scope = editor.findViewById(R.id.mux_scope);
        mux.setOnCheckedChangeListener((btn, enabled) ->
                scope.setVisibility(enabled && mux.getVisibility() == View.VISIBLE ? View.VISIBLE : View.GONE));
        mux.setVisibility(supported ? View.VISIBLE : View.GONE);
        return mux;
    }

    // Bind after the saved flags have been read. SwitchCompat can change through
    // a thumb drag, keyboard or accessibility action without a click callback.
    static void bind(MaterialSwitch fragment, MaterialSwitch payload, View fields, TextView packets) {
        fields.setVisibility(fragment.isChecked() ? View.VISIBLE : View.GONE);
        payload.setOnCheckedChangeListener((btn, enabled) -> {
            if (!enabled) return;
            if (payload.isEnabled()) fragment.setChecked(true);
            else payload.setChecked(false);
        });
        fragment.setOnCheckedChangeListener((btn, enabled) -> {
            if (!enabled) payload.setChecked(false);
            if (enabled && packets.getText().toString().trim().isEmpty()) packets.setText("tlshello");
            fields.setVisibility(enabled ? View.VISIBLE : View.GONE);
        });
    }

    static void update(Activity editor, boolean usePayload, MaterialSwitch fragment, MaterialSwitch payload) {
        payload.setEnabled(usePayload);
        if (!usePayload || !fragment.isChecked()) payload.setChecked(false);
        TextView hint = editor.findViewById(R.id.payload_fragment_hint);
        hint.setText(usePayload ? R.string.editor_payload_link : R.string.editor_payload_hint);
    }
}
