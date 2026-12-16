package com.github.vortexvpn.ui.proxy;

import android.view.View;
import android.widget.EditText;

import androidx.lifecycle.ViewModel;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** An unsaved editor draft survives activity recreation but is never written to a Bundle. */
public final class ProfileFormDraft extends ViewModel {
    private static final String[] FORM_SHAPING_FIELDS = {
            "NETWORK", "SECURITY", "NETWORK_TCP_HEADER", "NETWORK_HYSTERIA_HOP",
            "NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD",
            "NETWORK_XHTTP_EXTRA_XMUX", "MUX_ENABLED"
    };

    private record TextState(String text, int start, int end) {}

    private final Map<Integer, TextState> privateFields = new HashMap<>();
    private LinkedHashMap<String, String> adapterFields;
    private String downloadSettings;

    static void excludeFromViewState(EditText... views) {
        for (EditText view : views) {
            if (view != null) view.setSaveEnabled(false);
        }
    }

    void capturePrivateFields(EditText... views) {
        privateFields.clear();
        for (EditText view : views) {
            if (view == null || view.getId() == View.NO_ID || view.getText() == null) continue;
            privateFields.put(view.getId(), new TextState(
                    view.getText().toString(), view.getSelectionStart(), view.getSelectionEnd()));
        }
    }

    void restorePrivateFields(EditText... views) {
        for (EditText view : views) {
            if (view == null) continue;
            TextState state = privateFields.get(view.getId());
            if (state == null) continue;
            view.setText(state.text());
            if (state.start() >= 0 && state.end() >= 0) {
                view.setSelection(Math.min(state.start(), view.length()), Math.min(state.end(), view.length()));
            }
        }
        privateFields.clear();
    }

    void captureAdapter(ProxyEditTextAdapter adapter, String downloadSettings) {
        this.downloadSettings = downloadSettings;
        adapterFields = new LinkedHashMap<>();
        for (ProxyEditTextAdapter.Input input : adapter.getInputs()) {
            if (input instanceof ProxyEditTextAdapter.TextInput
                    || input instanceof ProxyEditTextAdapter.TextAreaInput
                    || input instanceof ProxyEditTextAdapter.SelectInput) {
                adapterFields.put(input.key, adapter.getValue(input.key));
            }
        }
    }

    boolean hasAdapter() {
        return adapterFields != null;
    }

    String downloadSettings() {
        return downloadSettings;
    }

    void restoreAdapter(ProxyEditTextAdapter adapter) {
        if (adapterFields == null) return;
        // Controls which create/remove child fields must restore before their children's values.
        for (String key : FORM_SHAPING_FIELDS) {
            if (adapterFields.containsKey(key) && adapter.exists(key)) {
                adapter.setValue(key, adapterFields.remove(key));
            }
        }
        for (Map.Entry<String, String> entry : adapterFields.entrySet()) {
            if (adapter.exists(entry.getKey())) adapter.setValue(entry.getKey(), entry.getValue());
        }
        adapterFields = null;
        downloadSettings = null;
    }

    @Override
    protected void onCleared() {
        privateFields.clear();
        adapterFields = null;
        downloadSettings = null;
    }
}
