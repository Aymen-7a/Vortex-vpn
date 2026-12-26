package com.github.vortexvpn.ui.proxy;

import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.AutoCompleteTextView;
import android.widget.LinearLayout;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonSyntaxException;

import java.lang.reflect.Type;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.StringJoiner;

import com.github.vortexvpn.R;
import com.github.vortexvpn.Utils;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.ProxyDao;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.ui.BlackBackground;
import com.github.vortexvpn.ui.NonFilterableArrayAdapter;
import com.github.vortexvpn.xrayconfig.GRPCSettings;
import com.github.vortexvpn.xrayconfig.HttpUpgradeSettings;
import com.github.vortexvpn.xrayconfig.HysteriaHop;
import com.github.vortexvpn.xrayconfig.HysteriaTransportSettings;
import com.github.vortexvpn.xrayconfig.KcpSettings;
import com.github.vortexvpn.xrayconfig.MuxSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.RawHeader;
import com.github.vortexvpn.xrayconfig.RawHttpHeaderRequest;
import com.github.vortexvpn.xrayconfig.RawSettings;
import com.github.vortexvpn.xrayconfig.RealitySettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.WsSettings;
import com.github.vortexvpn.xrayconfig.XHttpExtraSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;
import com.github.vortexvpn.xrayconfig.XHttpStreamSettings;
import com.github.vortexvpn.xrayconfig.XMuxSettings;

public abstract class ProxyActivity<T> extends AppCompatActivity {

    private final static String TAG = "ProxyActivity";

    protected ProxyEditTextAdapter adapter;

    private String label;
    private String subscription;
    private boolean inline;

    private String xhttpDownload = "";

    // Method and Tunnel Views
    private MaterialCardView cardMethod;
    private Chip chipPayload;
    private Chip chipProxy;
    private Chip chipTls;

    private MaterialCardView cardTunnel;
    private LinearLayout layoutPayloadFields;
    private LinearLayout layoutProxyFields;
    private LinearLayout layoutTlsFields;

    private TextInputEditText editPayload;
    private TextInputEditText editRemoteProxy;

    private TextInputEditText editSni;
    private AutoCompleteTextView spinnerTlsVersion;
    private MaterialSwitch switchAllowInsecure;

    private MaterialSwitch switchMux;

    private MaterialSwitch switchFragment;
    private LinearLayout layoutFragmentFields;
    private TextInputEditText editFragPackets;
    private TextInputEditText editFragLength;
    private TextInputEditText editFragInterval;
    private MaterialSwitch switchFragPayload;

    private boolean syncingTlsControls = false;
    private String savedPayloadMode = VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
    private String originalTcpPayload;
    private String listenerPin = "";
    private String listenerVerifyName = "";
    private String lastKnownAddress = "";
    private String initialLoadedConfig = null;
    private Proxy pendingShareProxy = null;
    private boolean pendingShareIncludeCreds = true;
    private com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy pendingSharePolicy = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        BlackBackground.apply(this);

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_proxy);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        label = getIntent().getStringExtra("LABEL");
        subscription = getIntent().getStringExtra("SUBSCRIPTION");
        String config = getIntent().getStringExtra("CONFIG");
        inline = getIntent().getBooleanExtra("INLINE", false);

        // Always load the freshest persisted configuration from Room when not inline
        if (!inline && label != null && subscription != null) {
            try {
                Proxy fresh = AppDatabase.getInstance().proxyDao().find(label, subscription);
                if (fresh != null && fresh.config != null && !fresh.config.isEmpty()) {
                    config = fresh.config;
                }
            } catch (Exception e) {
                Log.w(TAG, "Could not query fresh config from DB, falling back to intent extra");
            }
        }

        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle(label);
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

        bindTunnelViews();

        RecyclerView recyclerView = findViewById(R.id.recycler_view);
        recyclerView.setLayoutManager(new LinearLayoutManager(this));
        adapter = new ProxyEditTextAdapter();
        recyclerView.setAdapter(adapter);

        recyclerView.setItemAnimator(null);

        // initialize inputs
        if (!inline) {
            adapter.addInput("PROFILE_LABEL", getString(R.string.label), label != null ? label : "");
        }
        adapter.addGroupTitle("GROUP_PROXY", "Proxy settings");
        initializeInputs(adapter);
        if (hasStreamSettings()) {
            adapter.addGroupTitle("GROUP_NETWORK", "Transport");
            adapter.addInput("NETWORK", "Network", Arrays.asList("tcp", "ws", "httpupgrade", "xhttp", "hysteria", "grpc", "kcp"));
            adapter.addInputAfter("NETWORK", "NETWORK_TCP_HEADER", "TCP Header", Arrays.asList("none", "http"));
            adapter.addGroupTitle("GROUP_SECURITY", "Security");
            adapter.addInput("SECURITY", "Security", Arrays.asList("none", "tls", "reality"));
        } else {
            if (cardMethod != null) cardMethod.setVisibility(View.GONE);
            if (cardTunnel != null) cardTunnel.setVisibility(View.GONE);
        }
        adapter.addGroupTitle("GROUP_MUX", "Multiplex");
        adapter.addInput("MUX_ENABLED", "Multiplex", Arrays.asList("disabled", "enabled"));

        adapter.addGroupTitle("GROUP_FINALMASK", "Finalmask");
        adapter.addTextAreaInput("FINALMASK", "Finalmask JSON", "");

        afterInitializeInputs(adapter);

        adapter.setOnInputChangedListener((k, v) -> {
            onInputChanged(adapter, k, v);
        });

        // set existing values
        if (config != null && !config.isEmpty()) {
            Gson gson = new Gson();
            Outbound<T> outbound = gson.fromJson(config, getType());
            if (outbound != null) {
                LinkedHashMap<String, String> initials = decodeOutboundConfig(outbound);
                initials.forEach((k, v) -> {
                    adapter.setValue(k, v);
                });
            }
            initialLoadedConfig = new GsonBuilder().setPrettyPrinting().create().toJson(buildOutboundConfig(this.adapter));
        }
    }

    private void bindTunnelViews() {
        cardMethod = findViewById(R.id.card_method);
        chipPayload = findViewById(R.id.chip_payload);
        chipProxy = findViewById(R.id.chip_proxy);
        chipTls = findViewById(R.id.chip_tls);

        cardTunnel = findViewById(R.id.card_tunnel);
        layoutPayloadFields = findViewById(R.id.layout_payload_fields);
        layoutProxyFields = findViewById(R.id.layout_proxy_fields);
        layoutTlsFields = findViewById(R.id.layout_tls_fields);

        editPayload = findViewById(R.id.edit_payload);
        editRemoteProxy = findViewById(R.id.edit_remote_proxy);

        editSni = findViewById(R.id.edit_sni);
        spinnerTlsVersion = findViewById(R.id.spinner_tls_version);
        switchAllowInsecure = findViewById(R.id.switch_allow_insecure);
        if (switchAllowInsecure != null) {
            switchAllowInsecure.setChecked(true);
            switchAllowInsecure.setVisibility(View.VISIBLE);
            switchAllowInsecure.setOnCheckedChangeListener((btn, isChecked) -> {
                if (syncingTlsControls || adapter == null || separateProxyTls()) return;
                if (adapter.exists("SECURITY_TLS_ALLOW_INSECURE")) {
                    syncingTlsControls = true;
                    try {
                        adapter.setValue("SECURITY_TLS_ALLOW_INSECURE", isChecked ? "True" : "False");
                    } finally {
                        syncingTlsControls = false;
                    }
                }
            });
        }

        if (editSni != null) {
            editSni.addTextChangedListener(new android.text.TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {}

                @Override
                public void afterTextChanged(android.text.Editable s) {
                    if (syncingTlsControls || adapter == null || separateProxyTls()) return;
                    if (adapter.exists("SECURITY_TLS_SNI")) {
                        syncingTlsControls = true;
                        try {
                            adapter.setValue("SECURITY_TLS_SNI", s != null ? s.toString().trim() : "");
                        } finally {
                            syncingTlsControls = false;
                        }
                    }
                }
            });
        }

        switchMux = findViewById(R.id.switch_mux);

        switchFragment = findViewById(R.id.switch_fragment);
        layoutFragmentFields = findViewById(R.id.layout_fragment_fields);
        editFragPackets = findViewById(R.id.edit_frag_packets);
        if (editFragPackets != null) {
            editFragPackets.setText("tlshello");
            editFragPackets.setOnFocusChangeListener((v, hasFocus) -> {
                if (!hasFocus && (editFragPackets.getText() == null || editFragPackets.getText().toString().trim().isEmpty())) {
                    editFragPackets.setText("tlshello");
                }
            });
        }
        editFragLength = findViewById(R.id.edit_frag_length);
        editFragInterval = findViewById(R.id.edit_frag_interval);
        switchFragPayload = findViewById(R.id.switch_frag_payload);

        spinnerTlsVersion.setAdapter(new NonFilterableArrayAdapter(this, R.layout.list_item, List.of("Default", "TLSv1.2", "TLSv1.3")));
        spinnerTlsVersion.setText("Default", false);

        chipPayload.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        if (chipProxy != null) {
            chipProxy.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        }
        chipTls.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());

        switchFragment.setOnCheckedChangeListener((btn, isChecked) -> {
            if (editFragPackets != null && (editFragPackets.getText() == null || editFragPackets.getText().toString().trim().isEmpty())) {
                editFragPackets.setText("tlshello");
            }
            layoutFragmentFields.setVisibility(isChecked ? View.VISIBLE : View.GONE);
        });
        updateTunnelCardVisibility();
    }

    private void updateTunnelCardVisibility() {
        boolean usePayload = chipPayload != null && chipPayload.isChecked();
        boolean useProxy = chipProxy != null && chipProxy.isChecked();
        boolean useTls = chipTls != null && chipTls.isChecked();

        if (cardTunnel != null) {
            cardTunnel.setVisibility(hasStreamSettings() ? View.VISIBLE : View.GONE);
        }
        layoutPayloadFields.setVisibility(usePayload ? View.VISIBLE : View.GONE);
        if (layoutProxyFields != null) {
            layoutProxyFields.setVisibility(useProxy ? View.VISIBLE : View.GONE);
        }
        layoutTlsFields.setVisibility(useTls ? View.VISIBLE : View.GONE);
        if (switchFragPayload != null) {
            switchFragPayload.setVisibility(usePayload ? View.VISIBLE : View.GONE);
        }
    }

    /**
     * This method may be overridden to disable stream settings (network and security).
     */
    protected boolean hasStreamSettings() {
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
        } else if (item.getItemId() == R.id.rename_profile) {
            if (!inline) {
                com.github.vortexvpn.database.ProfileRenameHelper.showRenameDialog(
                        this,
                        label,
                        subscription,
                        newName -> {
                            label = newName;
                            if (getSupportActionBar() != null) {
                                getSupportActionBar().setTitle(label);
                            }
                            if (adapter != null && adapter.exists("PROFILE_LABEL")) {
                                adapter.setValue("PROFILE_LABEL", label);
                            }
                        }
                );
            }
            return true;
        } else if (item.getItemId() == R.id.save) {

            // save
            if (validate()) {
                Outbound<T> outbound = buildOutboundConfig(this.adapter);
                Gson gson = new GsonBuilder().setPrettyPrinting().create();
                String json = gson.toJson(outbound);

                if (!inline) {
                    if (adapter.exists("PROFILE_LABEL")) {
                        String editedLabel = adapter.getValue("PROFILE_LABEL").trim();
                        if (!editedLabel.isEmpty() && !editedLabel.equals(label)) {
                            com.github.vortexvpn.database.ProfileRenameHelper.renameProfile(
                                    this, label, editedLabel, subscription
                            );
                            label = editedLabel;
                        }
                    }
                    ProxyDao proxyDao = AppDatabase.getInstance().proxyDao();
                    boolean configChanged = initialLoadedConfig == null || !initialLoadedConfig.trim().equals(json.trim());
                    if (proxyDao.exists(label, subscription) > 0) {
                        if (configChanged) {
                            proxyDao.updateConfig(label, subscription, json);
                        }
                    } else {
                        Proxy proxy = new Proxy();
                        proxy.subscription = subscription;
                        proxy.label = label;
                        proxy.config = json;
                        proxy.protocol = getProtocolName();
                        proxyDao.add(proxy);
                        configChanged = true;
                    }

                    if (configChanged) {
                        VortexVpnService.markConfigStaleIfProfileActive(this, label, subscription);
                    }
                } else {
                    Intent intent = new Intent();
                    intent.putExtra("CONFIG", json);
                    setResult(RESULT_OK, intent);
                }

                finish();
            }

        } else if (item.getItemId() == R.id.share_profile) {
            if (validate()) {
                Outbound<T> outbound = buildOutboundConfig(this.adapter);
                Gson gson = new GsonBuilder().setPrettyPrinting().create();
                String json = gson.toJson(outbound);

                Proxy snapshot = new Proxy();
                snapshot.label = label != null && !label.isEmpty() ? label : getProtocolName();
                snapshot.subscription = subscription != null && !subscription.isEmpty() ? subscription : "none";
                snapshot.protocol = getProtocolName();
                snapshot.config = json;

                com.github.vortexvpn.ui.ShareUiHelper.showShareProfileDialog(
                        this,
                        snapshot,
                        new com.github.vortexvpn.ui.ShareUiHelper.VtxExportHandler() {
                            @Override
                            public void onRequestExportVtx(Proxy proxyToExport, boolean includeCreds) {
                                onRequestExportVtxWithPolicy(proxyToExport, includeCreds, null);
                            }

                            @Override
                            public void onRequestExportVtxWithPolicy(
                                    Proxy proxyToExport,
                                    boolean includeCreds,
                                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy
                            ) {
                                pendingShareProxy = proxyToExport;
                                pendingShareIncludeCreds = includeCreds;
                                pendingSharePolicy = policy;
                                Intent exportIntent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                                exportIntent.addCategory(Intent.CATEGORY_OPENABLE);
                                exportIntent.setType("application/octet-stream");
                                exportIntent.putExtra(Intent.EXTRA_TITLE,
                                        com.github.vortexvpn.ui.ShareUiHelper.sanitizeFilename(proxyToExport.label, ".vtx"));
                                startActivityForResult(exportIntent, 1001);
                            }
                        },
                        null
                );
            }
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.proxy_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    private boolean validate() {
        boolean valid = true;
        for (int i = 0; i < adapter.getInputs().size(); i++) {
            ProxyEditTextAdapter.Input input = adapter.getInputs().get(i);

            boolean old = input.validated;

            if (input instanceof ProxyEditTextAdapter.SelectInput) {
                input.validated = validateField(input.key, ((ProxyEditTextAdapter.SelectInput) input).value);
            } else if (input instanceof ProxyEditTextAdapter.TextInput) {
                input.validated = validateField(input.key, ((ProxyEditTextAdapter.TextInput) input).value);
            } else if (input instanceof ProxyEditTextAdapter.ButtonInput) {
                input.validated = validateField(input.key, "");
            } else if (input instanceof ProxyEditTextAdapter.TextAreaInput) {
                input.validated = validateField(input.key, ((ProxyEditTextAdapter.TextAreaInput) input).value);
            }
            if (!input.validated) {
                valid = false;
            }
            if (old != input.validated) {
                adapter.notifyItemChanged(i);
            }

        }

        if (hasStreamSettings()) {
            if (!validateTunnelFields()) {
                valid = false;
            }
            if (switchFragment != null && switchFragment.isChecked()) {
                String fragLen = editFragLength.getText() != null ? editFragLength.getText().toString().trim() : "";
                String fragInt = editFragInterval.getText() != null ? editFragInterval.getText().toString().trim() : "";
                if (!isValidNumericRange(fragLen, 1, 16384)) {
                    editFragLength.setError("Invalid range (e.g. 50-100)");
                    valid = false;
                } else {
                    editFragLength.setError(null);
                }
                if (!isValidNumericRange(fragInt, 0, 5000)) {
                    editFragInterval.setError("Invalid interval in ms (e.g. 10-20)");
                    valid = false;
                } else {
                    editFragInterval.setError(null);
                }
            }
        }

        return valid;
    }

    // Both layers may use TLS. Bind the card to the listener and SECURITY
    // to the native stream, using the same profile decision as the relay.
    private boolean separateProxyTls() {
        return adapter != null && chipPayload != null && chipPayload.isChecked()
                && chipProxy != null && chipProxy.isChecked() && chipTls != null && chipTls.isChecked()
                && V2RayPayload.supports(getProtocolName())
                && VortexTunnelSettings.hasNativeHttpTransport(adapter.getValue("NETWORK"))
                && !VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS.equals(savedPayloadMode)
                && V2RayPayload.isBareListener(String.valueOf(editRemoteProxy.getText()));
    }

    private boolean validateTunnelFields() {
        editPayload.setError(null);
        editRemoteProxy.setError(null);
        boolean proxy = chipProxy != null && chipProxy.isChecked();
        String address = proxy ? String.valueOf(editRemoteProxy.getText()).trim() : "";
        if (!chipPayload.isChecked()) {
            if (proxy && !isValidHostPortSpec(address)) {
                editRemoteProxy.setError(getText(R.string.payload_proxy_required));
                return false;
            }
            return true;
        }
        String text = editPayload.getText() == null ? "" : editPayload.getText().toString();
        if (text.isBlank()) editPayload.setError(getText(R.string.payload_required));
        if (proxy && address.isEmpty()) editRemoteProxy.setError(getText(R.string.payload_proxy_required));
        if (editPayload.getError() != null || editRemoteProxy.getError() != null) return false;
        String host = adapter.exists("ADDRESS") ? adapter.getValue("ADDRESS") : "";
        String port = adapter.exists("PORT") ? adapter.getValue("PORT") : "";
        if (host.isBlank() || !Utils.isValidPort(port)) return false;
        String sni = editSni.getText() == null ? "" : editSni.getText().toString().trim();
        boolean tls = chipTls.isChecked() || "tls".equals(adapter.getValue("SECURITY"));
        if (separateProxyTls() && sni.isEmpty()) sni = "[proxy_host]";
        if (!chipTls.isChecked() && adapter.exists("SECURITY_TLS_SNI")
                && !adapter.getValue("SECURITY_TLS_SNI").trim().isEmpty()) {
            sni = adapter.getValue("SECURITY_TLS_SNI").trim();
        }
        try {
            if (text.equals(originalTcpPayload) && "tcp".equals(adapter.getValue("NETWORK"))
                    && VortexTunnelSettings.PAYLOAD_MODE_LEGACY.equals(savedPayloadMode)
                    && text.toLowerCase(java.util.Locale.ROOT).contains("[ssl_split]")) {
                LocalTunnelEngine.validatePayloadTemplate(text);
                if (proxy && !isValidHostPortSpec(address)) {
                    editRemoteProxy.setError(getText(R.string.payload_proxy_required));
                    return false;
                }
                return true;
            }
            V2RayPayload.validate(host, Integer.parseInt(port), address, sni, tls, text);
            return true;
        } catch (LocalTunnelEngine.TunnelException invalid) {
            if (invalid.errorCode == ErrorCode.PROXY_CONNECT_REJECTED
                    || invalid.errorCode == ErrorCode.PROXY_AUTH_REQUIRED) {
                editRemoteProxy.setError(getText(R.string.v2ray_proxy_invalid));
            } else {
                editPayload.setError(getText(invalid.errorCode == ErrorCode.DNS_RESOLUTION_FAILED
                        ? R.string.v2ray_address_invalid : R.string.v2ray_payload_invalid));
            }
            return false;
        }
    }

    public static boolean isValidHostPortSpec(String hostPort) {
        if (hostPort == null) return false;
        String trimmed = hostPort.trim();
        if (trimmed.isEmpty()) return false;
        // Strip optional scheme like socks5:// or http://
        int schemeIdx = trimmed.indexOf("://");
        if (schemeIdx > 0) {
            trimmed = trimmed.substring(schemeIdx + 3);
        }
        // Strip optional user:pass@
        int atIdx = trimmed.lastIndexOf('@');
        if (atIdx >= 0) {
            trimmed = trimmed.substring(atIdx + 1);
        }
        int colonIdx = trimmed.lastIndexOf(':');
        if (colonIdx <= 0 || colonIdx == trimmed.length() - 1) return false;
        String host = trimmed.substring(0, colonIdx).trim();
        String portStr = trimmed.substring(colonIdx + 1).trim();
        if (host.isEmpty()) return false;
        return Utils.isValidPort(portStr);
    }

    public static boolean isValidNumericRange(String spec, int minAllowed, int maxAllowed) {
        if (spec == null || spec.trim().isEmpty()) return false;
        String[] parts = spec.trim().split("-");
        try {
            if (parts.length == 1) {
                int v = Integer.parseInt(parts[0].trim());
                return v >= minAllowed && v <= maxAllowed;
            } else if (parts.length == 2) {
                int min = Integer.parseInt(parts[0].trim());
                int max = Integer.parseInt(parts[1].trim());
                return min >= minAllowed && max <= maxAllowed && min <= max;
            }
        } catch (NumberFormatException ignored) {
        }
        return false;
    }

    protected boolean validateField(String key, String value) {
        if ("PROFILE_LABEL".equals(key)) {
            if (value == null || value.trim().isEmpty()) {
                return false;
            }
            String trimmed = value.trim();
            if (label != null && trimmed.equals(label)) {
                return true;
            }
            String sub = subscription != null ? subscription : "none";
            return AppDatabase.getInstance().proxyDao().exists(trimmed, sub) == 0;
        }
        if (key.equals("NETWORK_XHTTP_EXTRA_DOWNLOAD_BTN") && adapter.getValue("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD").equals("True")) {
            return !xhttpDownload.isEmpty();
        }
        switch (key) {
            case "SECURITY_REALITY_PUBLIC_KEY":
            case "NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS":
                return !value.isEmpty();
            case "NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT":
                return Utils.isValidPort(value);
            case "MUX_XUDP_CONCURRENCY":
            case "MUX_CONCURRENCY":
            case "NETWORK_HYSTERIA_HOP_INTERVAL":
            case "NETWORK_KCP_UPLINK":
            case "NETWORK_KCP_DOWNLINK":
            case "NETWORK_KCP_TTI":
            case "NETWORK_KCP_MTU":
            case "NETWORK_XHTTP_EXTRA_SC_MAX_BUFFERED_POSTS":
            case "NETWORK_XHTTP_EXTRA_SERVER_MAX_HEADER_BYTES":

                try {
                    Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    return false;
                }

                return true;

            case "FINALMASK":
            case "NETWORK_XHTTP_EXTRA_JSON":
                if (!value.isBlank()) {
                    try {
                        new Gson().fromJson(value, JsonObject.class);
                        return true;
                    } catch (JsonSyntaxException e) {
                        Log.w(TAG, "Invalid JSON for " + key);
                        return false;
                    }
                }
                return true;
        }

        return true;
    }

    // Xray also accepts a top-level downloadSettings when extra is absent.
    // Normalize a copy for the editor so saving an imported profile keeps its downlink.
    static String extraForEditor(XHttpSettings settings) {
        JsonObject extra = settings.extra == null ? new JsonObject() : settings.extra.deepCopy();
        if (settings.downloadSettings != null
                && (!extra.has("downloadSettings") || extra.get("downloadSettings").isJsonNull())) {
            extra.add("downloadSettings", settings.downloadSettings.deepCopy());
        }
        return extra.size() == 0 ? "" : new GsonBuilder().setPrettyPrinting().create().toJson(extra);
    }

    static void ensureDownloadTransport(XHttpStreamSettings down, String fallbackPath) {
        down.network = "xhttp";
        if (down.xHttpSettings == null) down.xHttpSettings = new XHttpSettings();
        if (down.xHttpSettings.path == null || down.xHttpSettings.path.isBlank()) {
            down.xHttpSettings.path = fallbackPath;
        }
    }

    abstract protected Type getType();

    protected Outbound<T> buildOutboundConfig(IProxyEditor adapter) {
        Outbound<T> outbound = new Outbound<>();
        outbound.protocol = getProtocolName();
        outbound.settings = buildProtocolSettings(adapter);

        outbound.streamSettings = new StreamSettings();

        String finalmaskString = Objects.requireNonNullElse(this.adapter.getValue("FINALMASK"), "");
        if (!finalmaskString.isBlank()) {
            try {
                outbound.streamSettings.finalmask = new Gson().fromJson(finalmaskString, JsonObject.class);
            } catch (JsonSyntaxException e) {
                Log.w(TAG, "Invalid finalmask JSON");
            }
        }

        boolean separateTls = separateProxyTls();
        if (hasStreamSettings()) {
            boolean usePayload = chipPayload != null && chipPayload.isChecked();
            boolean useProxy = chipProxy != null && chipProxy.isChecked();
            boolean useTls = chipTls != null && chipTls.isChecked();
            boolean fragmentEnabled = switchFragment != null && switchFragment.isChecked();
            String customPayload = editPayload.getText() != null ? editPayload.getText().toString() : "";
            String remoteProxy = editRemoteProxy.getText() != null ? editRemoteProxy.getText().toString().trim() : "";
            String sniFromCard = editSni.getText() != null ? editSni.getText().toString().trim() : "";
            String sniFromAdapter = adapter.exists("SECURITY_TLS_SNI") ? adapter.getValue("SECURITY_TLS_SNI").trim() : "";
            String effectiveSni = useTls ? (!sniFromCard.isEmpty() ? sniFromCard : sniFromAdapter)
                    : (!sniFromAdapter.isEmpty() ? sniFromAdapter : sniFromCard);

            boolean allowInsecure = switchAllowInsecure == null || switchAllowInsecure.isChecked();
            if (!useTls && adapter.exists("SECURITY_TLS_ALLOW_INSECURE")) {
                allowInsecure = !"False".equalsIgnoreCase(adapter.getValue("SECURITY_TLS_ALLOW_INSECURE"));
            }

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = usePayload;
            vt.payloadMode = savedPayloadMode;
            String transport = adapter.getValue("NETWORK");
            if (usePayload && V2RayPayload.supports(outbound.protocol)
                    && ("tcp".equals(transport) || "raw".equals(transport))
                    && !customPayload.equals(originalTcpPayload)) {
                vt.payloadMode = V2RayPayload.TEMPLATE_FORMAT;
            }
            vt.useProxy = useProxy;
            vt.proxyEnabled = useProxy;
            vt.useTls = useTls;
            vt.customPayload = customPayload;
            vt.remoteProxy = remoteProxy;
            vt.sni = separateTls ? sniFromCard : effectiveSni;
            if (separateTls) {
                vt.pinnedCertSha256 = listenerPin;
                vt.verifyPeerCertByName = listenerVerifyName;
            }
            vt.tlsVersion = spinnerTlsVersion.getText() != null ? spinnerTlsVersion.getText().toString() : "Default";
            vt.allowInsecure = allowInsecure;
            vt.mux = switchMux != null && switchMux.isChecked();
            vt.fragmentEnabled = fragmentEnabled;
            String fragPackets = (editFragPackets != null && editFragPackets.getText() != null)
                    ? editFragPackets.getText().toString().trim() : "";
            vt.fragmentPackets = fragPackets.isEmpty() ? "tlshello" : fragPackets;
            vt.fragmentLength = editFragLength.getText() != null ? editFragLength.getText().toString().trim() : "100-200";
            vt.fragmentInterval = editFragInterval.getText() != null ? editFragInterval.getText().toString().trim() : "10-20";
            vt.payloadFragmentation = usePayload && switchFragPayload != null && switchFragPayload.isChecked();

            if (vt.hasAnyConfiguredValues() || !vt.allowInsecure) {
                outbound.vortexTunnel = vt;
            } else {
                outbound.vortexTunnel = null;
            }
        }

        if (!hasStreamSettings()) return outbound;

        String network = this.adapter.getValue("NETWORK");
        outbound.streamSettings.network = network;
        switch (network) {
            case "tcp":
                outbound.streamSettings.rawSettings = new RawSettings();
                if (adapter.getValue("NETWORK_TCP_HEADER").equals("http")) {
                    outbound.streamSettings.rawSettings.header = new RawHeader();
                    outbound.streamSettings.rawSettings.header.type = "http";
                    outbound.streamSettings.rawSettings.header.request = new RawHttpHeaderRequest();
                    if (!adapter.getValue("NETWORK_TCP_HEADER_HTTP_HOST").isBlank()) {
                        outbound.streamSettings.rawSettings.header.request.headers.put("Host", adapter.getValue("NETWORK_TCP_HEADER_HTTP_HOST"));
                    }
                } else {
                    outbound.streamSettings.rawSettings.header = null;
                }
                break;
            case "ws":
                outbound.streamSettings.wsSettings = new WsSettings();
                String wsPath = adapter.getValue("NETWORK_WS_PATH");
                outbound.streamSettings.wsSettings.path = (wsPath == null || wsPath.isEmpty()) ? "/" : wsPath;
                outbound.streamSettings.wsSettings.host = Objects.requireNonNullElse(adapter.getValue("NETWORK_WS_HOST"), "").trim();
                break;
            case "httpupgrade":
                outbound.streamSettings.httpupgradeSettings = new HttpUpgradeSettings();
                outbound.streamSettings.httpupgradeSettings.path = adapter.getValue("NETWORK_HTTPUPGRADE_PATH");
                outbound.streamSettings.httpupgradeSettings.host = adapter.getValue("NETWORK_HTTPUPGRADE_HOST");
                break;
            case "xhttp":
                outbound.streamSettings.xHttpSettings = new XHttpSettings();
                outbound.streamSettings.xHttpSettings.mode = adapter.getValue("NETWORK_XHTTP_MODE");
                outbound.streamSettings.xHttpSettings.path = adapter.getValue("NETWORK_XHTTP_PATH");
                outbound.streamSettings.xHttpSettings.host = adapter.getValue("NETWORK_XHTTP_HOST");

                if ("Manual Input".equals(adapter.getValue("NETWORK_XHTTP_EXTRA"))) {
                    XHttpExtraSettings extra = new XHttpExtraSettings();

                    extra.headers = new HashMap<>();
                    for (String line : adapter.getValue("NETWORK_XHTTP_EXTRA_HEADERS").split("\\n")) {
                        if (line.isBlank()) continue;
                        String[] h = line.split(":", 2);
                        if (h.length < 2) continue;

                        extra.headers.put(h[0].strip(), h[1].strip());
                    }

                    extra.xPaddingBytes = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_BYTES");
                    extra.xPaddingObfsMode = "True".equals(adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_OBFS_MODE"));
                    extra.xPaddingHeader = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_HEADER");
                    extra.xPaddingKey = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_KEY");
                    extra.xPaddingMethod = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_METHOD");
                    extra.xPaddingPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_PLACEMENT");

                    extra.uplinkHTTPMethod = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_HTTP_METHOD");
                    extra.sessionPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_SESSION_PLACEMENT");
                    extra.sessionKey = adapter.getValue("NETWORK_XHTTP_EXTRA_SESSION_KEY");
                    extra.seqPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_SEQ_PLACEMENT");
                    extra.seqKey = adapter.getValue("NETWORK_XHTTP_EXTRA_SEQ_KEY");
                    extra.uplinkDataPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_PLACEMENT");
                    extra.uplinkDataKey = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_KEY");
                    extra.uplinkChunkSize = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_CHUNK_SIZE");

                    extra.noGRPCHeader = "True".equals(adapter.getValue("NETWORK_XHTTP_EXTRA_NO_GRPC_HEADER")) ? true : null;
                    extra.noSSEHeader = "True".equals(adapter.getValue("NETWORK_XHTTP_EXTRA_NO_SSE_HEADER")) ? true : null;
                    extra.scMaxEachPostBytes = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MAX_EACH_POST_BYTES");
                    extra.scMinPostsIntervalMs = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MIN_POSTS_INTERVAL_MS");
                    extra.scStreamUpServerSecs = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_STREAM_UP_SERVER_SECS");

                    String scMaxBufferedPostsStr = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MAX_BUFFERED_POSTS");
                    if (!scMaxBufferedPostsStr.isBlank()) {
                        try { extra.scMaxBufferedPosts = Long.parseLong(scMaxBufferedPostsStr); } catch (NumberFormatException ignored) {}
                    }
                    String serverMaxHeaderBytesStr = adapter.getValue("NETWORK_XHTTP_EXTRA_SERVER_MAX_HEADER_BYTES");
                    if (!serverMaxHeaderBytesStr.isBlank()) {
                        try { extra.serverMaxHeaderBytes = Integer.parseInt(serverMaxHeaderBytesStr); } catch (NumberFormatException ignored) {}
                    }

                    if (adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX").equals("Enabled")) {
                        extra.xmux = new XMuxSettings();
                        extra.xmux.maxConcurrency = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONCURRENCY");
                        extra.xmux.maxConnections = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONNECTIONS");
                        extra.xmux.cMaxReuseTimes = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_C_MAX_REUSE_TIMES");
                        extra.xmux.hMaxRequestTimes = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REQUEST_TIMES");
                        extra.xmux.hMaxReusableSecs = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REUSABLE_SECS");
                        extra.xmux.hKeepAlivePeriod = Long.valueOf(adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_KEEPALIVE_PEROID"));
                    }

                    if (adapter.getValue("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD").equals("True") && xhttpDownload != null && !xhttpDownload.isEmpty()) {
                        Gson gson = new Gson();
                        JsonElement downloadSettings = gson.fromJson(xhttpDownload, JsonObject.class).get("streamSettings");
                        if (downloadSettings != null) {
                            extra.downloadSettings = gson.fromJson(downloadSettings, XHttpStreamSettings.class);

                            ensureDownloadTransport(extra.downloadSettings, adapter.getValue("NETWORK_XHTTP_PATH"));
                            extra.downloadSettings.address = adapter.getValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS");
                            extra.downloadSettings.port = Integer.valueOf(adapter.getValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT"));
                        }
                    }

                    outbound.streamSettings.xHttpSettings.extra = new Gson().toJsonTree(extra).getAsJsonObject();
                } else if (!adapter.getValue("NETWORK_XHTTP_EXTRA_JSON").isEmpty()) {
                    outbound.streamSettings.xHttpSettings.extra = new Gson().fromJson(adapter.getValue("NETWORK_XHTTP_EXTRA_JSON"), JsonObject.class);
                }
                break;
            case "kcp":
                outbound.streamSettings.kcpSettings = new KcpSettings();
                outbound.streamSettings.kcpSettings.congestion = "True".equals(adapter.getValue("NETWORK_KCP_CONGESTION"));
                outbound.streamSettings.kcpSettings.mtu = Integer.parseInt(adapter.getValue("NETWORK_KCP_MTU"));
                outbound.streamSettings.kcpSettings.tti = Integer.parseInt(adapter.getValue("NETWORK_KCP_TTI"));
                outbound.streamSettings.kcpSettings.uplinkCapacity = Integer.parseInt(adapter.getValue("NETWORK_KCP_UPLINK"));
                outbound.streamSettings.kcpSettings.downlinkCapacity = Integer.parseInt(adapter.getValue("NETWORK_KCP_DOWNLINK"));
                break;
            case "grpc":
                outbound.streamSettings.grpcSettings = new GRPCSettings();
                outbound.streamSettings.grpcSettings.authority = adapter.getValue("NETWORK_GRPC_AUTHORITY");
                outbound.streamSettings.grpcSettings.multiMode = "multi".equals(adapter.getValue("NETWORK_GRPC_MODE"));
                outbound.streamSettings.grpcSettings.serviceName = adapter.getValue("NETWORK_GRPC_SERVICE_NAME");
                break;
            case "hysteria":
                outbound.streamSettings.hysteriaSettings = new HysteriaTransportSettings();
                outbound.streamSettings.hysteriaSettings.auth = adapter.getValue("NETWORK_HYSTERIA_AUTH");
                outbound.streamSettings.hysteriaSettings.down = adapter.getValue("NETWORK_HYSTERIA_DOWN");
                outbound.streamSettings.hysteriaSettings.up = adapter.getValue("NETWORK_HYSTERIA_UP");
                if ("True".equals(adapter.getValue("NETWORK_HYSTERIA_HOP"))) {
                    outbound.streamSettings.hysteriaSettings.udphop = new HysteriaHop();
                    outbound.streamSettings.hysteriaSettings.udphop.port = adapter.getValue("NETWORK_HYSTERIA_HOP_PORTS");
                    outbound.streamSettings.hysteriaSettings.udphop.interval = Integer.parseInt(adapter.getValue("NETWORK_HYSTERIA_HOP_INTERVAL"));
                }
                break;
        }

        boolean tunnelPayloadOrProxyWithoutTls = (chipPayload != null && chipPayload.isChecked()
                || (chipProxy != null && chipProxy.isChecked()))
                && (chipTls == null || !chipTls.isChecked());
        String security = this.adapter.getValue("SECURITY");
        // An HTTP preface is removed before Xray starts TLS. Preserve the native security setting.
        boolean nativePayload = chipPayload != null && chipPayload.isChecked()
                && V2RayPayload.usesNativeTransport(network, outbound.vortexTunnel,
                        adapter.exists("ADDRESS") ? adapter.getValue("ADDRESS") : "");
        if (!nativePayload && tunnelPayloadOrProxyWithoutTls && "tls".equals(security)) {
            security = "none";
        }
        if (security.equals("tls")) {
            outbound.streamSettings.security = "tls";
            outbound.streamSettings.tlsSettings = new TLSSettings();
            if (adapter.getValue("SECURITY_TLS_FINGERPRINT").equals("None")) {
                outbound.streamSettings.tlsSettings.fingerprint = "";
            } else {
                outbound.streamSettings.tlsSettings.fingerprint = adapter.getValue("SECURITY_TLS_FINGERPRINT");
            }
            String tlsSni = adapter.getValue("SECURITY_TLS_SNI").trim();
            if (!separateTls && chipTls != null && chipTls.isChecked() && editSni != null && editSni.getText() != null) {
                String cardSni = editSni.getText().toString().trim();
                if (!cardSni.isEmpty()) {
                    tlsSni = cardSni;
                }
            }
            outbound.streamSettings.tlsSettings.serverName = tlsSni;
            outbound.streamSettings.tlsSettings.alpn = TLSSettings.parseAlpnCsv(adapter.getValue("SECURITY_TLS_ALPN"));
            boolean allowInsecure = true;
            if (adapter.exists("SECURITY_TLS_ALLOW_INSECURE")) {
                allowInsecure = !"False".equalsIgnoreCase(adapter.getValue("SECURITY_TLS_ALLOW_INSECURE"));
            } else if (separateTls) {
                allowInsecure = false;
            } else if (switchAllowInsecure != null) {
                allowInsecure = switchAllowInsecure.isChecked();
            }
            outbound.streamSettings.tlsSettings.allowInsecure = allowInsecure;
            if (outbound.vortexTunnel != null) {
                if (!separateTls) outbound.vortexTunnel.allowInsecure = allowInsecure;
            } else if (!allowInsecure) {
                outbound.vortexTunnel = new VortexTunnelSettings();
                outbound.vortexTunnel.allowInsecure = false;
            }
            if (!adapter.getValue("SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME").isBlank()) {
                outbound.streamSettings.tlsSettings.verifyPeerCertByName = adapter.getValue("SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME");
            }
            if (!adapter.getValue("SECURITY_TLS_PINNED_PEER_CERT_SHA256").isBlank()) {
                outbound.streamSettings.tlsSettings.pinnedPeerCertSha256 = adapter.getValue("SECURITY_TLS_PINNED_PEER_CERT_SHA256");
            }
        } else if (security.equals("reality")) {
            outbound.streamSettings.security = "reality";
            outbound.streamSettings.realitySettings = new RealitySettings();
            outbound.streamSettings.realitySettings.shortId = adapter.getValue("SECURITY_REALITY_SHORTID");
            outbound.streamSettings.realitySettings.fingerprint = adapter.getValue("SECURITY_REALITY_FINGERPRINT");
            outbound.streamSettings.realitySettings.serverName = adapter.getValue("SECURITY_REALITY_SNI");
            outbound.streamSettings.realitySettings.publicKey = adapter.getValue("SECURITY_REALITY_PUBLIC_KEY");
            if (adapter.getValue("SECURITY_REALITY_FINGERPRINT").equals("None")) {
                outbound.streamSettings.realitySettings.fingerprint = null;
            } else {
                outbound.streamSettings.realitySettings.fingerprint = adapter.getValue("SECURITY_REALITY_FINGERPRINT");
            }
            if (!adapter.getValue("SECURITY_REALITY_MLDSA65VERIFY").isBlank()) {
                outbound.streamSettings.realitySettings.mldsa65Verify = adapter.getValue("SECURITY_REALITY_MLDSA65VERIFY");
            } else {
                outbound.streamSettings.realitySettings.mldsa65Verify = null;
            }
        }

        if ("enabled".equals(this.adapter.getValue("MUX_ENABLED"))) {
            outbound.mux = new MuxSettings();
            outbound.mux.enabled = true;
            outbound.mux.concurrency = Integer.parseInt(adapter.getValue("MUX_CONCURRENCY"));
            outbound.mux.xudpConcurrency = Integer.parseInt(adapter.getValue("MUX_XUDP_CONCURRENCY"));
            outbound.mux.xudpProxyUDP443 = adapter.getValue("MUX_XUDP_PROXY_UDP443");
        }

        return outbound;
    }

    protected LinkedHashMap<String, String> decodeOutboundConfig(Outbound<T> outbound) {
        LinkedHashMap<String, String> initials = new LinkedHashMap<>();

        if (outbound.streamSettings != null && outbound.streamSettings.finalmask != null) {
            initials.put("FINALMASK", new GsonBuilder().setPrettyPrinting().create().toJson(outbound.streamSettings.finalmask));
        } else {
            initials.put("FINALMASK", "");
        }

        if (outbound.vortexTunnel != null) outbound.vortexTunnel.normalizeAndMigrate();
        boolean separateTls = outbound.streamSettings != null && V2RayPayload.supports(getProtocolName())
                && V2RayPayload.usesListenerTls(outbound.streamSettings.network, outbound.vortexTunnel);
        listenerPin = separateTls ? outbound.vortexTunnel.pinnedCertSha256 : "";
        listenerVerifyName = separateTls ? outbound.vortexTunnel.verifyPeerCertByName : "";
        boolean resolvedAllowInsecure = true;
        if (outbound.vortexTunnel != null) {
            resolvedAllowInsecure = outbound.vortexTunnel.allowInsecure;
            // Older payload profiles can omit the tunnel flag (default true).
            // Editing the preface must preserve the native transport's stricter TLS setting.
            if (!separateTls && outbound.vortexTunnel.usePayload && outbound.streamSettings != null
                    && VortexTunnelSettings.hasNativeHttpTransport(outbound.streamSettings.network)
                    && "tls".equals(outbound.streamSettings.security)
                    && outbound.streamSettings.tlsSettings != null
                    && Boolean.FALSE.equals(outbound.streamSettings.tlsSettings.allowInsecure)) {
                resolvedAllowInsecure = false;
            }
        } else if (outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null
                && outbound.streamSettings.tlsSettings.allowInsecure != null) {
            resolvedAllowInsecure = outbound.streamSettings.tlsSettings.allowInsecure;
        }

        String resolvedSni = "";
        if (outbound.vortexTunnel != null && outbound.vortexTunnel.sni != null && !outbound.vortexTunnel.sni.trim().isEmpty()) {
            resolvedSni = outbound.vortexTunnel.sni.trim();
        } else if (!separateTls && outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null
                && outbound.streamSettings.tlsSettings.serverName != null) {
            resolvedSni = outbound.streamSettings.tlsSettings.serverName.trim();
        }

        if (outbound.vortexTunnel != null) {
            savedPayloadMode = outbound.vortexTunnel.payloadMode;
            String transport = outbound.streamSettings == null ? null : outbound.streamSettings.network;
            originalTcpPayload = (transport == null || "tcp".equals(transport) || "raw".equals(transport))
                    ? outbound.vortexTunnel.customPayload : null;
            chipPayload.setChecked(outbound.vortexTunnel.usePayload);
            if (chipProxy != null) {
                chipProxy.setChecked(outbound.vortexTunnel.useProxy);
            }
            chipTls.setChecked(outbound.vortexTunnel.useTls);
            editPayload.setText(outbound.vortexTunnel.customPayload);
            editRemoteProxy.setText(outbound.vortexTunnel.remoteProxy);
            syncingTlsControls = true;
            try {
                editSni.setText(resolvedSni);
                if (switchAllowInsecure != null) {
                    switchAllowInsecure.setChecked(resolvedAllowInsecure);
                }
            } finally {
                syncingTlsControls = false;
            }
            spinnerTlsVersion.setText(outbound.vortexTunnel.tlsVersion, false);
            switchMux.setChecked(outbound.vortexTunnel.mux);
            switchFragment.setChecked(outbound.vortexTunnel.fragmentEnabled);
            editFragPackets.setText((outbound.vortexTunnel.fragmentPackets != null && !outbound.vortexTunnel.fragmentPackets.trim().isEmpty())
                    ? outbound.vortexTunnel.fragmentPackets.trim() : "tlshello");
            editFragLength.setText(outbound.vortexTunnel.fragmentLength);
            editFragInterval.setText(outbound.vortexTunnel.fragmentInterval);
            switchFragPayload.setChecked(outbound.vortexTunnel.payloadFragmentation);
            layoutFragmentFields.setVisibility(outbound.vortexTunnel.fragmentEnabled ? View.VISIBLE : View.GONE);
            updateTunnelCardVisibility();
        } else {
            savedPayloadMode = VortexTunnelSettings.PAYLOAD_MODE_LEGACY;
            originalTcpPayload = null;
            chipPayload.setChecked(false);
            if (chipProxy != null) chipProxy.setChecked(false);
            chipTls.setChecked(false);
            syncingTlsControls = true;
            try {
                editSni.setText(resolvedSni);
                if (switchAllowInsecure != null) {
                    switchAllowInsecure.setChecked(resolvedAllowInsecure);
                }
            } finally {
                syncingTlsControls = false;
            }
            switchFragment.setChecked(false);
            if (editFragPackets != null) {
                editFragPackets.setText("tlshello");
            }
            if (switchFragPayload != null) {
                switchFragPayload.setChecked(false);
            }
            layoutFragmentFields.setVisibility(View.GONE);
            updateTunnelCardVisibility();
        }

        if (!hasStreamSettings()) return initials;

        if (outbound.streamSettings == null || outbound.streamSettings.network == null) return initials;

        String network = switch (outbound.streamSettings.network) {
            case "splithttp" -> "xhttp";
            case "raw" -> "tcp";
            default -> outbound.streamSettings.network;
        };
        initials.put("NETWORK", network);
        switch (network) {
            case "tcp":
                if (outbound.streamSettings.rawSettings != null && outbound.streamSettings.rawSettings.header != null && "http".equals(outbound.streamSettings.rawSettings.header.type)) {
                    initials.put("NETWORK_TCP_HEADER", "http");
                    if (outbound.streamSettings.rawSettings.header.request != null && outbound.streamSettings.rawSettings.header.request.headers != null && outbound.streamSettings.rawSettings.header.request.headers.containsKey("Host")) {
                        initials.put("NETWORK_TCP_HEADER_HTTP_HOST", outbound.streamSettings.rawSettings.header.request.headers.get("Host"));
                    } else {
                        initials.put("NETWORK_TCP_HEADER_HTTP_HOST", "");
                    }
                } else {
                    initials.put("NETWORK_TCP_HEADER", "none");
                }
                break;
            case "ws":
                if (outbound.streamSettings.wsSettings != null) {
                    initials.put("NETWORK_WS_PATH", Objects.requireNonNullElse(outbound.streamSettings.wsSettings.path, "/"));
                    initials.put("NETWORK_WS_HOST", Objects.requireNonNullElse(outbound.streamSettings.wsSettings.host, ""));
                } else {
                    initials.put("NETWORK_WS_PATH", "/");
                    initials.put("NETWORK_WS_HOST", "");
                }
                break;
            case "httpupgrade":
                if (outbound.streamSettings.httpupgradeSettings != null) {
                    initials.put("NETWORK_HTTPUPGRADE_PATH", Objects.requireNonNullElse(outbound.streamSettings.httpupgradeSettings.path, "/"));
                    initials.put("NETWORK_HTTPUPGRADE_HOST", Objects.requireNonNullElse(outbound.streamSettings.httpupgradeSettings.host, ""));
                } else {
                    initials.put("NETWORK_HTTPUPGRADE_PATH", "/");
                    initials.put("NETWORK_HTTPUPGRADE_HOST", "");
                }
                break;
            case "xhttp":
                if (inline || outbound.streamSettings.xHttpSettings == null) break;
                initials.put("NETWORK_XHTTP_MODE", Objects.requireNonNullElse(outbound.streamSettings.xHttpSettings.mode, "auto"));
                initials.put("NETWORK_XHTTP_PATH", Objects.requireNonNullElse(outbound.streamSettings.xHttpSettings.path, "/"));
                initials.put("NETWORK_XHTTP_HOST", Objects.requireNonNullElse(outbound.streamSettings.xHttpSettings.host, ""));

                initials.put("NETWORK_XHTTP_EXTRA", "Edit JSON");
                initials.put("NETWORK_XHTTP_EXTRA_JSON", extraForEditor(outbound.streamSettings.xHttpSettings));
                break;
            case "hysteria":
                if (outbound.streamSettings.hysteriaSettings == null) break;
                initials.put("NETWORK_HYSTERIA_AUTH", Objects.requireNonNullElse(outbound.streamSettings.hysteriaSettings.auth, ""));
                initials.put("NETWORK_HYSTERIA_DOWN", Objects.requireNonNullElse(outbound.streamSettings.hysteriaSettings.down, "10 mb"));
                initials.put("NETWORK_HYSTERIA_UP", Objects.requireNonNullElse(outbound.streamSettings.hysteriaSettings.up, "5 mb"));
                if (outbound.streamSettings.hysteriaSettings.udphop != null) {
                    initials.put("NETWORK_HYSTERIA_HOP", "True");
                    initials.put("NETWORK_HYSTERIA_HOP_PORTS", Objects.requireNonNullElse(outbound.streamSettings.hysteriaSettings.udphop.port, "443"));
                    initials.put("NETWORK_HYSTERIA_HOP_INTERVAL", String.valueOf(outbound.streamSettings.hysteriaSettings.udphop.interval));
                } else {
                    initials.put("NETWORK_HYSTERIA_HOP", "False");
                }
                break;
            case "grpc":
                if (outbound.streamSettings.grpcSettings == null) break;
                initials.put("NETWORK_GRPC_AUTHORITY", Objects.requireNonNullElse(outbound.streamSettings.grpcSettings.authority, ""));
                initials.put("NETWORK_GRPC_SERVICE_NAME", Objects.requireNonNullElse(outbound.streamSettings.grpcSettings.serviceName, ""));
                initials.put("NETWORK_GRPC_MODE", outbound.streamSettings.grpcSettings.multiMode ? "multi" : "gun");
                break;
            case "kcp":
                if (outbound.streamSettings.kcpSettings == null) break;
                initials.put("NETWORK_KCP_MTU", String.valueOf(outbound.streamSettings.kcpSettings.mtu));
                initials.put("NETWORK_KCP_TTI", String.valueOf(outbound.streamSettings.kcpSettings.tti));
                initials.put("NETWORK_KCP_UPLINK", String.valueOf(outbound.streamSettings.kcpSettings.uplinkCapacity));
                initials.put("NETWORK_KCP_DOWNLINK", String.valueOf(outbound.streamSettings.kcpSettings.downlinkCapacity));
                initials.put("NETWORK_KCP_CONGESTION", outbound.streamSettings.kcpSettings.congestion ? "True" : "False");
                break;
        }

        if (outbound.streamSettings.security != null && !outbound.streamSettings.security.isEmpty()) {
            if (outbound.streamSettings.security.equals("tls") && outbound.streamSettings.tlsSettings != null) {
                initials.put("SECURITY", "tls");
                String tlsSni = Objects.requireNonNullElse(outbound.streamSettings.tlsSettings.serverName, "");
                if (!separateTls && tlsSni.isEmpty() && !resolvedSni.isEmpty()) {
                    tlsSni = resolvedSni;
                }
                initials.put("SECURITY_TLS_SNI", tlsSni);
                boolean serverInsecure = separateTls
                        ? Boolean.TRUE.equals(outbound.streamSettings.tlsSettings.allowInsecure) : resolvedAllowInsecure;
                initials.put("SECURITY_TLS_ALLOW_INSECURE", serverInsecure ? "True" : "False");
                initials.put("SECURITY_TLS_ALPN", outbound.streamSettings.tlsSettings.alpn != null ? String.join(",", outbound.streamSettings.tlsSettings.alpn) : "h2,http/1.1");
                if (outbound.streamSettings.tlsSettings.fingerprint == null || outbound.streamSettings.tlsSettings.fingerprint.isEmpty()) {
                    initials.put("SECURITY_TLS_FINGERPRINT", "None");
                } else {
                    initials.put("SECURITY_TLS_FINGERPRINT", outbound.streamSettings.tlsSettings.fingerprint);
                }
                initials.put("SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME", Objects.requireNonNullElse(outbound.streamSettings.tlsSettings.verifyPeerCertByName, ""));
                initials.put("SECURITY_TLS_PINNED_PEER_CERT_SHA256", Objects.requireNonNullElse(outbound.streamSettings.tlsSettings.pinnedPeerCertSha256, ""));
            } else if (outbound.streamSettings.security.equals("reality") && outbound.streamSettings.realitySettings != null) {
                initials.put("SECURITY", "reality");
                initials.put("SECURITY_REALITY_SNI", Objects.requireNonNullElse(outbound.streamSettings.realitySettings.serverName, ""));
                initials.put("SECURITY_REALITY_SHORTID", Objects.requireNonNullElse(outbound.streamSettings.realitySettings.shortId, ""));
                initials.put("SECURITY_REALITY_PUBLIC_KEY", Objects.requireNonNullElse(outbound.streamSettings.realitySettings.publicKey, ""));
                initials.put("SECURITY_REALITY_FINGERPRINT", Objects.requireNonNullElse(outbound.streamSettings.realitySettings.fingerprint, "None"));
                initials.put("SECURITY_REALITY_MLDSA65VERIFY", Objects.requireNonNullElse(outbound.streamSettings.realitySettings.mldsa65Verify, ""));
            } else {
                initials.put("SECURITY", "none");
            }
        } else {
            initials.put("SECURITY", "none");
        }

        if (outbound.mux != null && outbound.mux.enabled) {
            initials.put("MUX_ENABLED", "enabled");
            initials.put("MUX_CONCURRENCY", String.valueOf(outbound.mux.concurrency));
            initials.put("MUX_XUDP_CONCURRENCY", String.valueOf(outbound.mux.xudpConcurrency));
            initials.put("MUX_XUDP_PROXY_UDP443", outbound.mux.xudpProxyUDP443);
        } else {
            initials.put("MUX_ENABLED", "disabled");
        }

        return initials;
    }

    abstract protected T buildProtocolSettings(IProxyEditor adapter);

    abstract protected String getProtocolName();

    abstract protected void initializeInputs(IProxyEditor adapter);

    protected void afterInitializeInputs(IProxyEditor adapter) {

    }

    protected void onInputChanged(IProxyEditor adapter, String key, String value) {
        if (!hasStreamSettings()) return;

        switch (key) {
            case "NETWORK":
                String prevWsPath = adapter.exists("NETWORK_WS_PATH") ? adapter.getValue("NETWORK_WS_PATH") : "/";
                String prevWsHost = adapter.exists("NETWORK_WS_HOST") ? adapter.getValue("NETWORK_WS_HOST") : "";
                String prevHuPath = adapter.exists("NETWORK_HTTPUPGRADE_PATH") ? adapter.getValue("NETWORK_HTTPUPGRADE_PATH") : "/";
                String prevHuHost = adapter.exists("NETWORK_HTTPUPGRADE_HOST") ? adapter.getValue("NETWORK_HTTPUPGRADE_HOST") : "";
                adapter.removeInputByPrefix("NETWORK_");
                switch (value) {
                    case "tcp":
                        adapter.addInputAfter("NETWORK", "NETWORK_TCP_HEADER", "TCP Header", Arrays.asList("none", "http"));
                        break;
                    case "ws":
                        adapter.addInputAfter("NETWORK", "NETWORK_WS_PATH", "Websocket Path", (prevWsPath == null || prevWsPath.isEmpty()) ? "/" : prevWsPath);
                        adapter.addInputAfter("NETWORK", "NETWORK_WS_HOST", "Websocket Host", prevWsHost != null ? prevWsHost : "");
                        break;
                    case "httpupgrade":
                        adapter.addInputAfter("NETWORK", "NETWORK_HTTPUPGRADE_PATH", "HttpUpgrade Path", (prevHuPath == null || prevHuPath.isEmpty()) ? "/" : prevHuPath);
                        adapter.addInputAfter("NETWORK", "NETWORK_HTTPUPGRADE_HOST", "HttpUpgrade Host", prevHuHost != null ? prevHuHost : "");
                        break;
                    case "xhttp":
                        adapter.addInputAfter("NETWORK", "NETWORK_XHTTP_EXTRA", "XHTTP Extra", List.of("Edit JSON", "Manual Input"));
                        adapter.addGroupTitleAfter("NETWORK", "NETWORK_XHTTP_TITLE_EXTRA", "XHTTP Extra");
                        adapter.addInputAfter("NETWORK", "NETWORK_XHTTP_HOST", "XHTTP Host", "");
                        adapter.addInputAfter("NETWORK", "NETWORK_XHTTP_PATH", "XHTTP Path", "/");
                        adapter.addInputAfter("NETWORK", "NETWORK_XHTTP_MODE", "XHTTP Mode", List.of("auto", "packet-up", "stream-up", "stream-one"));
                        break;
                    case "kcp":
                        adapter.addInputAfter("NETWORK", "NETWORK_KCP_MTU", "KCP MTU", "1350");
                        adapter.addInputAfter("NETWORK", "NETWORK_KCP_TTI", "KCP TTI", "50");
                        adapter.addInputAfter("NETWORK", "NETWORK_KCP_DOWNLINK", "KCP Downlink", "100");
                        adapter.addInputAfter("NETWORK", "NETWORK_KCP_UPLINK", "KCP Uplink", "5");
                        adapter.addInputAfter("NETWORK", "NETWORK_KCP_CONGESTION", "KCP Congestion Control", List.of("True", "False"));
                        break;
                    case "grpc":
                        adapter.addInputAfter("NETWORK", "NETWORK_GRPC_SERVICE_NAME", "gRPC Service Name", "");
                        adapter.addInputAfter("NETWORK", "NETWORK_GRPC_MODE", "gRPC Mode", List.of("gun", "multi"));
                        adapter.addInputAfter("NETWORK", "NETWORK_GRPC_AUTHORITY", "gRPC Authority", "");
                        break;
                    case "hysteria":
                        adapter.addInputAfter("NETWORK", "NETWORK_HYSTERIA_AUTH", "Hysteria Auth", "");
                        adapter.addInputAfter("NETWORK", "NETWORK_HYSTERIA_DOWN", "Hysteria Downlink Bandwidth", "10 mb");
                        adapter.addInputAfter("NETWORK", "NETWORK_HYSTERIA_UP", "Hysteria Uplink Bandwidth", "5 mb");
                        adapter.addInputAfter("NETWORK", "NETWORK_HYSTERIA_HOP", "Hysteria UDP Hop", List.of("False", "True"));
                        break;
                }
                break;

            case "ADDRESS":
                String newAddr = value != null ? value.trim() : "";
                if (!lastKnownAddress.isEmpty() && !lastKnownAddress.equals(newAddr) && !newAddr.isEmpty()) {
                    // When the user updates the Server Address, also update SNI/WS Host if they were still set to the previous Server Address
                    if (adapter.exists("SECURITY_TLS_SNI") && lastKnownAddress.equals(adapter.getValue("SECURITY_TLS_SNI").trim())) {
                        adapter.setValue("SECURITY_TLS_SNI", newAddr);
                    }
                    if (adapter.exists("NETWORK_WS_HOST") && lastKnownAddress.equals(adapter.getValue("NETWORK_WS_HOST").trim())) {
                        adapter.setValue("NETWORK_WS_HOST", newAddr);
                    }
                    if (!separateProxyTls() && editSni != null && editSni.getText() != null && lastKnownAddress.equals(editSni.getText().toString().trim())) {
                        syncingTlsControls = true;
                        try {
                            editSni.setText(newAddr);
                        } finally {
                            syncingTlsControls = false;
                        }
                    }
                }
                lastKnownAddress = newAddr;
                break;

            case "SECURITY_TLS_SNI":
                if (!syncingTlsControls && !separateProxyTls() && editSni != null) {
                    syncingTlsControls = true;
                    try {
                        String currentCardSni = editSni.getText() != null ? editSni.getText().toString() : "";
                        if (!Objects.equals(currentCardSni, value)) {
                            editSni.setText(value);
                        }
                    } finally {
                        syncingTlsControls = false;
                    }
                }
                break;

            case "SECURITY_TLS_ALLOW_INSECURE":
                if (!syncingTlsControls && !separateProxyTls() && switchAllowInsecure != null) {
                    syncingTlsControls = true;
                    try {
                        switchAllowInsecure.setChecked(!"False".equalsIgnoreCase(value));
                    } finally {
                        syncingTlsControls = false;
                    }
                }
                break;

            case "SECURITY":
                String prevTlsSni = adapter.exists("SECURITY_TLS_SNI") ? adapter.getValue("SECURITY_TLS_SNI")
                        : (!separateProxyTls() && editSni != null && editSni.getText() != null ? editSni.getText().toString().trim() : "");
                String prevTlsAllowInsecure = adapter.exists("SECURITY_TLS_ALLOW_INSECURE")
                        ? adapter.getValue("SECURITY_TLS_ALLOW_INSECURE")
                        : (!separateProxyTls() && (switchAllowInsecure == null || switchAllowInsecure.isChecked()) ? "True" : "False");
                String prevTlsAlpn = adapter.exists("SECURITY_TLS_ALPN") ? adapter.getValue("SECURITY_TLS_ALPN") : "h2,http/1.1";
                String prevTlsVerify = adapter.exists("SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME") ? adapter.getValue("SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME") : "";
                String prevTlsPin = adapter.exists("SECURITY_TLS_PINNED_PEER_CERT_SHA256") ? adapter.getValue("SECURITY_TLS_PINNED_PEER_CERT_SHA256") : "";
                adapter.removeInputByPrefix("SECURITY_");
                if (value.equals("tls")) {
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_SNI", "TLS Server Name", prevTlsSni);
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_ALLOW_INSECURE", "Allow Insecure", List.of("True", "False"));
                    adapter.setValue("SECURITY_TLS_ALLOW_INSECURE", prevTlsAllowInsecure);
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_ALPN", "TLS ALPN", (prevTlsAlpn == null || prevTlsAlpn.isEmpty()) ? "h2,http/1.1" : prevTlsAlpn);
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_FINGERPRINT", "TLS Fingerprint", List.of("None", "chrome", "firefox", "random", "randomized"));
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME", "TLS Verify Peer Cert By Name", prevTlsVerify);
                    adapter.addInputAfter("SECURITY", "SECURITY_TLS_PINNED_PEER_CERT_SHA256", "TLS Pinned Peer Cert SHA256", prevTlsPin);
                } else if (value.equals("reality")) {
                    adapter.addInputAfter("SECURITY", "SECURITY_REALITY_MLDSA65VERIFY", "REALITY MLDSA65 Public Key");
                    adapter.addInputAfter("SECURITY", "SECURITY_REALITY_SNI", "REALITY Server Name");
                    adapter.addInputAfter("SECURITY", "SECURITY_REALITY_FINGERPRINT", "REALITY Fingerprint", List.of("chrome", "firefox", "random", "randomized"));
                    adapter.addInputAfter("SECURITY", "SECURITY_REALITY_SHORTID", "REALITY Short ID");
                    adapter.addInputAfter("SECURITY", "SECURITY_REALITY_PUBLIC_KEY", "REALITY Public Key");
                }
                break;

            case "NETWORK_XHTTP_EXTRA":
                String jsonStr = adapter.getValue("NETWORK_XHTTP_EXTRA_JSON");
                String manualHeaders = adapter.getValue("NETWORK_XHTTP_EXTRA_HEADERS");
                String manualXPaddingBytes = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_BYTES");
                String manualXPaddingObfsMode = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_OBFS_MODE");
                String manualXPaddingHeader = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_HEADER");
                String manualXPaddingKey = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_KEY");
                String manualXPaddingMethod = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_METHOD");
                String manualXPaddingPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_X_PADDING_PLACEMENT");
                String manualUplinkHTTPMethod = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_HTTP_METHOD");
                String manualSessionPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_SESSION_PLACEMENT");
                String manualSessionKey = adapter.getValue("NETWORK_XHTTP_EXTRA_SESSION_KEY");
                String manualSeqPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_SEQ_PLACEMENT");
                String manualSeqKey = adapter.getValue("NETWORK_XHTTP_EXTRA_SEQ_KEY");
                String manualUplinkDataPlacement = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_PLACEMENT");
                String manualUplinkDataKey = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_KEY");
                String manualUplinkChunkSize = adapter.getValue("NETWORK_XHTTP_EXTRA_UPLINK_CHUNK_SIZE");
                String manualNoGRPCHeader = adapter.getValue("NETWORK_XHTTP_EXTRA_NO_GRPC_HEADER");
                String manualNoSSEHeader = adapter.getValue("NETWORK_XHTTP_EXTRA_NO_SSE_HEADER");
                String manualScMaxEachPostBytes = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MAX_EACH_POST_BYTES");
                String manualScMinPostsIntervalMs = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MIN_POSTS_INTERVAL_MS");
                String manualScStreamUpServerSecs = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_STREAM_UP_SERVER_SECS");
                String manualScMaxBufferedPosts = adapter.getValue("NETWORK_XHTTP_EXTRA_SC_MAX_BUFFERED_POSTS");
                String manualServerMaxHeaderBytes = adapter.getValue("NETWORK_XHTTP_EXTRA_SERVER_MAX_HEADER_BYTES");
                String manualXmux = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX");
                String manualXmuxMaxConcurrency = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONCURRENCY");
                String manualXmuxMaxConnections = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONNECTIONS");
                String manualXmuxCMaxReuseTimes = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_C_MAX_REUSE_TIMES");
                String manualXmuxHMaxRequestTimes = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REQUEST_TIMES");
                String manualXmuxHMaxReusableSecs = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REUSABLE_SECS");
                String manualXmuxHKeepAlivePeriod = adapter.getValue("NETWORK_XHTTP_EXTRA_XMUX_H_KEEPALIVE_PEROID");
                String manualSeparateDownload = adapter.getValue("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD");
                String manualDownloadAddress = adapter.getValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS");
                String manualDownloadPort = adapter.getValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT");
                adapter.removeInputByPrefix("NETWORK_XHTTP_EXTRA_");

                if (value.equals("Manual Input")) {
                    XHttpExtraSettings parsed = null;
                    if (jsonStr != null && !jsonStr.isBlank()) {
                        try {
                            parsed = new Gson().fromJson(jsonStr, XHttpExtraSettings.class);
                        } catch (JsonSyntaxException ignored) {
                        }
                    }

                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD", "Separate Download", List.of("False", "True"));
                    adapter.addGroupTitleAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_TITLE_DOWNLOAD", "XHTTP Separate Download");

                    adapter.addTextAreaInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_HEADERS", "Headers", "");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_XMUX", "XMux Settings", List.of("Disable", "Enabled"));

                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SERVER_MAX_HEADER_BYTES", "serverMaxHeaderBytes", "8192");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SC_STREAM_UP_SERVER_SECS", "scStreamUpServerSecs", "20-80");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SC_MAX_BUFFERED_POSTS", "scMaxBufferedPosts", "30");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SC_MIN_POSTS_INTERVAL_MS", "scMinPostsIntervalMs", "30");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SC_MAX_EACH_POST_BYTES", "scMaxEachPostBytes", "1000000");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_NO_SSE_HEADER", "Disable SSE header", List.of("False", "True"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_NO_GRPC_HEADER", "Disable GRPC header", List.of("False", "True"));
                    adapter.addGroupTitleAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_OTHER_TITLE", "XHTTP Other Settings");

                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_UPLINK_CHUNK_SIZE", "uplinkChunkSize", "");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_UPLINK_DATA_KEY", "uplinkDataKey", "");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_UPLINK_DATA_PLACEMENT", "uplinkDataPlacement", List.of("auto", "body", "cookie", "header"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_UPLINK_HTTP_METHOD", "uplinkHTTPMethod", List.of("POST", "PUT", "PATCH", "GET"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SESSION_KEY", "sessionKey", "");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SESSION_PLACEMENT", "sessionPlacement", List.of("path", "query", "cookie", "header"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SEQ_KEY", "seqKey", "");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_SEQ_PLACEMENT", "seqPlacement", List.of("path", "query", "cookie", "header"));

                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_KEY", "xPaddingKey", "x_padding");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_HEADER", "xPaddingHeader", "X-Padding");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_PLACEMENT", "xPaddingPlacement", List.of("queryInHeader", "cookie", "header", "query"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_METHOD", "xPaddingMethod", List.of("repeat-x", "tokenish"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_OBFS_MODE", "xPaddingObfsMode", List.of("False", "True"));
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_X_PADDING_BYTES", "xPaddingBytes", "100-1000");
                    adapter.addGroupTitleAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_OBFS_TITLE", "XHTTP Obfs");

                    if (parsed != null) {
                        if (parsed.headers != null && !parsed.headers.isEmpty()) {
                            StringJoiner joiner = new StringJoiner("\n");
                            parsed.headers.forEach((k, v) -> joiner.add(k + ": " + v));
                            adapter.setValue("NETWORK_XHTTP_EXTRA_HEADERS", joiner.toString());
                        }
                        if (parsed.xPaddingBytes != null) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_BYTES", parsed.xPaddingBytes);
                        if (parsed.xPaddingObfsMode) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_OBFS_MODE", "True");
                        if (parsed.xPaddingHeader != null) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_HEADER", parsed.xPaddingHeader);
                        if (parsed.xPaddingKey != null) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_KEY", parsed.xPaddingKey);
                        if (parsed.xPaddingMethod != null) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_METHOD", parsed.xPaddingMethod);
                        if (parsed.xPaddingPlacement != null) adapter.setValue("NETWORK_XHTTP_EXTRA_X_PADDING_PLACEMENT", parsed.xPaddingPlacement);
                        if (parsed.uplinkHTTPMethod != null) adapter.setValue("NETWORK_XHTTP_EXTRA_UPLINK_HTTP_METHOD", parsed.uplinkHTTPMethod);
                        if (parsed.sessionPlacement != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SESSION_PLACEMENT", parsed.sessionPlacement);
                        if (parsed.sessionKey != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SESSION_KEY", parsed.sessionKey);
                        if (parsed.seqPlacement != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SEQ_PLACEMENT", parsed.seqPlacement);
                        if (parsed.seqKey != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SEQ_KEY", parsed.seqKey);
                        if (parsed.uplinkDataPlacement != null) adapter.setValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_PLACEMENT", parsed.uplinkDataPlacement);
                        if (parsed.uplinkDataKey != null) adapter.setValue("NETWORK_XHTTP_EXTRA_UPLINK_DATA_KEY", parsed.uplinkDataKey);
                        if (parsed.uplinkChunkSize != null) adapter.setValue("NETWORK_XHTTP_EXTRA_UPLINK_CHUNK_SIZE", parsed.uplinkChunkSize);
                        if (Boolean.TRUE.equals(parsed.noGRPCHeader)) adapter.setValue("NETWORK_XHTTP_EXTRA_NO_GRPC_HEADER", "True");
                        if (Boolean.TRUE.equals(parsed.noSSEHeader)) adapter.setValue("NETWORK_XHTTP_EXTRA_NO_SSE_HEADER", "True");
                        if (parsed.scMaxEachPostBytes != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SC_MAX_EACH_POST_BYTES", parsed.scMaxEachPostBytes);
                        if (parsed.scMinPostsIntervalMs != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SC_MIN_POSTS_INTERVAL_MS", parsed.scMinPostsIntervalMs);
                        if (parsed.scStreamUpServerSecs != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SC_STREAM_UP_SERVER_SECS", parsed.scStreamUpServerSecs);
                        if (parsed.scMaxBufferedPosts != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SC_MAX_BUFFERED_POSTS", String.valueOf(parsed.scMaxBufferedPosts));
                        if (parsed.serverMaxHeaderBytes != null) adapter.setValue("NETWORK_XHTTP_EXTRA_SERVER_MAX_HEADER_BYTES", String.valueOf(parsed.serverMaxHeaderBytes));
                        if (parsed.xmux != null) {
                            adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX", "Enabled");
                            if (parsed.xmux.maxConcurrency != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONCURRENCY", parsed.xmux.maxConcurrency);
                            if (parsed.xmux.maxConnections != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_MAX_CONNECTIONS", parsed.xmux.maxConnections);
                            if (parsed.xmux.cMaxReuseTimes != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_C_MAX_REUSE_TIMES", parsed.xmux.cMaxReuseTimes);
                            if (parsed.xmux.hMaxRequestTimes != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REQUEST_TIMES", parsed.xmux.hMaxRequestTimes);
                            if (parsed.xmux.hMaxReusableSecs != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REUSABLE_SECS", parsed.xmux.hMaxReusableSecs);
                            if (parsed.xmux.hKeepAlivePeriod != null) adapter.setValue("NETWORK_XHTTP_EXTRA_XMUX_H_KEEPALIVE_PEROID", String.valueOf(parsed.xmux.hKeepAlivePeriod));
                        }
                        if (parsed.downloadSettings != null) {
                            adapter.setValue("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD", "True");
                            if (parsed.downloadSettings.address != null) adapter.setValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS", parsed.downloadSettings.address);
                            if (parsed.downloadSettings.port != null) adapter.setValue("NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT", String.valueOf(parsed.downloadSettings.port));
                            JsonObject downloadOutbound = new JsonObject();
                            downloadOutbound.addProperty("protocol", "xhttpstream");
                            downloadOutbound.add("settings", new JsonObject());
                            downloadOutbound.add("streamSettings", new Gson().toJsonTree(parsed.downloadSettings).getAsJsonObject());
                            xhttpDownload = new Gson().toJson(downloadOutbound);
                        }
                    }

                } else {
                    XHttpExtraSettings extra = new XHttpExtraSettings();
                    extra.headers = new HashMap<>();
                    if (manualHeaders != null && !manualHeaders.isBlank()) {
                        for (String line : manualHeaders.split("\\n")) {
                            if (line.isBlank()) continue;
                            String[] h = line.split(":", 2);
                            if (h.length < 2) continue;
                            extra.headers.put(h[0].strip(), h[1].strip());
                        }
                    }
                    if (extra.headers.isEmpty()) extra.headers = null;

                    extra.xPaddingBytes = manualXPaddingBytes;
                    extra.xPaddingObfsMode = "True".equals(manualXPaddingObfsMode);
                    extra.xPaddingHeader = manualXPaddingHeader;
                    extra.xPaddingKey = manualXPaddingKey;
                    extra.xPaddingMethod = manualXPaddingMethod;
                    extra.xPaddingPlacement = manualXPaddingPlacement;
                    extra.uplinkHTTPMethod = manualUplinkHTTPMethod;
                    extra.sessionPlacement = manualSessionPlacement;
                    extra.sessionKey = manualSessionKey;
                    extra.seqPlacement = manualSeqPlacement;
                    extra.seqKey = manualSeqKey;
                    extra.uplinkDataPlacement = manualUplinkDataPlacement;
                    extra.uplinkDataKey = manualUplinkDataKey;
                    extra.uplinkChunkSize = manualUplinkChunkSize;
                    extra.noGRPCHeader = "True".equals(manualNoGRPCHeader) ? true : null;
                    extra.noSSEHeader = "True".equals(manualNoSSEHeader) ? true : null;
                    extra.scMaxEachPostBytes = manualScMaxEachPostBytes;
                    extra.scMinPostsIntervalMs = manualScMinPostsIntervalMs;
                    extra.scStreamUpServerSecs = manualScStreamUpServerSecs;
                    if (manualScMaxBufferedPosts != null && !manualScMaxBufferedPosts.isBlank()) {
                        try { extra.scMaxBufferedPosts = Long.parseLong(manualScMaxBufferedPosts); } catch (NumberFormatException ignored) {}
                    }
                    if (manualServerMaxHeaderBytes != null && !manualServerMaxHeaderBytes.isBlank()) {
                        try { extra.serverMaxHeaderBytes = Integer.parseInt(manualServerMaxHeaderBytes); } catch (NumberFormatException ignored) {}
                    }
                    if ("Enabled".equals(manualXmux)) {
                        extra.xmux = new XMuxSettings();
                        extra.xmux.maxConcurrency = manualXmuxMaxConcurrency;
                        extra.xmux.maxConnections = manualXmuxMaxConnections;
                        extra.xmux.cMaxReuseTimes = manualXmuxCMaxReuseTimes;
                        extra.xmux.hMaxRequestTimes = manualXmuxHMaxRequestTimes;
                        extra.xmux.hMaxReusableSecs = manualXmuxHMaxReusableSecs;
                        if (manualXmuxHKeepAlivePeriod != null && !manualXmuxHKeepAlivePeriod.isBlank()) {
                            try { extra.xmux.hKeepAlivePeriod = Long.parseLong(manualXmuxHKeepAlivePeriod); } catch (NumberFormatException ignored) {}
                        }
                    }
                    if ("True".equals(manualSeparateDownload) && xhttpDownload != null && !xhttpDownload.isEmpty()) {
                        try {
                            Gson gson = new Gson();
                            JsonElement downloadSettings = gson.fromJson(xhttpDownload, JsonObject.class).get("streamSettings");
                            if (downloadSettings != null) {
                                extra.downloadSettings = gson.fromJson(downloadSettings, XHttpStreamSettings.class);
                                ensureDownloadTransport(extra.downloadSettings, adapter.getValue("NETWORK_XHTTP_PATH"));
                                extra.downloadSettings.address = manualDownloadAddress;
                                if (manualDownloadPort != null && !manualDownloadPort.isBlank()) {
                                    try { extra.downloadSettings.port = Integer.parseInt(manualDownloadPort); } catch (NumberFormatException ignored) {}
                                }
                            }
                        } catch (JsonSyntaxException ignored) {}
                    }

                    adapter.addTextAreaInputAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_JSON", "XHTTP Extra", "");
                    adapter.addGroupTitleAfter("NETWORK_XHTTP_EXTRA", "NETWORK_XHTTP_EXTRA_TITLE", "XHTTP Extras");
                    adapter.setValue("NETWORK_XHTTP_EXTRA_JSON", new GsonBuilder().setPrettyPrinting().create().toJson(extra));
                }
                break;

            case "NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD":
                adapter.removeInputByPrefix("NETWORK_XHTTP_EXTRA_DOWNLOAD_");
                if (value.equals("True")) {
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD", "NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT", "XHTTP Download Port");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD", "NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS", "XHTTP Download Address");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD", "NETWORK_XHTTP_EXTRA_DOWNLOAD_BTN", "XHTTP download stream settings", () -> {
                        Intent intent = new Intent(this, XHttpStreamActivity.class);
                        intent.putExtra("LABEL", "Download stream settings");
                        intent.putExtra("INLINE", true);
                        if (adapter.getValue("NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD").equals("True") && !xhttpDownload.isEmpty())
                            intent.putExtra("CONFIG", xhttpDownload);
                        startActivityForResult(intent, 2);
                    });
                }
                break;

            case "NETWORK_XHTTP_EXTRA_XMUX":
                adapter.removeInputByPrefix("NETWORK_XHTTP_EXTRA_XMUX_");
                if (value.equals("Enabled")) {
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_H_KEEPALIVE_PEROID", "XMUX hKeepAlivePeriod", "0");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REUSABLE_SECS", "XMUX hMaxReusableSecs", "1800-3000");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_H_MAX_REQUEST_TIMES", "XMUX hMaxRequestTimes", "600-900");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_C_MAX_REUSE_TIMES", "XMUX cMaxReuseTimes", "0");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_MAX_CONNECTIONS", "XMUX maxConnections", "0");
                    adapter.addInputAfter("NETWORK_XHTTP_EXTRA_XMUX", "NETWORK_XHTTP_EXTRA_XMUX_MAX_CONCURRENCY", "XMUX maxConcurrency", "1-1");
                }
                break;

            case "MUX_ENABLED":
                adapter.removeInput("MUX_CONCURRENCY");
                adapter.removeInput("MUX_XUDP_CONCURRENCY");
                adapter.removeInput("MUX_XUDP_PROXY_UDP443");
                if (value.equals("enabled")) {
                    adapter.addInputAfter("MUX_ENABLED", "MUX_XUDP_PROXY_UDP443", "XUDP Proxy UDP 443", List.of("reject", "skip"));
                    adapter.addInputAfter("MUX_ENABLED", "MUX_XUDP_CONCURRENCY", "XUDP Concurrency", "16");
                    adapter.addInputAfter("MUX_ENABLED", "MUX_CONCURRENCY", "Mux Concurrency", "4");
                }
                break;

            case "NETWORK_TCP_HEADER":
                adapter.removeInputByPrefix("NETWORK_TCP_HEADER_");
                if (value.equals("http")) {
                    adapter.addInputAfter("NETWORK_TCP_HEADER", "NETWORK_TCP_HEADER_HTTP_HOST", "TCP Header HTTP Host");
                }
                break;

            case "NETWORK_HYSTERIA_HOP":
                adapter.removeInputByPrefix("NETWORK_HYSTERIA_HOP_");
                if (value.equals("True")) {
                    adapter.addInputAfter("NETWORK_HYSTERIA_HOP", "NETWORK_HYSTERIA_HOP_PORTS", "Hysteria UDP Hop Ports", "2000-2100");
                    adapter.addInputAfter("NETWORK_HYSTERIA_HOP", "NETWORK_HYSTERIA_HOP_INTERVAL", "Hysteria UDP Hop Interval", "30");
                }
                break;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (data == null) return;

        if (resultCode == RESULT_OK && requestCode == 2) {
            String edited = data.getStringExtra("CONFIG");
            if (edited != null && !edited.isBlank()) xhttpDownload = edited;
        } else if (resultCode == RESULT_OK && requestCode == 1001 && data.getData() != null && pendingShareProxy != null) {
            final android.net.Uri targetUri = data.getData();
            final Proxy proxyToExport = pendingShareProxy;
            final boolean includeCreds = pendingShareIncludeCreds;
            final com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy = pendingSharePolicy;
            pendingShareProxy = null;
            pendingSharePolicy = null;
            final android.content.Context appCtx = getApplicationContext();
            AppDatabase.getIoExecutor().execute(() -> {
                try {
                    if (policy != null && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
                        com.github.vortexvpn.service.sharing.SecureTimeKeeper.syncTrustedTimeBlocking(appCtx, false);
                    }
                    try (java.io.OutputStream os = appCtx.getContentResolver().openOutputStream(targetUri)) {
                        if (os != null) {
                            byte[] bytes = com.github.vortexvpn.service.sharing.ShareEngine.exportVtxBytes(
                                    appCtx,
                                    java.util.Collections.singletonList(proxyToExport),
                                    includeCreds,
                                    policy
                            );
                            os.write(bytes);
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed()) {
                                    android.widget.Toast.makeText(this, R.string.export_vtx_success, android.widget.Toast.LENGTH_SHORT).show();
                                }
                            });
                        }
                    }
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            android.widget.Toast.makeText(this, e.getMessage(), android.widget.Toast.LENGTH_LONG).show();
                        }
                    });
                }
            });
        }
    }
}
