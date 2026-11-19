package com.github.vortexvpn.ui.proxy;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.AutoCompleteTextView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
import com.google.common.reflect.TypeToken;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.ProxyDao;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.OvpnParser;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.ui.BlackBackground;
import com.github.vortexvpn.ui.NonFilterableArrayAdapter;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;

public class OpenVpnActivity extends AppCompatActivity {

    private String label;
    private String subscription;
    private boolean inline;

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

    private MaterialSwitch switchFragment;
    private LinearLayout layoutFragmentFields;
    private TextInputEditText editFragPackets;
    private TextInputEditText editFragLength;
    private TextInputEditText editFragInterval;
    private MaterialSwitch switchFragPayload;

    private TextInputEditText editProfileLabel;
    private AutoCompleteTextView spinnerOvpnProto;
    private TextInputEditText editOvpnRemote;
    private MaterialSwitch switchOvpnCustomOptions;
    private TextInputLayout layoutOvpnCustomOptions;
    private TextInputEditText editOvpnCustomOptions;

    private TextInputEditText editOvpnUsername;
    private TextInputEditText editOvpnPassword;

    private TextView headerOvpnGeneral;
    private TextInputLayout layoutOvpnRawConfig;
    private TextInputEditText editOvpnRawConfig;
    private String initialLoadedConfig = null;

    private final ActivityResultLauncher<String[]> openOvpnFileLauncher = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(),
            this::onOvpnFileSelected
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_openvpn);

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        label = getIntent().getStringExtra("LABEL");
        subscription = getIntent().getStringExtra("SUBSCRIPTION");
        String config = getIntent().getStringExtra("CONFIG");
        inline = getIntent().getBooleanExtra("INLINE", false);

        if (!inline && label != null && subscription != null) {
            try {
                Proxy fresh = AppDatabase.getInstance().proxyDao().find(label, subscription);
                if (fresh != null && fresh.config != null && !fresh.config.isEmpty()) {
                    config = fresh.config;
                }
            } catch (Exception ignored) {
            }
        }
        initialLoadedConfig = config;

        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle(label != null && !label.isEmpty() ? label : "OpenVPN");
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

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
        }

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

        if (switchFragment != null) {
            switchFragment.setOnCheckedChangeListener((btn, isChecked) -> {
                if (editFragPackets != null && (editFragPackets.getText() == null || editFragPackets.getText().toString().trim().isEmpty())) {
                    editFragPackets.setText("tlshello");
                }
                if (layoutFragmentFields != null) {
                    layoutFragmentFields.setVisibility(isChecked ? View.VISIBLE : View.GONE);
                }
            });
        }

        editProfileLabel = findViewById(R.id.edit_profile_label);
        if (editProfileLabel != null) {
            if (inline) {
                View layoutLabel = findViewById(R.id.layout_profile_label);
                if (layoutLabel != null) layoutLabel.setVisibility(View.GONE);
            } else {
                editProfileLabel.setText(label != null ? label : "OpenVPN");
            }
        }
        spinnerOvpnProto = findViewById(R.id.spinner_ovpn_proto);
        editOvpnRemote = findViewById(R.id.edit_ovpn_remote);
        switchOvpnCustomOptions = findViewById(R.id.switch_ovpn_custom_options);
        layoutOvpnCustomOptions = findViewById(R.id.layout_ovpn_custom_options);
        editOvpnCustomOptions = findViewById(R.id.edit_ovpn_custom_options);

        editOvpnUsername = findViewById(R.id.edit_ovpn_username);
        editOvpnPassword = findViewById(R.id.edit_ovpn_password);

        headerOvpnGeneral = findViewById(R.id.header_ovpn_general);
        layoutOvpnRawConfig = findViewById(R.id.layout_ovpn_raw_config);
        editOvpnRawConfig = findViewById(R.id.edit_ovpn_raw_config);

        spinnerTlsVersion.setAdapter(new NonFilterableArrayAdapter(this, R.layout.list_item, List.of("Default", "TLSv1.2", "TLSv1.3")));
        spinnerTlsVersion.setText("Default", false);

        spinnerOvpnProto.setAdapter(new NonFilterableArrayAdapter(this, R.layout.list_item, List.of("TCP", "UDP")));
        spinnerOvpnProto.setText("TCP", false);
        spinnerOvpnProto.setOnItemClickListener((parent, view, position, id) -> {
            String selected = position == 1 ? "udp" : "tcp";
            applyProtocolConstraint(selected);
        });

        chipPayload.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        if (chipProxy != null) {
            chipProxy.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        }
        chipTls.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        updateTunnelCardVisibility();

        switchOvpnCustomOptions.setOnCheckedChangeListener((btn, isChecked) -> {
            layoutOvpnCustomOptions.setVisibility(isChecked ? View.VISIBLE : View.GONE);
        });

        headerOvpnGeneral.setOnClickListener(v -> {
            boolean vis = layoutOvpnRawConfig.getVisibility() == View.VISIBLE;
            layoutOvpnRawConfig.setVisibility(vis ? View.GONE : View.VISIBLE);
        });

        if (config != null && !config.isEmpty()) {
            Gson gson = new Gson();
            Type type = new TypeToken<Outbound<OpenVpnSettings>>() {}.getType();
            Outbound<OpenVpnSettings> outbound = gson.fromJson(config, type);
            if (outbound != null) {
                if (outbound.settings != null) {
                    editOvpnRemote.setText(outbound.settings.remoteHostPort);
                    editOvpnUsername.setText(outbound.settings.username);
                    editOvpnPassword.setText(outbound.settings.password);
                    editOvpnRawConfig.setText(outbound.settings.ovpnConfig);
                    switchOvpnCustomOptions.setChecked(outbound.settings.customOptionsEnabled);
                    editOvpnCustomOptions.setText(outbound.settings.customOptions);
                    layoutOvpnCustomOptions.setVisibility(outbound.settings.customOptionsEnabled ? View.VISIBLE : View.GONE);

                    String proto = outbound.settings.proto != null ? outbound.settings.proto : "tcp";
                    spinnerOvpnProto.setText("udp".equalsIgnoreCase(proto) ? "UDP" : "TCP", false);
                    applyProtocolConstraint(proto);
                }

                if (outbound.vortexTunnel != null && !"udp".equalsIgnoreCase(outbound.settings != null ? outbound.settings.proto : "tcp")) {
                    outbound.vortexTunnel.normalizeAndMigrate();
                    chipPayload.setChecked(outbound.vortexTunnel.usePayload);
                    if (chipProxy != null) {
                        chipProxy.setChecked(outbound.vortexTunnel.useProxy);
                    }
                    chipTls.setChecked(outbound.vortexTunnel.useTls);
                    editPayload.setText(outbound.vortexTunnel.customPayload);
                    editRemoteProxy.setText(outbound.vortexTunnel.remoteProxy);
                    editSni.setText(outbound.vortexTunnel.sni);
                    spinnerTlsVersion.setText(outbound.vortexTunnel.tlsVersion, false);
                    if (switchAllowInsecure != null) {
                        switchAllowInsecure.setChecked(outbound.vortexTunnel.allowInsecure);
                    }
                    if (switchFragment != null) {
                        switchFragment.setChecked(outbound.vortexTunnel.fragmentEnabled);
                    }
                    if (editFragPackets != null) {
                        editFragPackets.setText((outbound.vortexTunnel.fragmentPackets != null && !outbound.vortexTunnel.fragmentPackets.trim().isEmpty())
                                ? outbound.vortexTunnel.fragmentPackets.trim() : "tlshello");
                    }
                    if (editFragLength != null) {
                        editFragLength.setText(outbound.vortexTunnel.fragmentLength);
                    }
                    if (editFragInterval != null) {
                        editFragInterval.setText(outbound.vortexTunnel.fragmentInterval);
                    }
                    if (switchFragPayload != null) {
                        switchFragPayload.setChecked(outbound.vortexTunnel.payloadFragmentation);
                    }
                    if (layoutFragmentFields != null) {
                        layoutFragmentFields.setVisibility(outbound.vortexTunnel.fragmentEnabled ? View.VISIBLE : View.GONE);
                    }
                    updateTunnelCardVisibility();
                }
            }
        }
    }

    /**
     * Enforces that OpenVPN UDP does NOT allow Payload, Remote Proxy, or SNI/TLS.
     */
    private void applyProtocolConstraint(String proto) {
        boolean isUdp = "udp".equalsIgnoreCase(proto);
        if (isUdp) {
            chipPayload.setChecked(false);
            if (chipProxy != null) {
                chipProxy.setChecked(false);
                chipProxy.setEnabled(false);
            }
            chipTls.setChecked(false);
            chipPayload.setEnabled(false);
            chipTls.setEnabled(false);
            if (switchFragment != null) {
                switchFragment.setChecked(false);
            }
            cardMethod.setVisibility(View.GONE);
            cardTunnel.setVisibility(View.GONE);
        } else {
            cardMethod.setVisibility(View.VISIBLE);
            chipPayload.setEnabled(true);
            if (chipProxy != null) {
                chipProxy.setEnabled(true);
            }
            chipTls.setEnabled(true);
            updateTunnelCardVisibility();
        }
    }

    private void updateTunnelCardVisibility() {
        String proto = spinnerOvpnProto.getText() != null ? spinnerOvpnProto.getText().toString() : "TCP";
        if ("UDP".equalsIgnoreCase(proto)) {
            cardTunnel.setVisibility(View.GONE);
            return;
        }
        boolean usePayload = chipPayload != null && chipPayload.isChecked();
        boolean useProxy = chipProxy != null && chipProxy.isChecked();
        boolean useTls = chipTls != null && chipTls.isChecked();
        cardTunnel.setVisibility(View.VISIBLE);
        layoutPayloadFields.setVisibility(usePayload ? View.VISIBLE : View.GONE);
        if (layoutProxyFields != null) {
            layoutProxyFields.setVisibility(useProxy ? View.VISIBLE : View.GONE);
        }
        layoutTlsFields.setVisibility(useTls ? View.VISIBLE : View.GONE);
        if (switchFragPayload != null) {
            switchFragPayload.setVisibility(usePayload ? View.VISIBLE : View.GONE);
        }
    }

    private void applyParsedOvpn(String rawOvpnText) {
        if (rawOvpnText == null || rawOvpnText.trim().isEmpty()) {
            return;
        }
        OvpnParser.ParsedOvpn parsed = OvpnParser.parse(rawOvpnText);
        editOvpnRawConfig.setText(rawOvpnText);

        if (!parsed.remoteHost.isEmpty()) {
            editOvpnRemote.setText(parsed.getRemoteHostPort());
        }

        if (!parsed.username.isEmpty()) {
            editOvpnUsername.setText(parsed.username);
        }
        if (!parsed.password.isEmpty()) {
            editOvpnPassword.setText(parsed.password);
        }

        boolean isUdp = "udp".equalsIgnoreCase(parsed.proto);
        spinnerOvpnProto.setText(isUdp ? "UDP" : "TCP", false);
        applyProtocolConstraint(parsed.proto);

        Toast.makeText(this, R.string.ovpn_imported_success, Toast.LENGTH_SHORT).show();
    }

    private void importFromClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip()) {
            ClipData clip = cm.getPrimaryClip();
            if (clip != null && clip.getItemCount() > 0) {
                CharSequence text = clip.getItemAt(0).coerceToText(this);
                if (text != null && text.length() > 0) {
                    applyParsedOvpn(text.toString());
                    return;
                }
            }
        }
        Toast.makeText(this, R.string.clipboard_empty, Toast.LENGTH_SHORT).show();
    }

    private void showRawConfigDialog() {
        TextInputEditText dialogInput = new TextInputEditText(this);
        dialogInput.setMinLines(8);
        dialogInput.setMaxLines(16);
        dialogInput.setText(editOvpnRawConfig.getText() != null ? editOvpnRawConfig.getText().toString() : "");

        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        dialogInput.setPadding(pad, pad, pad, pad);

        new AlertDialog.Builder(this)
                .setTitle(R.string.ovpn_general_options)
                .setView(dialogInput)
                .setPositiveButton(R.string.ok, (d, w) -> {
                    String content = dialogInput.getText() != null ? dialogInput.getText().toString() : "";
                    applyParsedOvpn(content);
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void onOvpnFileSelected(Uri uri) {
        if (uri == null) return;
        try (InputStream is = getContentResolver().openInputStream(uri)) {
            if (is == null) return;
            BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append("\n");
            }
            applyParsedOvpn(sb.toString());
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private Proxy pendingShareProxy = null;
    private boolean pendingShareIncludeCreds = true;
    private com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy pendingSharePolicy = null;

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.openvpn_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        int id = item.getItemId();
        if (id == android.R.id.home) {
            finish();
            return true;
        } else if (id == R.id.rename_profile) {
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
                            if (editProfileLabel != null) {
                                editProfileLabel.setText(label);
                            }
                        }
                );
            }
            return true;
        } else if (id == R.id.import_clipboard) {
            importFromClipboard();
            return true;
        } else if (id == R.id.raw_ovpn_editor) {
            showRawConfigDialog();
            return true;
        } else if (id == R.id.import_ovpn_file) {
            openOvpnFileLauncher.launch(new String[]{"*/*"});
            return true;
        } else if (id == R.id.share_profile) {
            Proxy snapshot = buildOpenVpnProxySnapshot();
            if (snapshot != null) {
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
                        (ovpnProxy, includeCreds) -> {
                            pendingShareProxy = ovpnProxy;
                            pendingShareIncludeCreds = includeCreds;
                            Intent exportIntent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                            exportIntent.addCategory(Intent.CATEGORY_OPENABLE);
                            exportIntent.setType("application/x-openvpn-profile");
                            exportIntent.putExtra(Intent.EXTRA_TITLE,
                                    com.github.vortexvpn.ui.ShareUiHelper.sanitizeFilename(ovpnProxy.label, ".ovpn"));
                            startActivityForResult(exportIntent, 1002);
                        }
                );
            }
            return true;
        } else if (id == R.id.save) {
            saveConfig();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode == RESULT_OK && data != null && data.getData() != null && pendingShareProxy != null) {
            final android.net.Uri targetUri = data.getData();
            final Proxy proxyToExport = pendingShareProxy;
            final boolean includeCreds = pendingShareIncludeCreds;
            final com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy = pendingSharePolicy;
            pendingShareProxy = null;
            pendingSharePolicy = null;
            final android.content.Context appCtx = getApplicationContext();
            if (requestCode == 1001) {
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
                                        Toast.makeText(this, R.string.export_vtx_success, Toast.LENGTH_SHORT).show();
                                    }
                                });
                            }
                        }
                    } catch (Exception e) {
                        runOnUiThread(() -> {
                            if (!isFinishing() && !isDestroyed()) {
                                Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
                            }
                        });
                    }
                });
            } else if (requestCode == 1002) {
                try (java.io.OutputStream os = getContentResolver().openOutputStream(targetUri)) {
                    if (os != null) {
                        String ovpnContent = com.github.vortexvpn.service.sharing.ShareEngine.exportOvpnFileContent(
                                proxyToExport,
                                includeCreds
                        );
                        os.write(ovpnContent.getBytes(StandardCharsets.UTF_8));
                        Toast.makeText(this, R.string.export_ovpn_success, Toast.LENGTH_SHORT).show();
                    }
                } catch (Exception e) {
                    Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
        }
    }

    private Proxy buildOpenVpnProxySnapshot() {
        String rawText = editOvpnRawConfig.getText() != null ? editOvpnRawConfig.getText().toString() : "";
        String remoteHostPort = editOvpnRemote.getText() != null ? editOvpnRemote.getText().toString().trim() : "";

        if (remoteHostPort.isEmpty() && !rawText.isEmpty()) {
            OvpnParser.ParsedOvpn parsed = OvpnParser.parse(rawText);
            remoteHostPort = parsed.getRemoteHostPort();
            editOvpnRemote.setText(remoteHostPort);
        }

        if (!ProxyActivity.isValidHostPortSpec(remoteHostPort)) {
            editOvpnRemote.setError("Valid Host:Port is required");
            Toast.makeText(this, R.string.ovpn_remote_host_port, Toast.LENGTH_SHORT).show();
            return null;
        }
        editOvpnRemote.setError(null);

        String protoSpinnerVal = spinnerOvpnProto.getText() != null ? spinnerOvpnProto.getText().toString() : "TCP";
        String proto = "UDP".equalsIgnoreCase(protoSpinnerVal) ? "udp" : "tcp";

        Outbound<OpenVpnSettings> outbound = new Outbound<>();
        outbound.protocol = "openvpn";
        outbound.settings = new OpenVpnSettings();
        outbound.settings.remoteHostPort = remoteHostPort;
        outbound.settings.proto = proto;
        outbound.settings.username = editOvpnUsername.getText() != null ? editOvpnUsername.getText().toString().trim() : "";
        outbound.settings.password = editOvpnPassword.getText() != null ? editOvpnPassword.getText().toString() : "";
        outbound.settings.ovpnConfig = rawText;
        outbound.settings.customOptionsEnabled = switchOvpnCustomOptions.isChecked();
        outbound.settings.customOptions = editOvpnCustomOptions.getText() != null ? editOvpnCustomOptions.getText().toString() : "";

        if ("tcp".equalsIgnoreCase(proto)) {
            boolean usePayload = chipPayload != null && chipPayload.isChecked();
            boolean useProxy = chipProxy != null && chipProxy.isChecked();
            boolean useTls = chipTls != null && chipTls.isChecked();
            boolean fragmentEnabled = switchFragment != null && switchFragment.isChecked();
            String customPayload = editPayload.getText() != null ? editPayload.getText().toString() : "";
            String remoteProxy = editRemoteProxy.getText() != null ? editRemoteProxy.getText().toString().trim() : "";

            if (usePayload && customPayload.trim().isEmpty()) {
                editPayload.setError("Payload cannot be empty when Payload mode is enabled");
                return null;
            }
            if (useProxy && !ProxyActivity.isValidHostPortSpec(remoteProxy)) {
                editRemoteProxy.setError("Valid Host:Port is required when Proxy mode is enabled");
                return null;
            }
            if (fragmentEnabled && editFragLength != null && editFragInterval != null) {
                String fragLen = editFragLength.getText() != null ? editFragLength.getText().toString().trim() : "";
                String fragInt = editFragInterval.getText() != null ? editFragInterval.getText().toString().trim() : "";
                if (!ProxyActivity.isValidNumericRange(fragLen, 1, 16384)) {
                    editFragLength.setError("Invalid range (e.g. 50-100)");
                    return null;
                }
                editFragLength.setError(null);
                if (!ProxyActivity.isValidNumericRange(fragInt, 0, 5000)) {
                    editFragInterval.setError("Invalid interval in ms (e.g. 10-20)");
                    return null;
                }
                editFragInterval.setError(null);
            }

            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = usePayload;
            vt.useProxy = useProxy;
            vt.proxyEnabled = useProxy;
            vt.useTls = useTls;
            vt.customPayload = customPayload;
            vt.remoteProxy = remoteProxy;
            vt.sni = editSni.getText() != null ? editSni.getText().toString().trim() : "";
            vt.tlsVersion = spinnerTlsVersion.getText() != null ? spinnerTlsVersion.getText().toString() : "Default";
            vt.allowInsecure = switchAllowInsecure == null || switchAllowInsecure.isChecked();
            vt.fragmentEnabled = fragmentEnabled;
            String fragPackets = (editFragPackets != null && editFragPackets.getText() != null)
                    ? editFragPackets.getText().toString().trim() : "";
            vt.fragmentPackets = fragPackets.isEmpty() ? "tlshello" : fragPackets;
            vt.fragmentLength = (editFragLength != null && editFragLength.getText() != null)
                    ? editFragLength.getText().toString().trim() : "100-200";
            vt.fragmentInterval = (editFragInterval != null && editFragInterval.getText() != null)
                    ? editFragInterval.getText().toString().trim() : "10-20";
            vt.payloadFragmentation = usePayload && switchFragPayload != null && switchFragPayload.isChecked();

            if (vt.hasAnyConfiguredValues() || !vt.allowInsecure) {
                outbound.vortexTunnel = vt;
            } else {
                outbound.vortexTunnel = null;
            }
        } else {
            outbound.vortexTunnel = null;
        }

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        Proxy proxy = new Proxy();
        proxy.subscription = subscription != null ? subscription : "none";
        proxy.label = label != null && !label.isEmpty() ? label : "OpenVPN";
        proxy.protocol = "openvpn";
        proxy.config = gson.toJson(outbound);
        return proxy;
    }

    private void saveConfig() {
        if (!inline && editProfileLabel != null && editProfileLabel.getText() != null) {
            String newLabel = editProfileLabel.getText().toString().trim();
            if (newLabel.isEmpty()) {
                editProfileLabel.setError(getString(R.string.conflict_label));
                return;
            }
            if (!newLabel.equals(label)) {
                boolean ok = com.github.vortexvpn.database.ProfileRenameHelper.renameProfile(
                        this, label, newLabel, subscription
                );
                if (!ok) {
                    editProfileLabel.setError(getString(R.string.conflict_label));
                    Toast.makeText(this, R.string.conflict_label, Toast.LENGTH_SHORT).show();
                    return;
                }
                label = newLabel;
            }
            editProfileLabel.setError(null);
        }

        Proxy snapshot = buildOpenVpnProxySnapshot();
        if (snapshot == null) return;
        String json = snapshot.config;

        if (!inline) {
            ProxyDao proxyDao = AppDatabase.getInstance().proxyDao();
            boolean configChanged = initialLoadedConfig == null || !initialLoadedConfig.trim().equals(json.trim());
            if (proxyDao.exists(label, subscription) > 0) {
                if (configChanged) {
                    proxyDao.updateConfig(label, subscription, json);
                }
            } else {
                proxyDao.add(snapshot);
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
}
