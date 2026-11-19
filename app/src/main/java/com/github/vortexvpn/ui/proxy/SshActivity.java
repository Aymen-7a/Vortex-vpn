package com.github.vortexvpn.ui.proxy;

import android.content.Intent;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.AutoCompleteTextView;
import android.widget.LinearLayout;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.textfield.TextInputEditText;
import com.google.common.reflect.TypeToken;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.lang.reflect.Type;
import java.util.List;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.ProxyDao;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.ui.BlackBackground;
import com.github.vortexvpn.ui.NonFilterableArrayAdapter;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.SshSettings;

public class SshActivity extends AppCompatActivity {

    private String label;
    private String subscription;
    private boolean inline;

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
    private TextInputEditText editSshHostPort;
    private TextInputEditText editSshUsername;
    private TextInputEditText editSshPassword;
    private String initialLoadedConfig = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_ssh);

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
            getSupportActionBar().setTitle(label != null && !label.isEmpty() ? label : "SSH");
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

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
                editProfileLabel.setText(label != null ? label : "SSH");
            }
        }
        editSshHostPort = findViewById(R.id.edit_ssh_host_port);
        editSshUsername = findViewById(R.id.edit_ssh_username);
        editSshPassword = findViewById(R.id.edit_ssh_password);

        spinnerTlsVersion.setAdapter(new NonFilterableArrayAdapter(this, R.layout.list_item, List.of("Default", "TLSv1.2", "TLSv1.3")));
        spinnerTlsVersion.setText("Default", false);

        chipPayload.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        if (chipProxy != null) {
            chipProxy.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        }
        chipTls.setOnCheckedChangeListener((btn, isChecked) -> updateTunnelCardVisibility());
        updateTunnelCardVisibility();

        if (config != null && !config.isEmpty()) {
            Gson gson = new Gson();
            Type type = new TypeToken<Outbound<SshSettings>>() {}.getType();
            Outbound<SshSettings> outbound = gson.fromJson(config, type);
            if (outbound != null) {
                if (outbound.settings != null) {
                    editSshHostPort.setText(outbound.settings.hostPort);
                    editSshUsername.setText(outbound.settings.username);
                    editSshPassword.setText(outbound.settings.password);
                }
                if (outbound.vortexTunnel != null) {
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

    private void updateTunnelCardVisibility() {
        boolean usePayload = chipPayload != null && chipPayload.isChecked();
        boolean useProxy = chipProxy != null && chipProxy.isChecked();
        boolean useTls = chipTls != null && chipTls.isChecked();
        if (cardTunnel != null) {
            cardTunnel.setVisibility(View.VISIBLE);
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

    private Proxy pendingShareProxy = null;
    private boolean pendingShareIncludeCreds = true;
    private com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy pendingSharePolicy = null;

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.proxy_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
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
                            if (editProfileLabel != null) {
                                editProfileLabel.setText(label);
                            }
                        }
                );
            }
            return true;
        } else if (item.getItemId() == R.id.save) {
            saveConfig();
            return true;
        } else if (item.getItemId() == R.id.share_profile) {
            Proxy snapshot = buildSshProxySnapshot();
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
                        null
                );
            }
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode == RESULT_OK && requestCode == 1001 && data != null && data.getData() != null && pendingShareProxy != null) {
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
        }
    }

    private Proxy buildSshProxySnapshot() {
        String hostPort = editSshHostPort.getText() != null ? editSshHostPort.getText().toString().trim() : "";
        if (!ProxyActivity.isValidHostPortSpec(hostPort)) {
            editSshHostPort.setError("Valid Host:Port is required");
            Toast.makeText(this, R.string.ssh_host_port, Toast.LENGTH_SHORT).show();
            return null;
        }
        editSshHostPort.setError(null);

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

        Outbound<SshSettings> outbound = new Outbound<>();
        outbound.protocol = "ssh";
        outbound.settings = new SshSettings();
        outbound.settings.hostPort = hostPort;
        outbound.settings.username = editSshUsername.getText() != null ? editSshUsername.getText().toString().trim() : "";
        outbound.settings.password = editSshPassword.getText() != null ? editSshPassword.getText().toString() : "";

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

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        Proxy proxy = new Proxy();
        proxy.subscription = subscription != null ? subscription : "none";
        proxy.label = label != null && !label.isEmpty() ? label : "SSH";
        proxy.protocol = "ssh";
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

        Proxy snapshot = buildSshProxySnapshot();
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
