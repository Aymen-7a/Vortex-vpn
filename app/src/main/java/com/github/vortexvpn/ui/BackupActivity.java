package com.github.vortexvpn.ui;

import android.net.Uri;
import android.os.Bundle;
import android.view.MenuItem;
import android.widget.CheckBox;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.BackupManager;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.ProfileImportFile;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexFileCodec;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.IOException;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class BackupActivity extends AppCompatActivity {
    private final ActivityResultLauncher<String> exportDocument = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/octet-stream"), this::writeBackup);
    private final ActivityResultLauncher<String[]> importDocument = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::readBackup);
    private boolean loading;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_backup);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });
        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
            getSupportActionBar().setTitle(R.string.backup);
        }
        findViewById(R.id.backup).setOnClickListener(v -> chooseScope(true));
        findViewById(R.id.backup_selected).setOnClickListener(v -> chooseScope(false));
        findViewById(R.id.restore).setOnClickListener(v -> importDocument.launch(new String[]{"*/*"}));
    }

    private boolean checked(int id) {
        return this.<CheckBox>findViewById(id).isChecked();
    }

    private void chooseScope(boolean all) {
        if (loading) return;
        loading = true;
        AppDatabase.getIoExecutor().execute(() -> {
            List<Proxy> profiles = new ArrayList<>();
            try {
                for (Proxy profile : AppDatabase.getInstance().proxyDao().findAll()) {
                    if (!SharePayload.isInternalOutbound(profile) && !LockedProfileVault.isLockedConfig(profile.config)) {
                        profiles.add(profile);
                    }
                }
            } catch (RuntimeException error) {
                runOnUiThread(() -> {
                    loading = false;
                    showResult(R.string.profile_action_failed);
                });
                return;
            }
            runOnUiThread(() -> {
                loading = false;
                if (isFinishing() || isDestroyed()) return;
                if (all) requestDocument(profiles, true);
                else showSelectProfilesDialog(profiles);
            });
        });
    }

    private void showSelectProfilesDialog(List<Proxy> profiles) {
        if (profiles.isEmpty()) {
            showResult(R.string.profile_no_backup);
            return;
        }
        CharSequence[] items = new CharSequence[profiles.size()];
        boolean[] selected = new boolean[profiles.size()];
        for (int i = 0; i < items.length; i++) {
            Proxy profile = profiles.get(i);
            String owner = "none".equals(profile.subscription) ? "" : " · " + profile.subscription;
            String protocol = profile.protocol == null ? "" : profile.protocol.toUpperCase(Locale.ROOT);
            items[i] = profile.label + " · " + protocol + owner;
        }
        var dialog = new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.backup_scope_selected)
                .setMultiChoiceItems(items, selected, (d, index, enabled) -> selected[index] = enabled)
                .setPositiveButton(R.string.share_export_vtx_file, null)
                .setNegativeButton(R.string.cancel, null)
                .show();
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener(view -> {
            List<Proxy> choices = new ArrayList<>();
            for (int i = 0; i < profiles.size(); i++) if (selected[i]) choices.add(profiles.get(i));
            if (choices.isEmpty()) {
                showResult(R.string.profile_select_mode);
                return;
            }
            if (requestDocument(choices, false)) dialog.dismiss();
        });
    }

    private boolean requestDocument(List<Proxy> profiles, boolean all) {
        if (profiles.size() > VortexFileCodec.MAX_PROFILES_COUNT) {
            Toast.makeText(this, getString(R.string.profile_backup_limit, VortexFileCodec.MAX_PROFILES_COUNT),
                    Toast.LENGTH_SHORT).show();
            return false;
        }
        BackupManager.BackupOptions options = new BackupManager.BackupOptions();
        options.includeCredentials = checked(R.id.check_include_credentials);
        options.includeSubscriptions = all && checked(R.id.check_include_subscriptions);
        options.includeRules = all && checked(R.id.check_include_rules);
        options.includeDns = all && checked(R.id.check_include_dns);
        if (profiles.isEmpty() && !options.includeSubscriptions && !options.includeRules && !options.includeDns) {
            showResult(R.string.profile_no_backup);
            return false;
        }
        String prefix = all ? "vortex_backup_" : "vortex_profiles_";
        DocumentExport.forOwner(this).requestBackup(this, profiles.stream().mapToLong(p -> p.id).toArray(),
                options, checked(R.id.backup_encrypt), exportDocument,
                prefix + new SimpleDateFormat("yyyy-MM-dd_HH-mm", Locale.US).format(new Date()) + ".vtx");
        return true;
    }

    private void writeBackup(Uri uri) {
        DocumentExport.forOwner(this).completeBackup(this, uri, this::showResult);
    }

    private void readBackup(Uri uri) {
        if (uri == null) return;
        AppDatabase.getIoExecutor().execute(() -> {
            try (InputStream input = getContentResolver().openInputStream(uri)) {
                if (input == null) throw new IOException();
                byte[] archive = ProfileImportFile.read(input);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        ShareUiHelper.inspectAndShowArchiveImport(this, archive, null, null);
                    }
                });
            } catch (Exception error) {
                runOnUiThread(() -> showResult(R.string.profile_restore_failed));
            }
        });
    }

    private void showResult(int message) {
        if (!isFinishing() && !isDestroyed()) Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    @Override public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
