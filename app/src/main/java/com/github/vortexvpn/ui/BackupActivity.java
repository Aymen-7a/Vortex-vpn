package com.github.vortexvpn.ui;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.MenuItem;
import android.widget.CheckBox;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.BackupManager;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.ProfileImportFile;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.SharePayload;

public class BackupActivity extends AppCompatActivity {

    private static final int REQ_EXPORT_VTX = 1;
    private static final int REQ_IMPORT_ARCHIVE = 2;

    private CheckBox checkIncludeCredentials;
    private CheckBox checkIncludeSubscriptions;
    private CheckBox checkIncludeRules;
    private CheckBox checkIncludeDns;

    private List<Proxy> pendingProxiesToExport = new ArrayList<>();
    private BackupManager.BackupOptions pendingBackupOptions;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_backup);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) {
            actionBar.setDisplayHomeAsUpEnabled(true);
            actionBar.setTitle(R.string.backup);
        }

        checkIncludeCredentials = findViewById(R.id.check_include_credentials);
        checkIncludeSubscriptions = findViewById(R.id.check_include_subscriptions);
        checkIncludeRules = findViewById(R.id.check_include_rules);
        checkIncludeDns = findViewById(R.id.check_include_dns);

        MaterialButton backupAllButton = findViewById(R.id.backup);
        MaterialButton backupSelectedButton = findViewById(R.id.backup_selected);
        MaterialButton restoreButton = findViewById(R.id.restore);

        backupAllButton.setOnClickListener(view -> {
            prepareBackup(getUserProxies(), readBackupOptions(true), "vortex_backup_");
        });

        if (backupSelectedButton != null) {
            backupSelectedButton.setOnClickListener(view -> showSelectProfilesDialog());
        }

        restoreButton.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_IMPORT_ARCHIVE);
        });
    }

    private List<Proxy> getUserProxies() {
        List<Proxy> result = new ArrayList<>();
        if (AppDatabase.getInstance() != null) {
            for (Proxy p : AppDatabase.getInstance().proxyDao().findAll()) {
                if (p != null && !SharePayload.isInternalOutbound(p) && !LockedProfileVault.isLockedConfig(p.config)) {
                    result.add(p);
                }
            }
        }
        return result;
    }

    private BackupManager.BackupOptions readBackupOptions(boolean allowAppWideSettings) {
        BackupManager.BackupOptions opts = new BackupManager.BackupOptions();
        opts.includeCredentials = checkIncludeCredentials != null && checkIncludeCredentials.isChecked();
        opts.includeSubscriptions = allowAppWideSettings && (checkIncludeSubscriptions == null || checkIncludeSubscriptions.isChecked());
        opts.includeRules = allowAppWideSettings && (checkIncludeRules == null || checkIncludeRules.isChecked());
        opts.includeDns = allowAppWideSettings && (checkIncludeDns == null || checkIncludeDns.isChecked());
        return opts;
    }

    private void showSelectProfilesDialog() {
        List<Proxy> userProxies = getUserProxies();
        if (userProxies.isEmpty()) {
            Toast.makeText(this, R.string.proxies, Toast.LENGTH_SHORT).show();
            return;
        }

        CharSequence[] items = new CharSequence[userProxies.size()];
        boolean[] checked = new boolean[userProxies.size()];
        for (int i = 0; i < userProxies.size(); i++) {
            Proxy p = userProxies.get(i);
            String proto = p.protocol != null ? p.protocol.toUpperCase(Locale.ROOT) : "";
            items[i] = p.label + " (" + proto + ")";
            checked[i] = true;
        }

        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.backup_scope_selected)
                .setMultiChoiceItems(items, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                .setPositiveButton(R.string.share_export_vtx_file, (dialog, which) -> {
                    List<Proxy> selected = new ArrayList<>();
                    for (int i = 0; i < userProxies.size(); i++) {
                        if (checked[i]) {
                            selected.add(userProxies.get(i));
                        }
                    }
                    if (selected.isEmpty()) {
                        return;
                    }
                    prepareBackup(selected, readBackupOptions(false), "vortex_profiles_");
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void prepareBackup(List<Proxy> profiles, BackupManager.BackupOptions options, String prefix) {
        if (options.needsPassword()) {
            ShareUiHelper.promptForBackupPassword(this, password -> {
                options.securityPolicy.password = password;
                pendingProxiesToExport = profiles;
                pendingBackupOptions = options;
                launchSaveVtxDocument(prefix);
            });
        } else {
            pendingProxiesToExport = profiles;
            pendingBackupOptions = options;
            launchSaveVtxDocument(prefix);
        }
    }

    private void launchSaveVtxDocument(String prefix) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd_HH-mm", Locale.US);
        String datetime = sdf.format(new Date());

        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, prefix + datetime + ".vtx");

        startActivityForResult(intent, REQ_EXPORT_VTX);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        Uri uri = data != null && resultCode == RESULT_OK ? data.getData() : null;
        if (requestCode == REQ_EXPORT_VTX) {
            List<Proxy> profiles = pendingProxiesToExport;
            BackupManager.BackupOptions options = pendingBackupOptions;
            pendingProxiesToExport = new ArrayList<>();
            pendingBackupOptions = null;
            if (options == null) return;
            if (uri == null) {
                options.securityPolicy.password = "";
                return;
            }
            android.content.Context app = getApplicationContext();
            AppDatabase.getIoExecutor().execute(() -> {
                byte[] archive = null;
                try {
                    archive = BackupManager.encodeProtectedBackup(app, profiles, options);
                    try (OutputStream out = app.getContentResolver().openOutputStream(uri)) {
                        if (out == null) throw new java.io.IOException("Destination unavailable");
                        out.write(archive);
                    }
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            Toast.makeText(this, R.string.backup_finished, Toast.LENGTH_SHORT).show();
                        }
                    });
                } catch (Exception problem) {
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            new AlertDialog.Builder(this).setTitle(R.string.error)
                                    .setMessage(ShareUiHelper.shareExportFailureMessage(this, problem))
                                    .setPositiveButton(R.string.ok, null).show();
                        }
                    });
                } finally {
                    VortexCryptoEngine.zeroize(archive);
                }
            });
        } else if (requestCode == REQ_IMPORT_ARCHIVE && uri != null) {
            android.content.Context app = getApplicationContext();
            AppDatabase.getIoExecutor().execute(() -> {
                try (InputStream input = app.getContentResolver().openInputStream(uri)) {
                    if (input == null) throw new java.io.IOException("Could not open settings backup");
                    byte[] archive = ProfileImportFile.read(input);
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            ShareUiHelper.inspectAndShowArchiveImport(this, archive, null, null);
                        }
                    });
                } catch (Exception problem) {
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            new AlertDialog.Builder(this).setTitle(R.string.error)
                                    .setMessage(R.string.share_file_import_failed)
                                    .setPositiveButton(R.string.ok, null).show();
                        }
                    });
                }
            });
        }
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
