package com.github.vortexvpn.ui;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.appcompat.app.AppCompatActivity;
import androidx.lifecycle.ViewModel;
import androidx.lifecycle.ViewModelProvider;
import androidx.lifecycle.ViewModelStoreOwner;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.ProfileSelection;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.BackupManager;
import com.github.vortexvpn.service.sharing.SecureTimeKeeper;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.function.IntConsumer;

/**
 * Hold a single document request across rotation, without putting profiles or
 * passwords in an Intent or saved state. A missing request cannot be resumed as plain text.
 */
public final class DocumentExport extends ViewModel {
    private static final int VTX = 1001, OVPN = 1002;

    private record Profile(Proxy proxy, boolean credentials, SecurityPolicy policy, boolean ovpn) {}
    private record Backup(long[] ids, BackupManager.BackupOptions options) {}

    private Profile profile;
    private Backup backup;

    public static DocumentExport forOwner(ViewModelStoreOwner owner) {
        return new ViewModelProvider(owner).get(DocumentExport.class);
    }

    private static void close(SecurityPolicy policy) {
        if (policy != null) policy.close();
    }

    @Override protected void onCleared() {
        if (profile != null) close(profile.policy());
        if (backup != null) close(backup.options().securityPolicy);
        profile = null;
        backup = null;
    }

    public void requestProfile(AppCompatActivity host, Proxy proxy, boolean credentials,
                               SecurityPolicy policy, boolean ovpn) {
        if (profile != null || (ovpn && policy != null && policy.isEncryptionRequired())) {
            close(policy);
            Toast.makeText(host, R.string.share_export_restart, Toast.LENGTH_SHORT).show();
            return;
        }
        profile = new Profile(proxy, credentials, policy, ovpn);
        Intent create = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(ovpn ? "application/x-openvpn-profile" : "application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE, ShareUiHelper.sanitizeFilename(proxy.label, ovpn ? ".ovpn" : ".vtx"));
        try {
            host.startActivityForResult(create, ovpn ? OVPN : VTX);
        } catch (RuntimeException unavailable) {
            profile = null;
            close(policy);
            Toast.makeText(host, R.string.profile_backup_failed, Toast.LENGTH_LONG).show();
        }
    }

    public void completeProfile(AppCompatActivity host, int code, int result, Intent data) {
        if (code != VTX && code != OVPN) return;
        Profile request = profile;
        profile = null;
        if (result != Activity.RESULT_OK || data == null || data.getData() == null) {
            if (request != null) close(request.policy());
            return;
        }
        if (request == null || request.ovpn() != (code == OVPN)) {
            if (request != null) close(request.policy());
            Toast.makeText(host, R.string.share_export_restart, Toast.LENGTH_LONG).show();
            return;
        }
        Context app = host.getApplicationContext();
        Uri uri = data.getData();
        AppDatabase.getIoExecutor().execute(() -> {
            int message;
            try (SecurityPolicy policy = request.policy()) {
                writeProfile(app, uri, request.proxy(), request.credentials(), policy, request.ovpn());
                message = request.ovpn() ? R.string.export_ovpn_success : R.string.export_vtx_success;
            } catch (Exception error) {
                message = ShareUiHelper.failureMessage(error, R.string.profile_backup_failed);
            }
            int resultMessage = message;
            host.runOnUiThread(() -> {
                if (!host.isFinishing() && !host.isDestroyed()) {
                    Toast.makeText(host, resultMessage, Toast.LENGTH_LONG).show();
                }
            });
        });
    }

    /** Called on a worker thread. Callers own the security policy until this returns. */
    public static void writeProfile(Context app, Uri uri, Proxy proxy, boolean credentials,
                                    SecurityPolicy policy, boolean ovpn) throws ShareException, IOException {
        if (ovpn && policy != null && policy.isEncryptionRequired()) {
            throw new ShareException(ShareException.Code.PROFILE_LOCKED, "Cannot export a protected OpenVPN file.");
        }
        if (policy != null && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
            SecureTimeKeeper.syncTrustedTimeBlocking(app, false);
        }
        byte[] data = ovpn ? ShareEngine.exportOvpnFileContent(proxy, credentials).getBytes(StandardCharsets.UTF_8)
                : ShareEngine.exportVtxBytes(app, Collections.singletonList(proxy), credentials, policy);
        write(app, uri, data);
    }

    public void requestBackup(Context context, long[] ids, BackupManager.BackupOptions options, boolean encrypt,
                              ActivityResultLauncher<String> picker, String name) {
        if (backup != null) return;
        if (encrypt) {
            ShareUiHelper.requestBackupPassword(context, policy -> {
                options.securityPolicy = policy;
                launchBackup(context, ids, options, picker, name);
            });
        } else {
            launchBackup(context, ids, options, picker, name);
        }
    }

    private void launchBackup(Context context, long[] ids, BackupManager.BackupOptions options,
                              ActivityResultLauncher<String> picker, String name) {
        backup = new Backup(ids.clone(), options);
        try {
            picker.launch(name);
        } catch (RuntimeException unavailable) {
            backup = null;
            close(options.securityPolicy);
            Toast.makeText(context, R.string.profile_backup_failed, Toast.LENGTH_LONG).show();
        }
    }

    public void completeBackup(Context context, Uri uri, IntConsumer result) {
        Backup request = backup;
        backup = null;
        if (uri == null) {
            if (request != null) close(request.options().securityPolicy);
            return;
        }
        if (request == null) {
            result.accept(R.string.share_export_restart);
            return;
        }
        Context app = context.getApplicationContext();
        AppDatabase.getIoExecutor().execute(() -> {
            int message;
            try (SecurityPolicy ignored = request.options().securityPolicy) {
                List<Proxy> profiles = request.ids().length == 0 ? Collections.emptyList()
                        : ProfileSelection.forBackup(AppDatabase.getInstance(), request.ids());
                byte[] bytes = BackupManager.encodeBackup(app, profiles, request.options());
                write(app, uri, bytes);
                message = R.string.backup_finished;
            } catch (Exception error) {
                message = ShareUiHelper.failureMessage(error, R.string.profile_backup_failed);
            }
            int outcome = message;
            new Handler(Looper.getMainLooper()).post(() -> result.accept(outcome));
        });
    }

    private static void write(Context app, Uri uri, byte[] bytes) throws IOException {
        // Do not open or truncate the destination until validation and encryption have succeeded.
        try (OutputStream out = app.getContentResolver().openOutputStream(uri, "wt")) {
            if (out == null) throw new IOException("Document unavailable.");
            out.write(bytes);
        } finally {
            VortexCryptoEngine.zeroize(bytes);
        }
    }
}
