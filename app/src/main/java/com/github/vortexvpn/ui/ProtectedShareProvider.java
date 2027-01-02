package com.github.vortexvpn.ui;

import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import androidx.core.content.FileProvider;

import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** A read-only grant for a single encrypted attachment selected in Android's share sheet. */
public final class ProtectedShareProvider extends FileProvider {
    private static final long LIFETIME = TimeUnit.MINUTES.toMillis(15);

    private static File directory(Context context) {
        return new File(context.getCacheDir(), "protected-shares");
    }

    private static boolean expired(File file) {
        long age = System.currentTimeMillis() - file.lastModified();
        return age < 0 || age >= LIFETIME;
    }

    static void purge(Context app) {
        File[] files = directory(app).listFiles();
        if (files == null) return;
        for (File file : files) {
            if (file.isFile() && expired(file)) file.delete();
        }
    }

    @Override public boolean onCreate() {
        Context context = getContext();
        if (context != null) AppDatabase.getIoExecutor().execute(() -> purge(context));
        return super.onCreate();
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        if (!"r".equals(mode) || name == null || !name.matches("Vortex-[a-f0-9-]{36}\\.vtx")
                || expired(new File(directory(getContext()), name))) {
            throw new FileNotFoundException();
        }
        return super.openFile(uri, mode);
    }

    @Override public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    /** Called on a worker. No ordinary exports or cleartext staging files enter this directory. */
    public static Intent prepare(Context app, Proxy proxy, boolean credentials,
                                 VortexCryptoEngine.SecurityPolicy policy) throws ShareException, IOException {
        if (policy == null || !policy.isEncryptionRequired()) throw new IllegalArgumentException();
        File dir = directory(app);
        if (!dir.mkdirs() && !dir.isDirectory()) throw new IOException();
        purge(app);
        File file = new File(dir, "Vortex-" + UUID.randomUUID() + ".vtx");
        byte[] bytes = ShareEngine.exportVtxBytes(app, Collections.singletonList(proxy), credentials, policy);
        try {
            try (FileOutputStream stream = new FileOutputStream(file)) {
                stream.write(bytes);
            }
            Uri uri = getUriForFile(app, app.getPackageName() + ".protectedshare", file);
            Intent send = new Intent(Intent.ACTION_SEND).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            send.setClipData(ClipData.newRawUri("Vortex VPN", uri));
            new Handler(Looper.getMainLooper()).postDelayed(
                    () -> AppDatabase.getIoExecutor().execute(() -> {
                        file.delete();
                        try {
                            app.revokeUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        } catch (SecurityException ignored) {
                            // Expired or deleted attachments are rejected by openFile independently.
                        }
                    }), LIFETIME);
            return send;
        } catch (IOException | RuntimeException error) {
            file.delete();
            throw error;
        } finally {
            VortexCryptoEngine.zeroize(bytes);
        }
    }
}
