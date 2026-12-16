package com.github.vortexvpn.service.sharing;

import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;

import androidx.core.content.FileProvider;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public final class ProtectedShareFileProvider extends FileProvider {
    public static final String MIME_TYPE = "application/vnd.vortexvpn.vtx";
    private static final String CACHE_DIRECTORY = "protected-profile-share";
    private static final String SHARE_FILENAME = "vortex-config.vtx";
    private static final long FILE_KEEP_MILLIS = 24 * 60 * 60 * 1000L;

    @Override public String getType(Uri uri) {
        return MIME_TYPE;
    }

    /** Only the protected export path calls this. The cache and URI never hold plaintext. */
    public static Intent createSendIntent(Context context, byte[] protectedArchive) throws IOException {
        File base = new File(context.getCacheDir(), CACHE_DIRECTORY);
        Files.createDirectories(base.toPath());
        purgeOlderShares(base);
        Path folder = Files.createTempDirectory(base.toPath(), "vtx-");
        Path archive = folder.resolve(SHARE_FILENAME);
        try {
            Files.write(archive, protectedArchive, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".vtx-share", archive.toFile());
            Intent intent = new Intent(Intent.ACTION_SEND).setType(MIME_TYPE);
            intent.putExtra(Intent.EXTRA_STREAM, uri);
            intent.setClipData(ClipData.newRawUri(SHARE_FILENAME, uri));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            return intent;
        } catch (IOException | RuntimeException error) {
            archive.toFile().delete();
            folder.toFile().delete();
            throw error;
        }
    }

    private static void purgeOlderShares(File base) {
        File[] folders = base.listFiles();
        if (folders == null) return;
        long before = System.currentTimeMillis() - FILE_KEEP_MILLIS;
        for (File folder : folders) {
            if (!folder.isDirectory() || !folder.getName().startsWith("vtx-")) continue;
            File archive = new File(folder, SHARE_FILENAME);
            if (archive.isFile() && archive.lastModified() < before) archive.delete();
            if (!archive.exists() && folder.lastModified() < before) folder.delete();
        }
    }
}
