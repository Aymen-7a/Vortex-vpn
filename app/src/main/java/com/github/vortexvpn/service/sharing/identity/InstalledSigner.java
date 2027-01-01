package com.github.vortexvpn.service.sharing.identity;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.system.Os;
import android.system.StructStat;

import com.github.vortexvpn.BuildConfig;

import java.security.MessageDigest;

/** Android checks the signature on install. Bind protected files to that publisher's current key. */
public final class InstalledSigner {
    private InstalledSigner() {}

    private static volatile Archive verifiedArchive;

    public static byte[] verifiedDigest(Context context) throws Exception {
        final String id = BuildConfig.APPLICATION_ID;
        if (context == null || !id.equals(context.getPackageName())) return null;
        byte[] expected = decodePin(BuildConfig.PROTECTED_SIGNER_SHA256);
        if (expected == null) return null;

        final PackageManager pm = context.getPackageManager();
        PackageInfo installed = pm.getPackageInfo(id, PackageManager.GET_SIGNING_CERTIFICATES);
        byte[] current = matchingSigner(installed, expected);
        if (current == null || !pm.hasSigningCertificate(id, expected, PackageManager.CERT_INPUT_SHA256)) {
            return null;
        }
        String path = installed.applicationInfo.sourceDir;
        if (path == null || !path.equals(context.getPackageCodePath())) return null;

        // Check the installed base APK too. Avoid parsing it once per profile in a batch.
        // The current signer, package, version and file identity are rechecked every time.
        StructStat stat = Os.stat(path);
        Archive cached = verifiedArchive;
        if (cached == null || !cached.matches(path, stat)) {
            PackageInfo archive = pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNING_CERTIFICATES);
            if (matchingSigner(archive, expected) == null) return null;
            Archive checked = new Archive(path, stat);
            if (!checked.matches(path, Os.stat(path))) return null;
            verifiedArchive = checked;
        }
        return current;
    }

    static byte[] matchingSigner(PackageInfo info, byte[] expected) throws Exception {
        if (expected == null || expected.length != 32 || info == null
                || info.applicationInfo == null || info.signingInfo == null
                || !BuildConfig.APPLICATION_ID.equals(info.packageName)
                || info.getLongVersionCode() != BuildConfig.VERSION_CODE
                || (!BuildConfig.DEBUG && (info.applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                || info.signingInfo.hasMultipleSigners()) {
            return null;
        }
        // hasSigningCertificate alone may include past signing keys after rotation.
        Signature[] signers = info.signingInfo.getApkContentsSigners();
        if (signers == null || signers.length != 1 || signers[0] == null) return null;
        byte[] encoded = signers[0].toByteArray();
        if (encoded == null || encoded.length == 0) return null;
        byte[] current = MessageDigest.getInstance("SHA-256").digest(encoded);
        return MessageDigest.isEqual(expected, current) ? current : null;
    }

    static byte[] decodePin(String hex) {
        if (hex == null || !hex.matches("[0-9a-f]{64}")) return null;
        byte[] digest = new byte[32];
        for (int i = 0; i < digest.length; i++) {
            digest[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return digest;
    }

    private static final class Archive {
        private final String path;
        private final StructStat stat;

        Archive(String path, StructStat stat) {
            this.path = path;
            this.stat = stat;
        }

        boolean matches(String file, StructStat now) {
            return path.equals(file) && stat.st_dev == now.st_dev && stat.st_ino == now.st_ino
                    && stat.st_size == now.st_size && stat.st_mtim.equals(now.st_mtim)
                    && stat.st_ctim.equals(now.st_ctim);
        }
    }
}
