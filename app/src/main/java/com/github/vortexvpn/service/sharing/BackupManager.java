package com.github.vortexvpn.service.sharing;

import android.content.Context;

import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;

/**
 * Builds single-profile, multi-profile, or full application backups in ".vtx" format.
 */
public class BackupManager {

    public static class BackupOptions {
        public boolean includeCredentials = true;
        public boolean includeSubscriptions = true;
        public boolean includeRules = true;
        public boolean includeDns = true;
        public VortexCryptoEngine.SecurityPolicy securityPolicy = new VortexCryptoEngine.SecurityPolicy();
    }

    public static SharePayload buildBackupPayload(
            Context context,
            List<Proxy> selectedProxies,
            BackupOptions options
    ) {
        if (options == null) {
            options = new BackupOptions();
        }

        List<Proxy> proxiesToExport = new ArrayList<>();
        if (selectedProxies != null) {
            for (Proxy p : selectedProxies) {
                if (p != null && !SharePayload.isInternalOutbound(p) && !LockedProfileVault.isLockedConfig(p.config)) {
                    proxiesToExport.add(p);
                }
            }
        }

        String kind;
        if (proxiesToExport.size() == 1 && !options.includeSubscriptions && !options.includeRules && !options.includeDns) {
            kind = SharePayload.KIND_PROFILE;
        } else if (!options.includeSubscriptions && !options.includeRules && !options.includeDns) {
            kind = SharePayload.KIND_COLLECTION;
        } else {
            kind = SharePayload.KIND_BACKUP;
        }

        SharePayload payload = SharePayload.fromProxies(proxiesToExport, options.includeCredentials, kind);
        payload.format = SharePayload.FORMAT_VORTEX_BACKUP;

        if (options.includeSubscriptions && AppDatabase.getInstance() != null) {
            List<Subscription> subs = AppDatabase.getInstance().subscriptionDao().findAll();
            if (subs != null) {
                for (Subscription s : subs) {
                    payload.subscriptions.add(SharePayload.SubscriptionEntry.fromSubscription(s));
                }
            }
        }

        if (context != null) {
            File filesDir = context.getFilesDir();
            if (options.includeRules) {
                File rulesFile = new File(filesDir, "rules.json");
                if (rulesFile.exists()) {
                    try {
                        payload.rulesJson = FileUtils.readFileToString(rulesFile, StandardCharsets.UTF_8);
                    } catch (Exception ignored) {
                    }
                }
            }
            if (options.includeDns) {
                File dnsFile = new File(filesDir, "dns.json");
                if (dnsFile.exists()) {
                    try {
                        payload.dnsJson = FileUtils.readFileToString(dnsFile, StandardCharsets.UTF_8);
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        return payload;
    }

    public static void writeVtxBackupToStream(
            Context context,
            List<Proxy> selectedProxies,
            BackupOptions options,
            OutputStream outputStream
    ) throws ShareException {
        byte[] bytes = encodeBackup(context, selectedProxies, options);
        try {
            outputStream.write(bytes);
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not write backup", e);
        } finally {
            VortexCryptoEngine.zeroize(bytes);
        }
    }

    /** Finish validation and encryption before opening a destination that may truncate an existing file. */
    public static byte[] encodeBackup(Context context, List<Proxy> selectedProxies, BackupOptions options)
            throws ShareException {
        if (options != null && options.securityPolicy != null && options.securityPolicy.isEncryptionRequired()) {
            ProtectedBuild.requireTrusted(context);
        }
        SharePayload payload = buildBackupPayload(context, selectedProxies, options);
        return VortexFileCodec.encodeToBytes(context, payload, options != null ? options.securityPolicy : null);
    }
}
