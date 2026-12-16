package com.github.vortexvpn.service.sharing;

import android.content.Context;

import org.apache.commons.io.FileUtils;

import java.io.File;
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
        public boolean includeCredentials = false;
        public boolean includeSubscriptions = true;
        public boolean includeRules = true;
        public boolean includeDns = true;
        public VortexCryptoEngine.SecurityPolicy securityPolicy = new VortexCryptoEngine.SecurityPolicy();

        // Subscriptions, DNS and rules can contain credential-bearing URLs or references.
        public boolean needsPassword() {
            return includeCredentials || includeSubscriptions || includeRules || includeDns;
        }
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
        byte[] archive = encodeProtectedBackup(context, selectedProxies, options);
        try {
            outputStream.write(archive);
        } catch (java.io.IOException writeFailed) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not write settings backup.");
        } finally {
            VortexCryptoEngine.zeroize(archive);
        }
    }

    /** Encrypts before the caller opens the export destination. Legacy files can still be imported. */
    public static byte[] encodeProtectedBackup(
            Context context, List<Proxy> selectedProxies, BackupOptions options) throws ShareException {
        BackupOptions selected = options != null ? options : new BackupOptions();
        VortexCryptoEngine.SecurityPolicy configured = selected.securityPolicy;
        VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
        policy.encrypt = true;
        policy.domainContext = VortexCryptoEngine.CONTEXT_FILE;
        if (configured != null) {
            policy.password = configured.password;
            policy.targetHwid = configured.targetHwid;
            policy.lockConfigReadOnly = configured.lockConfigReadOnly;
            policy.expiresAtMillis = configured.expiresAtMillis;
            policy.presetDurationMillis = configured.presetDurationMillis;
            policy.envelopeVersion = configured.envelopeVersion;
        }
        try {
            if (selected.needsPassword() && (policy.password == null || policy.password.trim().isEmpty())) {
                throw new ShareException(ShareException.Code.PASSWORD_REQUIRED, "Set a password for this settings backup.");
            }
            SharePayload payload = buildBackupPayload(context, selectedProxies, selected);
            byte[] archive = VortexFileCodec.encodeToBytes(context, payload, policy);
            if (archive.length > VortexFileCodec.MAX_ARCHIVE_FILE_SIZE_BYTES) {
                VortexCryptoEngine.zeroize(archive);
                throw new ShareException(ShareException.Code.SIZE_LIMIT_EXCEEDED, "Settings backup exceeds the import limit.");
            }
            return archive;
        } finally {
            policy.password = "";
            if (configured != null) configured.password = "";
        }
    }
}
