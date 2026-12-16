package com.github.vortexvpn.service.sharing;

import android.content.Context;
import android.content.SharedPreferences;

import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.ProxyDao;
import com.github.vortexvpn.database.Rules;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.database.SubscriptionDao;
import com.github.vortexvpn.service.VortexVpnService;

/**
 * Handles duplicate detection, conflict resolution, staging, and atomic commits for imported profiles and backups.
 */
public class ImportManager {

    public static class ImportCommitResult {
        public int addedCount = 0;
        public int replacedCount = 0;
        public int skippedCount = 0;
        public int subscriptionsImported = 0;
        public boolean rulesUpdated = false;
        public boolean dnsUpdated = false;
        public final List<Proxy> finalProxies = new ArrayList<>();
    }

    /**
     * Builds an {@link ImportPreview} by comparing a validated {@link SharePayload}
     * against the currently persisted profiles in {@link AppDatabase} (or an explicit list).
     */
    public static ImportPreview buildPreview(
            SharePayload payload,
            ShareFormatDetector.FormatType formatType,
            List<Proxy> existingProxies
    ) throws ShareException {
        return buildPreview(null, payload, formatType, existingProxies);
    }

    static ImportPreview buildPreview(Context context, SharePayload payload,
                                      ShareFormatDetector.FormatType formatType,
                                      List<Proxy> existingProxies) throws ShareException {
        ShareValidator.validatePayload(payload);
        if (SecureTimeKeeper.isExpiredReadOnly(context, payload.expiresAtMillis, payload.createdAt)) {
            throw new ShareException(ShareException.Code.PROFILE_EXPIRED, "Protected profile expired.");
        }

        Map<String, Proxy> existingByKey = new LinkedHashMap<>();
        if (existingProxies != null) {
            for (Proxy p : existingProxies) {
                if (p == null) continue;
                existingByKey.put(makeProfileKey(p.label, p.subscription), p);
            }
        }

        List<ImportPreview.PreviewItem> items = new ArrayList<>();
        for (SharePayload.ProfileEntry entry : payload.profiles) {
            Proxy incoming = SharePayload.entryToProxy(entry);
            String key = makeProfileKey(incoming.label, incoming.subscription);
            Proxy existing = existingByKey.get(key);

            ImportPreview.ConflictStatus status;
            if (existing == null) {
                status = ImportPreview.ConflictStatus.NEW;
            } else if (ShareValidator.areProxiesEquivalent(existing, incoming)) {
                status = ImportPreview.ConflictStatus.IDENTICAL_DUPLICATE;
            } else {
                status = ImportPreview.ConflictStatus.CONFLICT_MODIFIED;
            }
            payload.protectImportedProxy(context, incoming);
            items.add(new ImportPreview.PreviewItem(incoming, status));
        }

        List<Subscription> subs = new ArrayList<>();
        if (payload.subscriptions != null) {
            for (SharePayload.SubscriptionEntry se : payload.subscriptions) {
                if (se != null && se.label != null && !se.label.trim().isEmpty()) {
                    subs.add(se.toSubscription());
                }
            }
        }

        return new ImportPreview(
                formatType,
                payload.schemaVersion,
                payload.kind,
                payload.includesCredentials,
                payload.lockedReadOnly,
                payload.expiresAtMillis,
                items,
                subs,
                payload.rulesJson,
                payload.dnsJson
        );
    }

    public static ImportPreview buildPreviewFromDatabase(
            SharePayload payload,
            ShareFormatDetector.FormatType formatType
    ) throws ShareException {
        return buildPreviewFromDatabase(null, payload, formatType);
    }

    static ImportPreview buildPreviewFromDatabase(Context context, SharePayload payload,
                                                   ShareFormatDetector.FormatType formatType) throws ShareException {
        List<Proxy> existing = new ArrayList<>();
        if (AppDatabase.getInstance() != null) {
            existing = AppDatabase.getInstance().proxyDao().findAll();
        }
        return buildPreview(context, payload, formatType, existing);
    }

    /**
     * Resolves conflicts in-memory according to the chosen {@link ImportPreview.ConflictResolutionPolicy}.
     * Used both by unit tests and before committing to Room.
     */
    public static ImportCommitResult applyToMemoryList(
            ImportPreview preview,
            ImportPreview.ConflictResolutionPolicy policy,
            List<Proxy> currentProxies
    ) {
        ensurePreviewFresh(null, preview);
        ImportCommitResult result = new ImportCommitResult();
        Map<String, Proxy> workingMap = new LinkedHashMap<>();

        if (policy != ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL && currentProxies != null) {
            for (Proxy p : currentProxies) {
                if (p == null) continue;
                Proxy copy = cloneProxy(p);
                workingMap.put(makeProfileKey(copy.label, copy.subscription), copy);
            }
        }

        for (ImportPreview.PreviewItem item : preview.items) {
            Proxy candidate = cloneProxy(item.incomingProxy);
            candidate.id = 0; // Never trust external Room ID
            if (candidate.subscription == null || candidate.subscription.trim().isEmpty()) {
                candidate.subscription = "none";
            }
            if (preview.lockedReadOnly || preview.expiresAtMillis > 0L) {
                requireSealedPreview(candidate, preview);
            }

            String key = makeProfileKey(candidate.label, candidate.subscription);
            if (!workingMap.containsKey(key)) {
                workingMap.put(key, candidate);
                result.addedCount++;
            } else {
                switch (policy) {
                    case SKIP_DUPLICATES:
                        result.skippedCount++;
                        break;

                    case REPLACE_DUPLICATES:
                    case FULL_BACKUP_REPLACE_ALL:
                        workingMap.put(key, candidate);
                        result.replacedCount++;
                        break;

                    case ADD_AND_RENAME_CONFLICTS:
                    default:
                        String baseLabel = candidate.label;
                        int suffix = 2;
                        String newLabel = baseLabel + " (" + suffix + ")";
                        while (workingMap.containsKey(makeProfileKey(newLabel, candidate.subscription))) {
                            suffix++;
                            newLabel = baseLabel + " (" + suffix + ")";
                        }
                        candidate.label = newLabel;
                        workingMap.put(makeProfileKey(candidate.label, candidate.subscription), candidate);
                        result.addedCount++;
                        break;
                }
            }
        }

        result.finalProxies.addAll(workingMap.values());
        return result;
    }

    /**
     * Commits an {@link ImportPreview} atomically to Room and filesDir using safe staging and backups.
     * Does not stop an active VPN connection; marks config stale after commit.
     */
    public static ImportCommitResult commitPreviewToDatabase(
            Context context,
            ImportPreview preview,
            ImportPreview.ConflictResolutionPolicy policy,
            boolean importRulesAndDns
    ) throws ShareException {
        if (preview == null) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Import preview is null");
        }

        File filesDir = context != null ? context.getFilesDir() : null;
        File stagedRules = null;
        File stagedDns = null;

        // 1. Stage and validate rules.json and dns.json BEFORE touching Room database
        try {
            ensurePreviewFresh(context, preview);
            if (importRulesAndDns && filesDir != null) {
                if (preview.hasRules()) {
                    ShareValidator.validateRulesJson(preview.rulesJson);
                    stagedRules = new File(filesDir, "rules.json.staging");
                    FileUtils.writeStringToFile(stagedRules, preview.rulesJson, StandardCharsets.UTF_8);
                }
                if (preview.hasDns()) {
                    ShareValidator.validateDnsJson(preview.dnsJson);
                    stagedDns = new File(filesDir, "dns.json.staging");
                    FileUtils.writeStringToFile(stagedDns, preview.dnsJson, StandardCharsets.UTF_8);
                }
            }

            ImportCommitResult result = new ImportCommitResult();
            AppDatabase db = AppDatabase.getInstance();
            if (db == null) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Database is not initialized");
            }

            db.runInTransaction(() -> {
                ensurePreviewFresh(context, preview);
                ProxyDao proxyDao = db.proxyDao();
                SubscriptionDao subDao = db.subscriptionDao();

                if (policy == ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL) {
                    proxyDao.deleteAll();
                    proxyDao.addFreedom();
                    proxyDao.addBlackhole();
                    proxyDao.addDNSOutbound();
                }

                for (ImportPreview.PreviewItem item : preview.items) {
                    Proxy incoming = cloneProxy(item.incomingProxy);
                    incoming.id = 0;
                    if (incoming.subscription == null || incoming.subscription.trim().isEmpty()) {
                        incoming.subscription = "none";
                    }
                    if (SharePayload.isInternalOutbound(incoming)) {
                        continue;
                    }
                    if (preview.lockedReadOnly || preview.expiresAtMillis > 0L) {
                        requireSealedPreview(incoming, preview);
                    }

                    boolean exists = proxyDao.exists(incoming.label, incoming.subscription) > 0;
                    if (!exists) {
                        proxyDao.add(incoming);
                        result.addedCount++;
                        result.finalProxies.add(incoming);
                    } else {
                        switch (policy) {
                            case SKIP_DUPLICATES:
                                result.skippedCount++;
                                break;

                            case REPLACE_DUPLICATES:
                            case FULL_BACKUP_REPLACE_ALL:
                                proxyDao.delete(incoming.label, incoming.subscription);
                                proxyDao.add(incoming);
                                result.replacedCount++;
                                result.finalProxies.add(incoming);
                                break;

                            case ADD_AND_RENAME_CONFLICTS:
                            default:
                                String baseLabel = incoming.label;
                                int suffix = 2;
                                String candidateLabel = baseLabel + " (" + suffix + ")";
                                while (proxyDao.exists(candidateLabel, incoming.subscription) > 0) {
                                    suffix++;
                                    candidateLabel = baseLabel + " (" + suffix + ")";
                                }
                                incoming.label = candidateLabel;
                                proxyDao.add(incoming);
                                result.addedCount++;
                                result.finalProxies.add(incoming);
                                break;
                        }
                    }
                }

                if (preview.hasSubscriptions()) {
                    if (policy == ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL) {
                        subDao.deleteAll();
                    }
                    for (Subscription sub : preview.subscriptions) {
                        if (sub == null || sub.label == null || sub.label.trim().isEmpty()) continue;
                        sub.id = 0;
                        Subscription existingSub = subDao.findByLabel(sub.label);
                        if (existingSub == null) {
                            subDao.insert(sub);
                            result.subscriptionsImported++;
                        } else if (policy == ImportPreview.ConflictResolutionPolicy.REPLACE_DUPLICATES
                                || policy == ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL) {
                            subDao.delete(sub.label);
                            subDao.insert(sub);
                            result.subscriptionsImported++;
                        }
                    }
                }
            });

            // 2. Commit staged files with .bak backup only after DB transaction succeeded
            if (stagedRules != null && stagedRules.exists()) {
                File rulesTarget = new File(filesDir, "rules.json");
                if (rulesTarget.exists()) {
                    FileUtils.copyFile(rulesTarget, new File(filesDir, "rules.json.bak"));
                }
                FileUtils.copyFile(stagedRules, rulesTarget);
                stagedRules.delete();
                result.rulesUpdated = true;
            }
            if (stagedDns != null && stagedDns.exists()) {
                File dnsTarget = new File(filesDir, "dns.json");
                if (dnsTarget.exists()) {
                    FileUtils.copyFile(dnsTarget, new File(filesDir, "dns.json.bak"));
                }
                FileUtils.copyFile(stagedDns, dnsTarget);
                stagedDns.delete();
                MyApplication.migrateDnsFileSafely(dnsTarget);
                result.dnsUpdated = true;
            }

            if (context != null) {
                SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
                try {
                    if (sp != null) {
                        Rules.resetDeletedProxies(sp, filesDir);
                    }
                } catch (IOException ignored) {
                }
                boolean affectsActiveVpn = result.rulesUpdated
                        || result.dnsUpdated
                        || policy == ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL;
                if (!affectsActiveVpn && policy == ImportPreview.ConflictResolutionPolicy.REPLACE_DUPLICATES) {
                    for (Proxy p : result.finalProxies) {
                        if (p != null && VortexVpnService.isProfileUsedInActiveSession(context, p.label, p.subscription)) {
                            affectsActiveVpn = true;
                            break;
                        }
                    }
                }
                if (affectsActiveVpn) {
                    VortexVpnService.markConfigStale(context);
                }
            }

            return result;
        } catch (ExpiredImportPreview expired) {
            throw new ShareException(ShareException.Code.PROFILE_EXPIRED, "Protected profile expired.");
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Could not commit settings import.");
        } finally {
            if (stagedRules != null && stagedRules.exists()) stagedRules.delete();
            if (stagedDns != null && stagedDns.exists()) stagedDns.delete();
        }
    }

    public static String makeProfileKey(String label, String subscription) {
        String l = label != null ? label.trim() : "";
        String s = (subscription != null && !subscription.trim().isEmpty()) ? subscription.trim() : "none";
        return s + "::" + l;
    }

    private static final class ExpiredImportPreview extends IllegalStateException {
        private ExpiredImportPreview() { super("Protected profile expired."); }
    }

    private static void ensurePreviewFresh(Context context, ImportPreview preview) {
        if (SecureTimeKeeper.isExpiredReadOnly(context, preview.expiresAtMillis, 0L)) {
            throw new ExpiredImportPreview();
        }
    }

    private static void requireSealedPreview(Proxy proxy, ImportPreview preview) {
        if (!LockedProfileVault.isSealedForImport(proxy.config, proxy.protocol, preview.expiresAtMillis)) {
            throw new IllegalStateException("Protected import preview is missing its sealed configuration");
        }
    }

    private static Proxy cloneProxy(Proxy p) {
        Proxy copy = new Proxy();
        copy.id = p.id;
        copy.label = p.label;
        copy.protocol = p.protocol;
        copy.subscription = p.subscription;
        copy.config = p.config;
        return copy;
    }
}
