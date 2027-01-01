package com.github.vortexvpn.service.sharing;

import java.util.ArrayList;
import java.util.List;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;

/**
 * Represents the inspected and validated preview of an import operation before committing to storage.
 */
public class ImportPreview {

    public enum ConflictStatus {
        NEW,
        IDENTICAL_DUPLICATE,
        CONFLICT_MODIFIED
    }

    public enum ConflictResolutionPolicy {
        /**
         * Default safe option: imports new profiles and renames conflicting profiles ("Label (2)", etc.).
         */
        ADD_AND_RENAME_CONFLICTS,

        /**
         * Updates existing profiles that have the same (label, subscription) in-place.
         */
        REPLACE_DUPLICATES,

        /**
         * Imports only new profiles and skips any profile whose (label, subscription) already exists.
         */
        SKIP_DUPLICATES,

        /**
         * Replaces all existing profiles, subscriptions, rules, and DNS settings (Full Backup Restore).
         */
        FULL_BACKUP_REPLACE_ALL
    }

    public static class PreviewItem {
        public final Proxy incomingProxy;
        public final ConflictStatus conflictStatus;

        public PreviewItem(Proxy incomingProxy, ConflictStatus conflictStatus) {
            this.incomingProxy = incomingProxy;
            this.conflictStatus = conflictStatus;
        }
    }

    public final ShareFormatDetector.FormatType detectedFormat;
    public final int schemaVersion;
    public final String kind;
    public final boolean includesCredentials;
    public final boolean lockedReadOnly;
    public final boolean protectedImport;
    public final long expiresAtMillis;
    public final List<PreviewItem> items;
    public final List<Subscription> subscriptions;
    public final String rulesJson;
    public final String dnsJson;

    public final int newCount;
    public final int identicalDuplicateCount;
    public final int modifiedConflictCount;

    public ImportPreview(
            ShareFormatDetector.FormatType detectedFormat,
            int schemaVersion,
            String kind,
            boolean includesCredentials,
            List<PreviewItem> items,
            List<Subscription> subscriptions,
            String rulesJson,
            String dnsJson
    ) {
        this(detectedFormat, schemaVersion, kind, includesCredentials, false, 0L, items, subscriptions, rulesJson, dnsJson);
    }

    public ImportPreview(
            ShareFormatDetector.FormatType detectedFormat,
            int schemaVersion,
            String kind,
            boolean includesCredentials,
            boolean lockedReadOnly,
            long expiresAtMillis,
            List<PreviewItem> items,
            List<Subscription> subscriptions,
            String rulesJson,
            String dnsJson
    ) {
        this(detectedFormat, schemaVersion, kind, includesCredentials, lockedReadOnly, expiresAtMillis,
                items, subscriptions, rulesJson, dnsJson, false);
    }

    ImportPreview(ShareFormatDetector.FormatType detectedFormat, int schemaVersion, String kind,
                  boolean includesCredentials, boolean lockedReadOnly, long expiresAtMillis,
                  List<PreviewItem> items, List<Subscription> subscriptions, String rulesJson, String dnsJson,
                  boolean protectedImport) {
        this.protectedImport = protectedImport;
        this.detectedFormat = detectedFormat;
        this.schemaVersion = schemaVersion;
        this.kind = kind != null ? kind : SharePayload.KIND_PROFILE;
        this.includesCredentials = includesCredentials;
        this.lockedReadOnly = lockedReadOnly;
        this.expiresAtMillis = expiresAtMillis;
        this.items = items != null ? items : new ArrayList<>();
        this.subscriptions = subscriptions != null ? subscriptions : new ArrayList<>();
        this.rulesJson = rulesJson;
        this.dnsJson = dnsJson;

        int n = 0;
        int idup = 0;
        int mod = 0;
        for (PreviewItem item : this.items) {
            if (item.conflictStatus == ConflictStatus.NEW) n++;
            else if (item.conflictStatus == ConflictStatus.IDENTICAL_DUPLICATE) idup++;
            else if (item.conflictStatus == ConflictStatus.CONFLICT_MODIFIED) mod++;
        }
        this.newCount = n;
        this.identicalDuplicateCount = idup;
        this.modifiedConflictCount = mod;
    }

    public boolean hasConflictsOrDuplicates() {
        return (identicalDuplicateCount + modifiedConflictCount) > 0;
    }

    public int getTotalProfileCount() {
        return items.size();
    }

    public boolean hasRules() {
        return rulesJson != null && !rulesJson.trim().isEmpty();
    }

    public boolean hasDns() {
        return dnsJson != null && !dnsJson.trim().isEmpty();
    }

    public boolean hasSubscriptions() {
        return !subscriptions.isEmpty();
    }
}
