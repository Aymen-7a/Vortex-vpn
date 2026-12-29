package com.github.vortexvpn.database;

import android.content.Context;
import android.content.SharedPreferences;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.xrayconfig.RoutingRule;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Objects;

/** Saves an editor draft against its original row, preserving subscription-scoped references. */
public final class ProfileRenameHelper {

    private ProfileRenameHelper() {}

    static boolean canEdit(Proxy proxy) {
        return proxy != null && !SharePayload.isInternalOutbound(proxy)
                && !LockedProfileVault.isLockedConfig(proxy.config);
    }

    private static boolean validName(String name) {
        return !name.isEmpty() && !"No Proxy (Bypass Mode)".equals(name)
                && !"Direct".equals(name) && !"Block".equals(name)
                && !"Built-in DNS Server".equals(name);
    }

    /**
     * An id of zero means create only. An edit must still target the same row, owner and
     * protocol. A subscription refresh must never turn a stale form into an overwrite.
     * The config, note, name, and composite updates share one Room transaction.
     */
    public static boolean saveProfile(Context context, long id, String oldLabel, Proxy draft) {
        if (!canEdit(draft) || id < 0 || draft.label == null || !validName(draft.label.trim())
                || draft.protocol == null || draft.protocol.trim().isEmpty()
                || draft.config == null || draft.config.trim().isEmpty()
                || (draft.note != null && draft.note.length() > Proxy.MAX_NOTE_LENGTH)) return false;
        String next = draft.label.trim();
        String sub = subscriptionOrDefault(draft.subscription);
        String note = draft.note == null || draft.note.trim().isEmpty() ? null : draft.note;
        AppDatabase db = AppDatabase.getInstance();
        if (db == null) return false;
        ProxyDao dao = db.proxyDao();

        SaveResult result = db.runInTransaction(() -> {
            if (id == 0) {
                if (draft.id != 0 || dao.exists(next, sub) > 0) return SaveResult.REJECTED;
                Proxy created = new Proxy();
                created.label = next;
                created.subscription = sub;
                created.protocol = draft.protocol;
                created.config = draft.config;
                created.note = note;
                dao.add(created);
                return SaveResult.SAVED;
            }
            Proxy previous = dao.findById(id);
            if (!canEdit(previous) || !Objects.equals(oldLabel, previous.label)
                    || !sub.equals(previous.subscription) || !draft.protocol.equals(previous.protocol)
                    || (draft.id != 0 && draft.id != id)) return SaveResult.REJECTED;
            boolean renamed = !next.equals(oldLabel);
            if (renamed && dao.exists(next, sub) > 0) return SaveResult.REJECTED;
            boolean configChanged = !Objects.equals(previous.config, draft.config);
            if (renamed || configChanged || !Objects.equals(previous.note, note)) {
                if (dao.updateProfile(id, next, draft.config, note) != 1) return SaveResult.REJECTED;
            }
            if (renamed) updateReferences(context, dao, oldLabel, next, sub);
            return configChanged ? SaveResult.CONFIG_CHANGED : SaveResult.SAVED;
        });

        if (result == SaveResult.REJECTED) return false;
        if (id != 0 && !next.equals(oldLabel)) afterRename(context, oldLabel, next, sub);
        if (result == SaveResult.CONFIG_CHANGED && context != null) {
            VortexVpnService.markConfigStaleIfProfileActive(context, next, sub);
        }
        return true;
    }

    private enum SaveResult { REJECTED, SAVED, CONFIG_CHANGED }

    public static boolean renameProfile(Context context, String oldLabel, String newLabel, String subscription) {
        if (oldLabel == null || newLabel == null || !validName(newLabel.trim())) return false;
        String next = newLabel.trim();
        String sub = subscriptionOrDefault(subscription);
        AppDatabase db = AppDatabase.getInstance();
        if (db == null) return false;
        ProxyDao dao = db.proxyDao();
        boolean renamed = db.runInTransaction(() -> {
            if (!canEdit(dao.find(oldLabel, sub))) return false;
            if (oldLabel.equals(next)) return true;
            if (dao.exists(next, sub) > 0 || dao.updateLabel(oldLabel, next, sub) != 1) return false;
            updateReferences(context, dao, oldLabel, next, sub);
            return true;
        });
        if (renamed && !oldLabel.equals(next)) afterRename(context, oldLabel, next, sub);
        return renamed;
    }

    private static void updateReferences(Context context, ProxyDao dao, String oldLabel, String next, String sub) {
        for (String protocol : new String[] {"proxy-group", "proxy-chain"}) {
            for (Proxy composite : dao.findByProtocol(protocol)) {
                if (!canEdit(composite)) continue;
                String updated = ProfileReferenceRewrite.rewriteCompositeLabel(composite.config, oldLabel, next, sub);
                if (!Objects.equals(updated, composite.config)) {
                    dao.updateConfig(composite.label, composite.subscription, updated);
                }
            }
        }
        if (context != null) updateRoutingRules(context.getFilesDir(), oldLabel, next, sub);
    }

    // Preferences and the live session follow a successful database commit.
    private static void afterRename(Context context, String oldLabel, String next, String sub) {
        if (context == null) return;
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        if (sp != null && oldLabel.equals(sp.getString("SELECTED_LABEL", ""))
                && sub.equals(subscriptionOrDefault(sp.getString("SELECTED_SUBSCRIPTION", "none")))) {
            sp.edit().putString("SELECTED_LABEL", next).apply();
        }
        VortexVpnService.onProfileRenamedInPlace(context, oldLabel, next, sub);
    }

    private static void updateRoutingRules(File filesDir, String oldLabel, String next, String sub) {
        if (!new File(filesDir, "rules.json").exists()) return;
        try {
            List<RoutingRule> rules = Rules.readRules(filesDir);
            boolean changed = false;
            if (rules != null) {
                for (RoutingRule rule : rules) {
                    if (rule != null && oldLabel.equals(rule.outboundLabel)
                            && sub.equals(subscriptionOrDefault(rule.outboundSubscription))) {
                        rule.outboundLabel = next;
                        changed = true;
                    }
                }
            }
            if (changed) Rules.writeRules(filesDir, rules);
        } catch (IOException e) {
            // Abort the Room transaction instead of leaving a known stale routing reference.
            throw new UncheckedIOException(e);
        }
    }

    private static String subscriptionOrDefault(String subscription) {
        return subscription == null || subscription.isEmpty() ? "none" : subscription;
    }
}
