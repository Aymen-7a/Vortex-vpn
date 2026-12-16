package com.github.vortexvpn.database;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.xrayconfig.RoutingRule;
import com.google.android.material.textfield.TextInputEditText;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/** Renames one user profile without changing its ID or connection configuration. */
public final class ProfileRenameHelper {

    private ProfileRenameHelper() {}

    /**
     * Room's update and all composite references share one transaction. Rule files are replaced
     * atomically if needed; the selected profile and live-session display key follow a successful
     * Room update. These stores do not share a durable transaction.
     */
    public static boolean renameProfile(
            Context context, String oldLabel, String newLabel, String subscription
    ) {
        if (oldLabel == null || newLabel == null) return false;
        String next = newLabel.trim();
        if (next.isEmpty() || "No Proxy (Bypass Mode)".equals(next)
                || "Direct".equals(next) || "Block".equals(next)) return false;
        String sub = subscriptionOrDefault(subscription);
        AppDatabase db = AppDatabase.getInstance();
        if (db == null) return false;
        ProxyDao dao = db.proxyDao();

        boolean renamed = db.runInTransaction(() -> {
            Proxy existing = dao.find(oldLabel, sub);
            if (existing == null || LockedProfileVault.isLockedConfig(existing.config)
                    || "freedom".equals(existing.protocol) || "blackhole".equals(existing.protocol)
                    || "dns".equals(existing.protocol)) return false;
            if (oldLabel.equals(next)) return true;
            if (dao.exists(next, sub) > 0) return false;
            dao.updateLabel(oldLabel, next, sub);
            for (String protocol : new String[] {"proxy-group", "proxy-chain"}) {
                for (Proxy composite : dao.findByProtocol(protocol)) {
                    String updated = ProfileReferenceRewrite.rewriteCompositeLabel(composite.config, oldLabel, next, sub);
                    if (!Objects.equals(updated, composite.config)) {
                        dao.updateConfig(composite.label, composite.subscription, updated);
                    }
                }
            }
            if (context != null) updateRoutingRules(context.getFilesDir(), oldLabel, next, sub);
            return true;
        });
        if (!renamed || oldLabel.equals(next)) return renamed;
        if (context != null) {
            SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
            if (sp != null && oldLabel.equals(sp.getString("SELECTED_LABEL", ""))
                    && sub.equals(subscriptionOrDefault(sp.getString("SELECTED_SUBSCRIPTION", "none")))) {
                sp.edit().putString("SELECTED_LABEL", next).apply();
            }
            VortexVpnService.onProfileRenamedInPlace(context, oldLabel, next, sub);
        }
        return true;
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

    public static void showRenameDialog(
            Context context, String currentLabel, String subscription, Consumer<String> onRenamed
    ) {
        View view = LayoutInflater.from(context).inflate(R.layout.label_edit_text, null);
        TextInputEditText field = view.findViewById(R.id.edit_text);
        field.setText(currentLabel);
        if (currentLabel != null) field.setSelection(currentLabel.length());

        AlertDialog dialog = new AlertDialog.Builder(context)
                .setTitle(R.string.rename_profile)
                .setView(view)
                .setPositiveButton(R.string.save, null)
                .setNegativeButton(R.string.cancel, null)
                .create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String name = field.getText() != null ? field.getText().toString().trim() : "";
            if (name.isEmpty()) {
                field.setError(context.getString(R.string.empty_label_or_url));
                return;
            }
            if (name.equals(currentLabel)) {
                dialog.dismiss();
                return;
            }
            field.setError(null);
            dialog.setCancelable(false);
            v.setEnabled(false);
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(false);
            Context appContext = context.getApplicationContext();
            Handler ui = new Handler(Looper.getMainLooper());
            AppDatabase.getIoExecutor().execute(() -> {
                boolean result = false;
                boolean failed = false;
                try {
                    result = renameProfile(appContext, currentLabel, name, subscription);
                } catch (RuntimeException e) {
                    failed = true;
                }
                boolean renamed = result;
                boolean error = failed;
                ui.post(() -> {
                    if (!dialog.isShowing() || (context instanceof Activity
                            && (((Activity) context).isFinishing() || ((Activity) context).isDestroyed()))) return;
                    if (renamed) {
                        dialog.dismiss();
                        Toast.makeText(context, R.string.profile_renamed_success, Toast.LENGTH_SHORT).show();
                        if (onRenamed != null) onRenamed.accept(name);
                    } else {
                        dialog.setCancelable(true);
                        v.setEnabled(true);
                        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(true);
                        field.setError(context.getString(error ? R.string.error : R.string.conflict_label));
                    }
                });
            });
        }));
        dialog.show();
    }
}
