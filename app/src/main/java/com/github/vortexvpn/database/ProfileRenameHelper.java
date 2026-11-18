package com.github.vortexvpn.database;

import android.content.Context;
import android.content.SharedPreferences;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.xrayconfig.RoutingRule;
import com.google.android.material.textfield.TextInputEditText;

import java.util.List;
import java.util.function.Consumer;

/**
 * Atomic helper for renaming unlocked / user-created VPN profiles across Room (`ProxyDao`),
 * `SharedPreferences` (`SELECTED_LABEL`), and `rules.json`.
 */
public final class ProfileRenameHelper {

    private ProfileRenameHelper() {
    }

    /**
     * Renames a profile in Room, updates `SELECTED_LABEL` if it was selected, and updates any
     * routing rules referencing `(oldLabel, subscription)`.
     *
     * @return true if the rename succeeded (or was a no-op with the same label), false if a conflict occurred.
     */
    public static boolean renameProfile(
            Context context,
            String oldLabel,
            String newLabel,
            String subscription
    ) {
        if (newLabel == null) {
            return false;
        }
        String trimmedNew = newLabel.trim();
        if (trimmedNew.isEmpty()) {
            return false;
        }
        String sub = subscription != null ? subscription : "none";
        if (oldLabel != null && oldLabel.equals(trimmedNew)) {
            return true;
        }

        ProxyDao dao = AppDatabase.getInstance().proxyDao();
        if (dao.exists(trimmedNew, sub) > 0) {
            return false;
        }

        if (oldLabel != null && dao.exists(oldLabel, sub) > 0) {
            dao.updateLabel(oldLabel, trimmedNew, sub);
        }

        if (context != null) {
            SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
            if (sp != null) {
                String selectedLabel = sp.getString("SELECTED_LABEL", "");
                String selectedSub = sp.getString("SELECTED_SUBSCRIPTION", "none");
                if (oldLabel != null && oldLabel.equals(selectedLabel) && sub.equals(selectedSub)) {
                    sp.edit().putString("SELECTED_LABEL", trimmedNew).apply();
                }
            }

            try {
                List<RoutingRule> rules = Rules.readRules(context.getFilesDir());
                boolean changed = false;
                if (rules != null) {
                    for (RoutingRule rule : rules) {
                        if (rule != null
                                && oldLabel != null
                                && oldLabel.equals(rule.outboundLabel)
                                && sub.equals(rule.outboundSubscription != null ? rule.outboundSubscription : "none")) {
                            rule.outboundLabel = trimmedNew;
                            changed = true;
                        }
                    }
                    if (changed) {
                        Rules.writeRules(context.getFilesDir(), rules);
                    }
                }
            } catch (Exception ignored) {
            }

            VortexVpnService.onProfileRenamedInPlace(context, oldLabel, trimmedNew, sub);
        }

        return true;
    }

    /**
     * Displays a Material 3 dialog to rename an unlocked profile.
     */
    public static void showRenameDialog(
            Context context,
            String currentLabel,
            String subscription,
            Consumer<String> onRenamed
    ) {
        View view = LayoutInflater.from(context).inflate(R.layout.label_edit_text, null);
        TextInputEditText editText = view.findViewById(R.id.edit_text);
        if (editText != null && currentLabel != null) {
            editText.setText(currentLabel);
            editText.setSelection(currentLabel.length());
        }

        new AlertDialog.Builder(context)
                .setTitle(R.string.rename_profile)
                .setView(view)
                .setPositiveButton(R.string.save, (dialog, which) -> {
                    String newName = editText != null && editText.getText() != null
                            ? editText.getText().toString().trim()
                            : "";
                    if (newName.isEmpty()) {
                        Toast.makeText(context, R.string.conflict_label, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (!newName.equals(currentLabel)) {
                        boolean ok = renameProfile(context, currentLabel, newName, subscription);
                        if (!ok) {
                            Toast.makeText(context, R.string.conflict_label, Toast.LENGTH_SHORT).show();
                            return;
                        }
                        Toast.makeText(context, R.string.profile_renamed_success, Toast.LENGTH_SHORT).show();
                    }
                    if (onRenamed != null) {
                        onRenamed.accept(newName);
                    }
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }
}
