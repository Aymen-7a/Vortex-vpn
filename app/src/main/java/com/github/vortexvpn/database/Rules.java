package com.github.vortexvpn.database;

import android.content.SharedPreferences;
import android.util.AtomicFile;

import com.google.common.reflect.TypeToken;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.github.vortexvpn.xrayconfig.RoutingRule;

public class Rules {

    public static List<RoutingRule> readRules(File filesDir) throws IOException {
        Gson gson = new Gson();
        File file = new File(filesDir, "rules.json");

        byte[] bytes = FileUtils.readFileToByteArray(file);
        Type type = new TypeToken<List<RoutingRule>>() {
        }.getType();

        return gson.fromJson(new String(bytes, StandardCharsets.UTF_8), type);
    }

    public static void writeRules(File filesDir, List<RoutingRule> rules) throws IOException {
        File file = new File(filesDir, "rules.json");
        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        String json = gson.toJson(rules);
        AtomicFile replacement = new AtomicFile(file);
        FileOutputStream out = replacement.startWrite();
        try {
            out.write(json.getBytes(StandardCharsets.UTF_8));
            replacement.finishWrite(out);
        } catch (IOException | RuntimeException e) {
            replacement.failWrite(out);
            throw e;
        }
        com.github.vortexvpn.MyApplication.enforceOwnerOnlyPermissions(file);
    }

    /**
     * Reset outbound to freedom for delete outbound proxy, and set catch all to freedom if the
     * currently selected catch all does not exist.
     */
    public static void resetDeletedProxies(SharedPreferences sp, File filesDir) throws IOException {
        if (new File(filesDir, "rules.json").exists()) {
            List<RoutingRule> rules = readRules(filesDir);
            boolean changed = false;
            if (rules != null) {
                for (RoutingRule rule : rules) {
                    if (rule == null || rule.outboundLabel == null) continue;
                    Proxy proxy = AppDatabase.getInstance().proxyDao().find(
                            rule.outboundLabel, rule.outboundSubscription == null ? "none" : rule.outboundSubscription);
                    if (proxy == null) {
                        rule.outboundLabel = "No Proxy (Bypass Mode)";
                        rule.outboundSubscription = "none";
                        changed = true;
                    }
                }
            }
            if (changed) writeRules(filesDir, rules);
        }

        String selectedLabel = sp.getString("SELECTED_LABEL", "");
        String selectedSubscription = sp.getString("SELECTED_SUBSCRIPTION", "none");
        if (selectedLabel.isEmpty()
                || "No Proxy (Bypass Mode)".equals(selectedLabel)
                || "Direct".equals(selectedLabel)
                || "Block".equals(selectedLabel)
                || AppDatabase.getInstance().proxyDao().exists(selectedLabel, selectedSubscription) == 0) {
            setCatchAll(sp, "", "none");
        }

    }

    public static void setCatchAll(SharedPreferences sp, String label, String subscription) {
        SharedPreferences.Editor edit = sp.edit();
        edit.putString("SELECTED_LABEL", label);
        edit.putString("SELECTED_SUBSCRIPTION", subscription);
        edit.commit();
    }


}
