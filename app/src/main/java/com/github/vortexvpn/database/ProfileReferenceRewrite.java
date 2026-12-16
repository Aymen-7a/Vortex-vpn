package com.github.vortexvpn.database;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** Profile name references in composite configs are scoped to a subscription. */
final class ProfileReferenceRewrite {
    private ProfileReferenceRewrite() {}

    static String rewriteCompositeLabel(String configJson, String oldLabel, String next, String sub) {
        if (configJson == null || configJson.isEmpty()) return configJson;
        try {
            JsonElement parsed = JsonParser.parseString(configJson);
            if (!parsed.isJsonObject()) return configJson;
            JsonObject config = parsed.getAsJsonObject();
            JsonElement rawSettings = config.get("settings");
            if (rawSettings == null || !rawSettings.isJsonObject()) return configJson;
            JsonObject settings = rawSettings.getAsJsonObject();
            boolean changed = replaceReference(settings.get("selected"), oldLabel, next, sub);
            JsonElement proxies = settings.get("proxies");
            if (proxies != null && proxies.isJsonArray()) {
                for (JsonElement entry : proxies.getAsJsonArray()) {
                    if (replaceReference(entry, oldLabel, next, sub)) changed = true;
                }
            }
            return changed ? config.toString() : configJson;
        } catch (com.google.gson.JsonParseException e) {
            return configJson;
        }
    }

    private static boolean replaceReference(JsonElement entry, String oldLabel, String next, String sub) {
        if (entry == null || !entry.isJsonObject()) return false;
        JsonObject ref = entry.getAsJsonObject();
        JsonElement label = ref.get("label");
        JsonElement subscription = ref.get("subscription");
        if (label == null || !label.isJsonPrimitive() || !label.getAsJsonPrimitive().isString()
                || !oldLabel.equals(label.getAsString())) return false;
        if (subscription != null && !subscription.isJsonNull()
                && (!subscription.isJsonPrimitive() || !subscription.getAsJsonPrimitive().isString())) return false;
        String refSub = subscription == null || subscription.isJsonNull() ? "" : subscription.getAsString();
        if (refSub.isEmpty()) refSub = "none";
        if (!sub.equals(refSub)) return false;
        ref.addProperty("label", next);
        return true;
    }

}
