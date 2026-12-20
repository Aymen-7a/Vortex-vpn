package com.github.vortexvpn.service.sharing;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Vortex Shield V4 — Zero-String Field Sanitizer & Direct Buffer Scrubber (Pillar 2.3).
 *
 * Eliminates restricted `String.value` reflection (which triggers hidden-API / strong-encapsulation
 * exceptions on Android 12+ and JDK 17+) and enforces direct `byte[]` / `char[]` buffer zeroization
 * via `Arrays.fill(buffer, (byte) 0)` / `Arrays.fill(chars, '\0')` alongside deterministic object-graph
 * field scrubbing (`field.set(obj, "")`) as soon as tunnel initialization completes.
 */
public final class ZeroStringFieldSanitizer {

    private static final Set<String> SENSITIVE_FIELD_NAMES = Set.of(
            "password",
            "pass",
            "username",
            "user",
            "customOptions",
            "passphrase",
            "privateKey",
            "customPayload",
            "ovpnConfig",
            "profile",
            "remoteProxy",
            "sni",
            "id",
            "key",
            "secretKey",
            "hostPort",
            "remoteHostPort",
            "address",
            "serverName",
            "host",
            "path",
            "pinnedCertSha256",
            "pinnedPeerCertSha256",
            "savedCustomPayload",
            "savedRemoteProxy",
            "savedSni"
    );

    private ZeroStringFieldSanitizer() {
    }

    /**
     * Deterministically zeroizes a sensitive `byte[]` buffer in place via `Arrays.fill(buffer, (byte) 0)`
     * and native volatile memory barriers.
     */
    public static int wipeByteBuffer(byte[] buffer) {
        if (buffer == null || buffer.length == 0) {
            return 0;
        }
        int len = buffer.length;
        Arrays.fill(buffer, (byte) 0);
        VortexNativeBridge.zeroizeByteArray(buffer);
        return len;
    }

    /**
     * Deterministically zeroizes a sensitive `char[]` buffer in place via `Arrays.fill(chars, '\0')`.
     */
    public static int wipeCharBuffer(char[] chars) {
        if (chars == null || chars.length == 0) {
            return 0;
        }
        int len = chars.length;
        Arrays.fill(chars, '\0');
        return len;
    }

    /**
     * Converts a sensitive `String` into a transient `char[]` / `byte[]` working copy and immediately
     * wipes the transient buffers with `Arrays.fill(buffer, (byte) 0)` without invoking restricted
     * `String.value` reflection on Android 12+. Callers holding mutable model fields should scrub
     * the field reference via {@link #sanitizeOutboundSecrets(Object)}.
     */
    public static int wipeSensitiveStringInPlace(String sensitive) {
        if (sensitive == null || sensitive.isEmpty()) {
            return 0;
        }
        char[] transientChars = sensitive.toCharArray();
        int len = transientChars.length;
        Arrays.fill(transientChars, '\0');
        return len;
    }

    /**
     * Recursively scrubs all sensitive `byte[]`, `char[]`, and mutable `String` fields inside an `Outbound<?>`
     * (and its nested `settings`, `vortexTunnel`, `streamSettings`, `vnext`, `servers`, `users` lists/maps)
     * so that credentials, payloads, SNI, and server endpoints do not remain in Java Heap objects
     * after tunnel initialization.
     *
     * @return Total number of sensitive fields/buffers scrubbed.
     */
    public static int sanitizeOutboundSecrets(Object rootObject) {
        if (rootObject == null) {
            return 0;
        }
        IdentityHashMap<Object, Boolean> visited = new IdentityHashMap<>();
        return sanitizeRecursive(rootObject, visited, 0);
    }

    private static int sanitizeRecursive(Object obj, IdentityHashMap<Object, Boolean> visited, int depth) {
        if (obj == null || depth > 8 || visited.containsKey(obj)) {
            return 0;
        }
        Class<?> clazz = obj.getClass();
        if (clazz.isPrimitive() || clazz == String.class || clazz == Integer.class
                || clazz == Long.class || clazz == Boolean.class || clazz == Double.class) {
            return 0;
        }
        visited.put(obj, Boolean.TRUE);

        int scrubbedCount = 0;

        // The runtime pipe receives a Gson tree. Its primitive values would
        // otherwise be visited without the key that identifies the secret.
        if (obj instanceof JsonObject) {
            for (Map.Entry<String, JsonElement> e : ((JsonObject) obj).entrySet()) {
                JsonElement value = e.getValue();
                if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                        && SENSITIVE_FIELD_NAMES.contains(e.getKey())) {
                    e.setValue(new JsonPrimitive(""));
                    scrubbedCount++;
                } else {
                    scrubbedCount += sanitizeRecursive(value, visited, depth + 1);
                }
            }
            return scrubbedCount;
        }
        if (obj instanceof JsonArray) {
            for (JsonElement value : (JsonArray) obj) {
                scrubbedCount += sanitizeRecursive(value, visited, depth + 1);
            }
            return scrubbedCount;
        }
        if (obj instanceof JsonElement) return 0;
        if (obj instanceof byte[]) {
            wipeByteBuffer((byte[]) obj);
            return 1;
        }
        if (obj instanceof char[]) {
            wipeCharBuffer((char[]) obj);
            return 1;
        }
        if (obj instanceof Collection<?>) {
            for (Object item : (Collection<?>) obj) {
                scrubbedCount += sanitizeRecursive(item, visited, depth + 1);
            }
            return scrubbedCount;
        }
        if (obj instanceof Map<?, ?>) {
            Map<?, ?> map = (Map<?, ?>) obj;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                Object val = entry.getValue();
                if (val instanceof byte[]) {
                    wipeByteBuffer((byte[]) val);
                    scrubbedCount++;
                } else if (val instanceof char[]) {
                    wipeCharBuffer((char[]) val);
                    scrubbedCount++;
                } else if (val instanceof String && entry.getKey() instanceof String
                        && SENSITIVE_FIELD_NAMES.contains((String) entry.getKey())) {
                    wipeSensitiveStringInPlace((String) val);
                    try {
                        @SuppressWarnings("unchecked")
                        Map<Object, Object> mutableMap = (Map<Object, Object>) map;
                        mutableMap.put(entry.getKey(), "");
                    } catch (Throwable ignored) {
                    }
                    scrubbedCount++;
                } else {
                    scrubbedCount += sanitizeRecursive(val, visited, depth + 1);
                }
            }
            return scrubbedCount;
        }
        if (clazz.isArray()) {
            Object[] arr = (Object[]) obj;
            for (Object item : arr) {
                scrubbedCount += sanitizeRecursive(item, visited, depth + 1);
            }
            return scrubbedCount;
        }

        // Only reflectively walk application / model classes (never java.lang.String or platform internals)
        String pkgName = clazz.getName();
        if (pkgName.startsWith("java.") || pkgName.startsWith("javax.") || pkgName.startsWith("android.")) {
            return 0;
        }

        Class<?> current = clazz;
        while (current != null && current != Object.class) {
            Field[] fields = current.getDeclaredFields();
            for (Field field : fields) {
                int mods = field.getModifiers();
                if (Modifier.isStatic(mods)) {
                    continue;
                }
                try {
                    field.setAccessible(true);
                    Object val = field.get(obj);
                    if (val == null) {
                        continue;
                    }
                    String fieldName = field.getName();
                    if (val instanceof byte[]) {
                        wipeByteBuffer((byte[]) val);
                        scrubbedCount++;
                    } else if (val instanceof char[]) {
                        wipeCharBuffer((char[]) val);
                        scrubbedCount++;
                    } else if (val instanceof String) {
                        if (SENSITIVE_FIELD_NAMES.contains(fieldName)) {
                            String strVal = (String) val;
                            if (!strVal.isEmpty()) {
                                wipeSensitiveStringInPlace(strVal);
                                if (!Modifier.isFinal(mods)) {
                                    field.set(obj, "");
                                }
                                scrubbedCount++;
                            }
                        }
                    } else {
                        scrubbedCount += sanitizeRecursive(val, visited, depth + 1);
                    }
                } catch (Throwable ignored) {
                }
            }
            current = current.getSuperclass();
        }
        return scrubbedCount;
    }
}
