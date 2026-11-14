package com.github.vortexvpn.service.sharing;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Vortex Shield V4 — Zero-String Field Sanitizer & Heap Backing-Array Scrubber.
 *
 * Addresses the residual memory exposure created when `Gson.fromJson(WipeableUtf8Reader, Type)`
 * populates `java.lang.String` fields inside `Outbound<?>`, `SshSettings`, `OpenVpnSettings`,
 * `VortexTunnelSettings`, `VlessSettings`, `VmessSettings`, `TrojanSettings`, or `ShadowsocksSettings`:
 *
 * 1. Best-Effort In-Place Backing Array Zeroization:
 *    Attempts to locate and overwrite the internal `value` (`byte[]` on JDK 9+ / `char[]` on Android ART
 *    when accessible) of sensitive `String` instances with `0x00` bytes.
 * 2. Deterministic Object Graph Field Scrubbing:
 *    Recursively walks the parsed `Outbound<?>` object graph inside a `finally` block as soon as
 *    the tunnel engine (`SshTunnelEngine`, `OpenVpnTunnelEngine`, `LocalTunnelEngine`, or `libvortexcore.so`)
 *    has consumed the configuration, replacing all sensitive credential, payload, SNI, and server
 *    fields with `""` / `null` so no live references remain reachable from the heap!
 */
public final class ZeroStringFieldSanitizer {

    private static final Set<String> SENSITIVE_FIELD_NAMES = Set.of(
            "password",
            "passphrase",
            "privateKey",
            "customPayload",
            "ovpnConfig",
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

    private static Field stringValueField;
    private static boolean stringValueFieldChecked = false;

    private ZeroStringFieldSanitizer() {
    }

    /**
     * Attempts to zeroize the internal backing `byte[]` or `char[]` of a sensitive `String` in RAM,
     * and returns the number of backing elements wiped (or length of string if reflection is restricted
     * by the runtime module system).
     */
    public static int wipeSensitiveStringInPlace(String sensitive) {
        if (sensitive == null || sensitive.isEmpty()) {
            return 0;
        }
        int len = sensitive.length();
        try {
            Field valField = getStringBackingField();
            if (valField != null) {
                Object rawStorage = valField.get(sensitive);
                if (rawStorage instanceof byte[]) {
                    byte[] bytes = (byte[]) rawStorage;
                    VortexNativeBridge.zeroizeByteArray(bytes);
                    return bytes.length;
                } else if (rawStorage instanceof char[]) {
                    char[] chars = (char[]) rawStorage;
                    Arrays.fill(chars, '\0');
                    return chars.length;
                }
            }
        } catch (Throwable ignored) {
            // Android ART / Java 17+ strong encapsulation fallback: field reference will still be scrubbed
        }
        return len;
    }

    /**
     * Recursively scrubs all sensitive `String`, `byte[]`, and `char[]` fields inside an `Outbound<?>`
     * (and its nested `settings`, `vortexTunnel`, `streamSettings`, `vnext`, `servers`, `users` lists/maps)
     * so that credentials, payloads, SNI, and server endpoints do not remain in Java Heap objects
     * after tunnel initialization.
     *
     * @return Total number of sensitive fields scrubbed.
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

        if (obj instanceof byte[]) {
            VortexNativeBridge.zeroizeByteArray((byte[]) obj);
            return 1;
        }
        if (obj instanceof char[]) {
            Arrays.fill((char[]) obj, '\0');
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
                if (val instanceof String && entry.getKey() instanceof String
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

        // Only reflectively walk application / model classes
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
                    if (val instanceof String) {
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
                    } else if (val instanceof byte[]) {
                        VortexNativeBridge.zeroizeByteArray((byte[]) val);
                        scrubbedCount++;
                    } else if (val instanceof char[]) {
                        Arrays.fill((char[]) val, '\0');
                        scrubbedCount++;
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

    private static synchronized Field getStringBackingField() {
        if (stringValueFieldChecked) {
            return stringValueField;
        }
        stringValueFieldChecked = true;
        try {
            Field f = String.class.getDeclaredField("value");
            f.setAccessible(true);
            stringValueField = f;
        } catch (Throwable ignored) {
            stringValueField = null;
        }
        return stringValueField;
    }
}
