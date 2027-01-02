package vortex.verification;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Host-only checks. Never include a matched value or an archive path in the failure message. */
public final class ReleasePackage {
    private ReleasePackage() {}

    private static final List<String> BUILD_NAMES = List.of(
            "VORTEX_BUILD_SECRET_HEX", "VORTEX_KEYSTORE_BASE64",
            "VORTEX_STORE_PASSWORD", "VORTEX_KEY_PASSWORD", "VORTEX_LOCAL_DEBUG_PASSWORD");
    private static final List<String> NON_RELEASE = List.of(
            "VortexBuildSecretDeriver", "ShadowInstalledSigner", "ShadowDeviceVaultKey",
            "ProtectedSharingDeviceTest", "ReleaseSharingSmoke", "vortexFixtureMode", "setSimulatedRuntimeIntegrityStateForTest",
            "setSimulatedDualPathDigestsForTest", "vortex/verification/ReleasePackage");
    private static final List<String> INTERNAL_TYPES = List.of(
            "VortexCryptoEngine", "VortexPolymorphicGenerated", "DeviceVaultKey",
            "LockedProfileVault", "identity/InstalledSigner");

    /** Check every uncompressed APK entry, including secondary DEX files and native libraries. */
    public static int verify(File apk, String pin, String material) throws IOException {
        if (pin == null || !pin.matches("[0-9a-f]{64}")
                || material == null || !material.matches("(?:[0-9a-fA-F]{2}){32,128}")) {
            throw new IllegalStateException("Missing release verification inputs.");
        }
        List<byte[]> prohibited = new ArrayList<>();
        for (String name : BUILD_NAMES) addText(prohibited, name);
        for (String marker : NON_RELEASE) addText(prohibited, marker);
        for (String type : INTERNAL_TYPES) {
            prohibited.add(("Lcom/github/vortexvpn/service/sharing/" + type + ";")
                    .getBytes(StandardCharsets.US_ASCII));
        }
        List<byte[]> required = new ArrayList<>();
        for (String marker : List.of(pin, "vortex-shield-v6", "vortex.local.profiles.6",
                "outboundConfig", "checksumSha256", "requiresPassword")) {
            // These public ASCII strings all have a one-byte DEX length prefix.
            byte[] needle = new byte[marker.length() + 2];
            needle[0] = (byte) marker.length();
            System.arraycopy(marker.getBytes(StandardCharsets.US_ASCII), 0, needle, 1, marker.length());
            required.add(needle);
        }
        int dexFiles = 0;
        Set<String> seen = new HashSet<>();
        try (ZipFile zip = new ZipFile(apk)) {
            prohibited.add(HexFormat.of().parseHex(material));
            addText(prohibited, material);
            String lower = material.toLowerCase(Locale.ROOT);
            String upper = material.toUpperCase(Locale.ROOT);
            if (!material.equals(lower)) addText(prohibited, lower);
            if (!material.equals(upper)) addText(prohibited, upper);
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!seen.add(name) || name.toLowerCase(Locale.ROOT).matches(
                        ".*(?:\\.(?:jks|keystore|pem|p12|pfx|key|env|ovpn|vtx)|mapping\\.txt|build\\.hex|upload\\.b64)$")) {
                    throw new IllegalStateException("Unexpected file in release package.");
                }
                check(name.getBytes(StandardCharsets.UTF_8), prohibited);
                if (entry.isDirectory()) continue;
                try (InputStream stream = zip.getInputStream(entry)) {
                    byte[] data = stream.readAllBytes();
                    try {
                        check(data, prohibited);
                        if (name.matches("classes[0-9]*\\.dex")) {
                            dexFiles++;
                            required.removeIf(needle -> contains(data, needle));
                        }
                    } finally {
                        Arrays.fill(data, (byte) 0);
                    }
                }
            }
        } finally {
            prohibited.forEach(needle -> Arrays.fill(needle, (byte) 0));
        }
        if (!seen.contains("classes.dex") || !required.isEmpty()) {
            throw new IllegalStateException("Missing release identity or file format metadata.");
        }
        return dexFiles;
    }

    private static void addText(List<byte[]> values, String text) {
        values.add(text.getBytes(StandardCharsets.US_ASCII));
        values.add(text.getBytes(StandardCharsets.UTF_16LE));
    }

    private static void check(byte[] data, List<byte[]> needles) {
        for (byte[] needle : needles) {
            if (contains(data, needle)) {
                throw new IllegalStateException("Build input, test code or an unminified internal type in release package.");
            }
        }
    }

    private static boolean contains(byte[] data, byte[] needle) {
        for (int i = 0, last = data.length - needle.length; i <= last; i++) {
            if (data[i] == needle[0] && Arrays.equals(data, i, i + needle.length, needle, 0, needle.length)) {
                return true;
            }
        }
        return false;
    }
}
