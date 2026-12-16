package com.github.vortexvpn.service.sharing;

import android.content.Context;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.annotations.Expose;
import com.google.gson.reflect.TypeToken;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;

/**
 * Encoder and hardened decoder for Vortex ".vtx" files (and legacy ".zip" backups).
 *
 * Internal .vtx ZIP structure (DEFLATE compressed):
 * - Unencrypted:
 *   - manifest.json (encryption: "none")
 *   - profiles.json
 *   - subscriptions.json (optional)
 *   - rules.json (optional)
 *   - dns.json (optional)
 *   - attachments/profile_<index>.ovpn (optional)
 * - Encrypted (Vortex Shield V2):
 *   - manifest.json (encryption: "vortex-shield-v2")
 *   - envelope.json (Dual-layer encrypted + AEAD authenticated SharePayload)
 */
public class VortexFileCodec {

    public static final String EXTENSION_VTX = ".vtx";
    public static final String FORMAT_VORTEX_BACKUP = "vortex-backup";
    public static final int CURRENT_SCHEMA_VERSION = 1;

    // Hardened security limits (Section 11)
    public static final long MAX_ARCHIVE_FILE_SIZE_BYTES = 16L * 1024L * 1024L;          // 16 MB max archive size
    public static final long MAX_TOTAL_UNCOMPRESSED_BYTES = 32L * 1024L * 1024L;         // 32 MB max total decompressed
    public static final long MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES = 8L * 1024L * 1024L;   // 8 MB max per entry
    public static final int MAX_ARCHIVE_ENTRIES = 256;
    public static final int MAX_PROFILES_COUNT = 2000;
    public static final int MAX_COMPRESSION_RATIO = 100;

    private static final Set<String> ALLOWED_ROOT_FILES = Set.of(
            "manifest.json",
            "envelope.json",
            "profiles.json",
            "proxies.json",
            "subscriptions.json",
            "rules.json",
            "dns.json",
            "version.txt"
    );

    public static class VtxManifest {
        @Expose
        public String format = FORMAT_VORTEX_BACKUP;

        @Expose
        public int schemaVersion = CURRENT_SCHEMA_VERSION;

        @Expose
        public String kind = SharePayload.KIND_BACKUP;

        @Expose
        public long createdAt = System.currentTimeMillis();

        @Expose
        public String appVersion = BuildConfig.VERSION_NAME;

        @Expose
        public int profileCount = 0;

        @Expose
        public boolean includesCredentials = true;

        @Expose
        public String encryption = "none";

        @Expose
        public boolean requiresPassword = false;

        @Expose
        public boolean lockedReadOnly = false;

        @Expose
        public long expiresAtMillis = 0L;

        @Expose
        public Map<String, FileDigestEntry> files = new LinkedHashMap<>();
    }

    public static class FileDigestEntry {
        @Expose
        public long size;

        @Expose
        public String sha256;

        public FileDigestEntry() {
        }

        public FileDigestEntry(long size, String sha256) {
            this.size = size;
            this.sha256 = sha256;
        }
    }

    public static byte[] encodeToBytes(SharePayload payload) throws ShareException {
        return encodeToBytes(null, payload, null);
    }

    public static byte[] encodeToBytes(
            Context context,
            SharePayload payload,
            VortexCryptoEngine.SecurityPolicy policy
    ) throws ShareException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(4096);
        encodeToStream(context, payload, policy, baos);
        return baos.toByteArray();
    }

    public static void encodeToStream(SharePayload payload, OutputStream out) throws ShareException {
        encodeToStream(null, payload, null, out);
    }

    public static void encodeToStream(
            Context context,
            SharePayload payload,
            VortexCryptoEngine.SecurityPolicy policy,
            OutputStream out
    ) throws ShareException {
        if (policy != null && policy.isEncryptionRequired()) {
            VortexCryptoEngine.resolvePolicyPresetExpiry(context, policy);
            payload.lockedReadOnly = policy.lockConfigReadOnly;
            payload.expiresAtMillis = Math.max(0L, policy.expiresAtMillis);
            payload.createdAt = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
        }
        ShareValidator.validatePayload(payload);
        if (payload.checksumSha256 == null || payload.checksumSha256.isEmpty()) {
            payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        }

        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().setPrettyPrinting().disableHtmlEscaping().create();
        Map<String, byte[]> entriesToWrite = new LinkedHashMap<>();

        VtxManifest manifest = new VtxManifest();
        manifest.format = FORMAT_VORTEX_BACKUP;
        manifest.schemaVersion = CURRENT_SCHEMA_VERSION;
        manifest.kind = payload.kind != null ? payload.kind : SharePayload.KIND_BACKUP;
        manifest.createdAt = payload.createdAt > 0 ? payload.createdAt : SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
        manifest.appVersion = payload.appVersion != null ? payload.appVersion : BuildConfig.VERSION_NAME;
        manifest.profileCount = payload.profiles.size();
        manifest.includesCredentials = payload.includesCredentials;

        if (policy != null && policy.isEncryptionRequired()) {
            if (policy.domainContext == null || VortexCryptoEngine.CONTEXT_DEFAULT.equals(policy.domainContext)) {
                policy.domainContext = VortexCryptoEngine.CONTEXT_FILE;
            }
            VortexCryptoEngine.EncryptedEnvelope env = VortexLinkCodec.encryptPayload(context, payload, policy).envelope();
            byte[] rawEnvBytes = gson.toJson(env).getBytes(StandardCharsets.UTF_8);
            byte[] envBytes = VortexNativeBridge.cloakStealthEnvelopeBytes(rawEnvBytes);
            VortexCryptoEngine.zeroize(rawEnvBytes);

            entriesToWrite.put("envelope.json", envBytes);
            manifest.encryption = env.cipherSuite != null ? env.cipherSuite : VortexCryptoEngine.ENCRYPTION_SHIELD_V3;
            manifest.requiresPassword = env.requiresPassword;
            manifest.lockedReadOnly = env.lockedReadOnly;
            manifest.expiresAtMillis = env.expiresAtMillis;
        } else {
            // Extract OpenVPN attachments into attachments/profile_<i>.ovpn while keeping profile config intact
            for (int i = 0; i < payload.profiles.size(); i++) {
                SharePayload.ProfileEntry profile = payload.profiles.get(i);
                if ("openvpn".equalsIgnoreCase(profile.protocol)
                        && profile.outboundConfig != null
                        && profile.outboundConfig.has("settings")
                        && profile.outboundConfig.get("settings").isJsonObject()) {
                    JsonObject settings = profile.outboundConfig.getAsJsonObject("settings");
                    if (settings.has("ovpnConfig") && !settings.get("ovpnConfig").isJsonNull()) {
                        String ovpnText = settings.get("ovpnConfig").getAsString();
                        if (!ovpnText.trim().isEmpty()) {
                            String attachmentPath = "attachments/profile_" + i + ".ovpn";
                            byte[] ovpnBytes = ovpnText.getBytes(StandardCharsets.UTF_8);
                            entriesToWrite.put(attachmentPath, ovpnBytes);
                            if (profile.attachments == null) {
                                profile.attachments = new LinkedHashMap<>();
                            }
                            profile.attachments.put("ovpnConfig", attachmentPath);
                        }
                    }
                }
            }

            byte[] profilesBytes = gson.toJson(payload.profiles).getBytes(StandardCharsets.UTF_8);
            entriesToWrite.put("profiles.json", profilesBytes);

            if (payload.subscriptions != null && !payload.subscriptions.isEmpty()) {
                byte[] subsBytes = gson.toJson(payload.subscriptions).getBytes(StandardCharsets.UTF_8);
                entriesToWrite.put("subscriptions.json", subsBytes);
            }

            if (payload.rulesJson != null && !payload.rulesJson.trim().isEmpty()) {
                entriesToWrite.put("rules.json", payload.rulesJson.getBytes(StandardCharsets.UTF_8));
            }

            if (payload.dnsJson != null && !payload.dnsJson.trim().isEmpty()) {
                entriesToWrite.put("dns.json", payload.dnsJson.getBytes(StandardCharsets.UTF_8));
            }

            manifest.encryption = VortexCryptoEngine.ENCRYPTION_NONE;
        }

        for (Map.Entry<String, byte[]> entry : entriesToWrite.entrySet()) {
            byte[] content = entry.getValue();
            manifest.files.put(entry.getKey(), new FileDigestEntry(content.length, ShareValidator.sha256Hex(content)));
        }

        byte[] manifestBytes = gson.toJson(manifest).getBytes(StandardCharsets.UTF_8);

        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            zos.setMethod(ZipOutputStream.DEFLATED);
            zos.setLevel(Deflater.DEFAULT_COMPRESSION);
            zos.setComment("Vortex VPN .vtx v1");

            writeDeflatedEntry(zos, "manifest.json", manifestBytes);
            for (Map.Entry<String, byte[]> entry : entriesToWrite.entrySet()) {
                writeDeflatedEntry(zos, entry.getKey(), entry.getValue());
            }
            zos.finish();
        } catch (IOException e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Failed to write .vtx archive: " + e.getMessage(), e);
        }
    }

    private static void writeDeflatedEntry(ZipOutputStream zos, String name, byte[] data) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        zos.putNextEntry(entry);
        zos.write(data);
        zos.closeEntry();
    }

    /**
     * Safely decodes either a modern ".vtx" archive or a legacy ".zip" backup from a byte array.
     */
    public static SharePayload decodeFromBytes(byte[] archiveBytes) throws ShareException {
        return decodeFromBytes(null, archiveBytes, null);
    }

    public static SharePayload decodeFromBytes(Context context, byte[] archiveBytes, String password) throws ShareException {
        if (archiveBytes == null || archiveBytes.length == 0) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Archive file is empty");
        }
        if (archiveBytes.length > MAX_ARCHIVE_FILE_SIZE_BYTES) {
            throw new ShareException(
                    ShareException.Code.SIZE_LIMIT_EXCEEDED,
                    "Archive file exceeds maximum allowed size (" + archiveBytes.length + " bytes)"
            );
        }
        return decodeFromStream(context, new ByteArrayInputStream(archiveBytes), password);
    }

    /**
     * Safely decodes either a modern ".vtx" archive or a legacy ".zip" backup from an InputStream.
     * Enforces strict Zip Slip, Zip Bomb, entry count, uncompressed size, and SHA-256 checks.
     */
    public static SharePayload decodeFromStream(InputStream rawInputStream) throws ShareException {
        return decodeFromStream(null, rawInputStream, null);
    }

    public static SharePayload decodeFromStream(Context context, InputStream rawInputStream, String password) throws ShareException {
        return decodeFromStream(context, rawInputStream, password, false);
    }

    public static SharePayload decodeFromStream(Context context, InputStream rawInputStream, String password,
                                                boolean protectedOnly) throws ShareException {
        if (rawInputStream == null) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Input stream is null");
        }

        Map<String, byte[]> extractedEntries = new LinkedHashMap<>();
        long totalUncompressedBytes = 0;
        int entryCount = 0;

        try (ZipInputStream zis = new ZipInputStream(rawInputStream)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ARCHIVE_ENTRIES) {
                    throw new ShareException(
                            ShareException.Code.ZIP_BOMB_DETECTED,
                            "Archive contains too many entries (>" + MAX_ARCHIVE_ENTRIES + ")"
                    );
                }

                String entryName = entry.getName();
                validateSafeArchiveEntryName(entryName);

                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }

                // Never trust ZipEntry.getSize() for buffer allocation! Read in bounded chunks.
                long remainingBudget = MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressedBytes;
                long maxForThisEntry = Math.min(MAX_SINGLE_ENTRY_UNCOMPRESSED_BYTES, remainingBudget);

                byte[] content = readEntryBounded(zis, entry, maxForThisEntry);
                totalUncompressedBytes += content.length;

                if (extractedEntries.containsKey(entryName)) {
                    throw new ShareException(
                            ShareException.Code.CORRUPT_PAYLOAD,
                            "Duplicate entry in archive: " + entryName
                    );
                }
                extractedEntries.put(entryName, content);
                zis.closeEntry();
            }
        } catch (ShareException e) {
            throw e;
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Corrupted ZIP/.vtx container: " + e.getMessage(), e);
        }

        if (extractedEntries.isEmpty()) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Archive is empty or not a valid ZIP/.vtx file");
        }

        if (extractedEntries.containsKey("manifest.json")) {
            return parseVtxEntries(context, extractedEntries, password, protectedOnly);
        } else if (protectedOnly) {
            throw new ShareException(ShareException.Code.PROTECTED_FILE_REQUIRED, "Expected an encrypted .vtx file");
        } else if (extractedEntries.containsKey("proxies.json") || extractedEntries.containsKey("version.txt")) {
            return parseLegacyZipEntries(extractedEntries);
        } else {
            throw new ShareException(
                    ShareException.Code.UNEXPECTED_ARCHIVE_ENTRY,
                    "Archive does not contain a valid Vortex manifest.json or legacy proxies.json"
            );
        }
    }

    public static void validateSafeArchiveEntryName(String name) throws ShareException {
        if (name == null || name.trim().isEmpty()) {
            throw new ShareException(ShareException.Code.PATH_TRAVERSAL_DETECTED, "Empty archive entry name");
        }
        if (name.contains("..") || name.contains("\\") || name.startsWith("/") || name.contains(":") || name.indexOf('\0') >= 0) {
            throw new ShareException(
                    ShareException.Code.PATH_TRAVERSAL_DETECTED,
                    "Unsafe path traversal detected in archive entry: " + name
            );
        }
        if (ALLOWED_ROOT_FILES.contains(name)) {
            return;
        }
        if (name.startsWith("attachments/")) {
            String sub = name.substring("attachments/".length());
            if (!sub.isEmpty() && sub.matches("[a-zA-Z0-9._-]+")) {
                return;
            }
        }
        throw new ShareException(
                ShareException.Code.UNEXPECTED_ARCHIVE_ENTRY,
                "Unexpected file in archive: " + name
        );
    }

    private static byte[] readEntryBounded(ZipInputStream zis, ZipEntry entry, long maxBytes) throws ShareException, IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[8192];
        long totalRead = 0;
        int n;
        while ((n = zis.read(buf)) != -1) {
            totalRead += n;
            if (totalRead > maxBytes) {
                throw new ShareException(
                        ShareException.Code.ZIP_BOMB_DETECTED,
                        "Archive entry '" + entry.getName() + "' exceeds maximum uncompressed size limit"
                );
            }
            long compressedSize = entry.getCompressedSize();
            if (compressedSize > 0 && totalRead > 65536 && (totalRead / compressedSize) > MAX_COMPRESSION_RATIO) {
                throw new ShareException(
                        ShareException.Code.ZIP_BOMB_DETECTED,
                        "Suspicious compression ratio detected in entry '" + entry.getName() + "'"
                );
            }
            baos.write(buf, 0, n);
        }
        return baos.toByteArray();
    }

    private static SharePayload parseVtxEntries(Context context, Map<String, byte[]> entries,
                                              String password, boolean protectedOnly) throws ShareException {
        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
        String manifestJson = new String(entries.get("manifest.json"), StandardCharsets.UTF_8);
        VtxManifest manifest;
        try {
            manifest = gson.fromJson(manifestJson, VtxManifest.class);
        } catch (Exception e) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed manifest.json", e);
        }

        if (manifest == null || !FORMAT_VORTEX_BACKUP.equals(manifest.format)) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_FORMAT, "Invalid manifest format in .vtx file");
        }
        if (manifest.schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new ShareException(
                    ShareException.Code.UNSUPPORTED_VERSION,
                    "Unsupported .vtx schemaVersion: " + manifest.schemaVersion
            );
        }
        if (manifest.files == null || manifest.files.isEmpty()) {
            throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "manifest.json is missing file digests");
        }

        // Verify SHA-256 and exact byte length for every file declared in manifest.json
        for (Map.Entry<String, FileDigestEntry> declared : manifest.files.entrySet()) {
            String fileName = declared.getKey();
            FileDigestEntry expected = declared.getValue();
            byte[] actualBytes = entries.get(fileName);
            if (actualBytes == null) {
                throw new ShareException(
                        ShareException.Code.CORRUPT_PAYLOAD,
                        "Missing file declared in manifest: " + fileName
                );
            }
            if (expected == null || expected.sha256 == null) {
                throw new ShareException(
                        ShareException.Code.SCHEMA_VALIDATION_FAILED,
                        "Missing SHA-256 digest for file: " + fileName
                );
            }
            if (actualBytes.length != expected.size) {
                throw new ShareException(
                        ShareException.Code.CHECKSUM_MISMATCH,
                        "File size mismatch for " + fileName + " (expected " + expected.size + ", got " + actualBytes.length + ")"
                );
            }
            String actualSha = ShareValidator.sha256Hex(actualBytes);
            if (!actualSha.equalsIgnoreCase(expected.sha256.trim())) {
                throw new ShareException(
                        ShareException.Code.CHECKSUM_MISMATCH,
                        "SHA-256 integrity mismatch for file: " + fileName
                );
            }
        }

        // Also reject undeclared files
        for (String presentFile : entries.keySet()) {
            if (!"manifest.json".equals(presentFile) && !manifest.files.containsKey(presentFile)) {
                throw new ShareException(
                        ShareException.Code.UNEXPECTED_ARCHIVE_ENTRY,
                        "Undeclared file in .vtx archive: " + presentFile
                );
            }
        }

        boolean encrypted = VortexCryptoEngine.ENCRYPTION_SHIELD_V5.equalsIgnoreCase(manifest.encryption)
                || VortexCryptoEngine.ENCRYPTION_SHIELD_V4.equalsIgnoreCase(manifest.encryption)
                || VortexCryptoEngine.ENCRYPTION_SHIELD_V3.equalsIgnoreCase(manifest.encryption)
                || VortexCryptoEngine.ENCRYPTION_SHIELD_V2.equalsIgnoreCase(manifest.encryption);
        if (encrypted != entries.containsKey("envelope.json")
                || (encrypted && (entries.size() != 2 || manifest.files.size() != 1))) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Inconsistent .vtx protection");
        }
        if (protectedOnly && !encrypted) {
            throw new ShareException(ShareException.Code.PROTECTED_FILE_REQUIRED, "Expected an encrypted .vtx file");
        }
        if (encrypted) {
            byte[] rawEnvBytes = entries.get("envelope.json");
            if (rawEnvBytes == null) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Missing envelope.json in encrypted .vtx archive");
            }
            byte[] envBytes = VortexNativeBridge.uncloakStealthEnvelopeBytes(rawEnvBytes);
            if (envBytes == null) {
                throw new ShareException(ShareException.Code.CHECKSUM_MISMATCH, "Stealth envelope integrity verification failed");
            }
            String envJson = new String(envBytes, StandardCharsets.UTF_8);
            VortexCryptoEngine.EncryptedEnvelope env = VortexCryptoEngine.envelopeFromJson(envJson);
            if (!manifest.encryption.equalsIgnoreCase(env.cipherSuite)) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Inconsistent .vtx encryption scheme");
            }
            byte[] decryptedCompressed = null;
            byte[] plainUtf8 = null;
            try {
                decryptedCompressed = VortexCryptoEngine.decrypt(context, env, password);
                plainUtf8 = VortexLinkCodec.inflateBounded(decryptedCompressed, (int) MAX_TOTAL_UNCOMPRESSED_BYTES);
                SharePayload decryptedPayload;
                try (VortexNativeBridge.WipeableUtf8Reader reader = new VortexNativeBridge.WipeableUtf8Reader(plainUtf8)) {
                    decryptedPayload = gson.fromJson(reader, SharePayload.class);
                } catch (Exception e) {
                    throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed decrypted SharePayload in .vtx", e);
                }
                if (decryptedPayload != null) {
                    decryptedPayload.lockedReadOnly = env.lockedReadOnly || decryptedPayload.lockedReadOnly;
                    if (env.expiresAtMillis > 0L) {
                        decryptedPayload.expiresAtMillis = decryptedPayload.expiresAtMillis > 0L
                                ? Math.min(env.expiresAtMillis, decryptedPayload.expiresAtMillis)
                                : env.expiresAtMillis;
                    }
                    SecureTimeKeeper.observeAuthenticatedTimestamp(context, decryptedPayload.createdAt);
                }
                ShareValidator.validatePayload(decryptedPayload);
                return decryptedPayload;
            } finally {
                VortexCryptoEngine.zeroize(decryptedCompressed);
                VortexCryptoEngine.zeroize(plainUtf8);
            }
        } else if (manifest.encryption != null
                && !manifest.encryption.isEmpty()
                && !VortexCryptoEngine.ENCRYPTION_NONE.equalsIgnoreCase(manifest.encryption)) {
            throw new ShareException(ShareException.Code.UNSUPPORTED_VERSION, "Unsupported .vtx encryption scheme");
        }
        if (manifest.lockedReadOnly || manifest.requiresPassword || manifest.expiresAtMillis != 0L) {
            throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Protection requires an encrypted .vtx file");
        }

        SharePayload payload = new SharePayload();
        payload.format = FORMAT_VORTEX_BACKUP;
        payload.schemaVersion = manifest.schemaVersion;
        payload.kind = manifest.kind != null ? manifest.kind : SharePayload.KIND_BACKUP;
        payload.createdAt = manifest.createdAt;
        payload.appVersion = manifest.appVersion;
        payload.includesCredentials = manifest.includesCredentials;

        if (entries.containsKey("profiles.json")) {
            String profilesJson = new String(entries.get("profiles.json"), StandardCharsets.UTF_8);
            try {
                List<SharePayload.ProfileEntry> parsedProfiles = gson.fromJson(
                        profilesJson,
                        new TypeToken<List<SharePayload.ProfileEntry>>() {}.getType()
                );
                if (parsedProfiles != null) {
                    payload.profiles = parsedProfiles;
                }
            } catch (Exception e) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed profiles.json", e);
            }
        }

        // Restore any OpenVPN attachments into outboundConfig.settings.ovpnConfig if needed
        for (SharePayload.ProfileEntry profile : payload.profiles) {
            if (profile.attachments != null && profile.attachments.containsKey("ovpnConfig")) {
                String attPath = profile.attachments.get("ovpnConfig");
                byte[] attBytes = entries.get(attPath);
                if (attBytes != null && profile.outboundConfig != null) {
                    if (!profile.outboundConfig.has("settings") || !profile.outboundConfig.get("settings").isJsonObject()) {
                        profile.outboundConfig.add("settings", new JsonObject());
                    }
                    JsonObject settings = profile.outboundConfig.getAsJsonObject("settings");
                    if (!settings.has("ovpnConfig") || settings.get("ovpnConfig").isJsonNull()
                            || settings.get("ovpnConfig").getAsString().isEmpty()) {
                        String ovpnText = new String(attBytes, StandardCharsets.UTF_8);
                        settings.addProperty("ovpnConfig", SharePayload.sanitizeOvpnExternalPaths(ovpnText, true));
                    }
                }
            }
        }

        if (entries.containsKey("subscriptions.json")) {
            String subsJson = new String(entries.get("subscriptions.json"), StandardCharsets.UTF_8);
            try {
                List<SharePayload.SubscriptionEntry> subs = gson.fromJson(
                        subsJson,
                        new TypeToken<List<SharePayload.SubscriptionEntry>>() {}.getType()
                );
                if (subs != null) {
                    payload.subscriptions = subs;
                }
            } catch (Exception e) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed subscriptions.json", e);
            }
        }

        if (entries.containsKey("rules.json")) {
            payload.rulesJson = new String(entries.get("rules.json"), StandardCharsets.UTF_8);
        }

        if (entries.containsKey("dns.json")) {
            payload.dnsJson = new String(entries.get("dns.json"), StandardCharsets.UTF_8);
        }

        payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        ShareValidator.validatePayload(payload);
        return payload;
    }

    /**
     * Parses legacy Vortex/XiVPN ".zip" backups (version.txt, proxies.json, subscriptions.json, rules.json, dns.json)
     * with full validation before touching user state.
     */
    private static SharePayload parseLegacyZipEntries(Map<String, byte[]> entries) throws ShareException {
        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().create();
        int versionCode = -1;
        if (entries.containsKey("version.txt")) {
            try {
                versionCode = Integer.parseInt(new String(entries.get("version.txt"), StandardCharsets.UTF_8).trim());
            } catch (NumberFormatException e) {
                throw new ShareException(ShareException.Code.CORRUPT_PAYLOAD, "Malformed version.txt in legacy backup", e);
            }
        }

        SharePayload payload = new SharePayload();
        payload.format = FORMAT_VORTEX_BACKUP;
        payload.schemaVersion = CURRENT_SCHEMA_VERSION;
        payload.kind = SharePayload.KIND_BACKUP;
        payload.includesCredentials = true;

        if (entries.containsKey("proxies.json")) {
            String proxiesJson = new String(entries.get("proxies.json"), StandardCharsets.UTF_8);
            try {
                List<Proxy> proxies;
                if (versionCode > 0 && versionCode < 390) {
                    JsonArray jsonArray = JsonParser.parseString(proxiesJson).getAsJsonArray();
                    proxies = new ArrayList<>(jsonArray.size());
                    for (JsonElement jsonElement : jsonArray) {
                        JsonObject jsonObject = jsonElement.getAsJsonObject();
                        Proxy p = new Proxy();
                        p.subscription = jsonObject.get("b").getAsString();
                        p.protocol = jsonObject.get("c").getAsString();
                        p.label = jsonObject.get("d").getAsString();
                        p.config = jsonObject.get("e").getAsString();
                        proxies.add(p);
                    }
                } else {
                    proxies = gson.fromJson(proxiesJson, new TypeToken<List<Proxy>>() {}.getType());
                }
                if (proxies != null) {
                    for (Proxy p : proxies) {
                        if (p == null || SharePayload.isInternalOutbound(p)) continue;
                        payload.profiles.add(SharePayload.profileToEntry(p, true));
                    }
                }
            } catch (Exception e) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed proxies.json in legacy backup", e);
            }
        }

        if (entries.containsKey("subscriptions.json")) {
            String subsJson = new String(entries.get("subscriptions.json"), StandardCharsets.UTF_8);
            try {
                List<Subscription> subs;
                if (versionCode > 0 && versionCode < 390) {
                    JsonArray jsonArray = JsonParser.parseString(subsJson).getAsJsonArray();
                    subs = new ArrayList<>(jsonArray.size());
                    for (JsonElement jsonElement : jsonArray) {
                        JsonObject jsonObject = jsonElement.getAsJsonObject();
                        Subscription s = new Subscription();
                        s.label = jsonObject.get("b").getAsString();
                        s.url = jsonObject.get("c").getAsString();
                        subs.add(s);
                    }
                } else {
                    subs = gson.fromJson(subsJson, new TypeToken<List<Subscription>>() {}.getType());
                }
                if (subs != null) {
                    for (Subscription s : subs) {
                        if (s != null) {
                            payload.subscriptions.add(SharePayload.SubscriptionEntry.fromSubscription(s));
                        }
                    }
                }
            } catch (Exception e) {
                throw new ShareException(ShareException.Code.SCHEMA_VALIDATION_FAILED, "Malformed subscriptions.json in legacy backup", e);
            }
        }

        if (entries.containsKey("rules.json")) {
            payload.rulesJson = new String(entries.get("rules.json"), StandardCharsets.UTF_8);
        }
        if (entries.containsKey("dns.json")) {
            payload.dnsJson = new String(entries.get("dns.json"), StandardCharsets.UTF_8);
        }

        payload.checksumSha256 = ShareValidator.computeProfilesChecksum(payload.profiles);
        ShareValidator.validatePayload(payload);
        return payload;
    }
}
