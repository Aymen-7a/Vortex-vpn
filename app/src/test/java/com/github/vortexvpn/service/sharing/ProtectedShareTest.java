package com.github.vortexvpn.service.sharing;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.*;

import android.app.Application;
import android.util.Base64;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class,
        shadows = { com.github.vortexvpn.service.sharing.ShadowDeviceVaultKey.class,
                com.github.vortexvpn.service.sharing.ShadowInstalledSigner.class },
        instrumentedPackages = "com.github.vortexvpn.service.sharing.identity")
public class ProtectedShareTest {
    private static Proxy sample() {
        Proxy p = new Proxy();
        p.label = "My private profile";
        p.protocol = "ssh";
        p.subscription = "none";
        p.config = "{\"protocol\":\"ssh\",\"settings\":{\"address\":\"demo.invalid\"}}";
        p.note = "إعداد تجريبي";
        return p;
    }

    private static Map<String, byte[]> unzip(byte[] data) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(data))) {
            for (ZipEntry e; (e = in.getNextEntry()) != null;) {
                entries.put(e.getName(), in.readAllBytes());
            }
        }
        return entries;
    }

    private static byte[] zip(Map<String, byte[]> entries) throws Exception {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        try (ZipOutputStream out = new ZipOutputStream(data)) {
            for (var entry : entries.entrySet()) {
                out.putNextEntry(new ZipEntry(entry.getKey()));
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
        return data.toByteArray();
    }

    @Test public void newProtectedSharesUseCompactSeparateFormatsWithoutChangingThePolicy() throws Exception {
        var policy = new SecurityPolicy();
        policy.lockConfigReadOnly = true;
        var link = ShareEngine.exportSmartLink(null, sample(), true, policy);
        byte[] file = ShareEngine.exportVtxBytes(null, List.of(sample()), true, policy);
        Map<String, byte[]> entries = unzip(file);
        assertEquals(Set.of("manifest.json", "envelope.bin"), entries.keySet());
        assertTrue(new String(entries.get("manifest.json"), UTF_8).contains("vortex-shield-v6"));
        for (byte[] bytes : entries.values()) {
            assertFalse(new String(bytes, UTF_8).contains(sample().label));
            assertFalse(new String(bytes, UTF_8).contains("demo.invalid"));
        }
        assertEquals(VortexCryptoEngine.CONTEXT_DEFAULT, policy.domainContext);
        assertTrue(link.fitsInQrCode);
        assertEquals(sample().note, ShareEngine.parseAnyText(link.link).profiles.get(0).note);
        assertTrue(VortexFileCodec.decodeFromBytes(file).lockedReadOnly);
        String wrapped = VortexLinkCodec.V1_ENCRYPTED_PREFIX + Base64.encodeToString(
                entries.get("envelope.bin"), Base64.NO_PADDING | Base64.NO_WRAP | Base64.URL_SAFE);
        assertThrows(ShareException.class, () -> VortexLinkCodec.decode(wrapped));
    }

    @Test public void differentExportsAreIndependentAndHaveAFixedPasswordCost() throws Exception {
        byte[] data = sample().config.getBytes(UTF_8);
        var policy = new SecurityPolicy();
        policy.password = "  تجريبي 🌏  ";
        var a = VortexCryptoEngine.encrypt(null, data, policy);
        var b = VortexCryptoEngine.encrypt(null, data, policy);
        assertEquals(6, a.version);
        assertEquals(600_000, a.kdfIterations);
        assertFalse(Arrays.equals(a.salt, b.salt));
        assertFalse(Arrays.equals(a.nonce, b.nonce));
        assertFalse(Arrays.equals(a.ciphertext, b.ciphertext));
        assertArrayEquals(data, VortexCryptoEngine.decrypt(null, a, policy.password));
        assertEquals(ShareException.Code.INVALID_PASSWORD, assertThrows(ShareException.class, () ->
                VortexCryptoEngine.decrypt(null, a, policy.password.trim())).getCode());
        a.kdfIterations = Integer.MAX_VALUE;
        assertEquals(ShareException.Code.SCHEMA_VALIDATION_FAILED, assertThrows(ShareException.class, () ->
                VortexCryptoEngine.decrypt(null, a, policy.password)).getCode());
    }

    @Test public void backupPasswordProtectsTheFileWithoutLockingTheOwnersRestoredProfiles() throws Exception {
        var options = new BackupManager.BackupOptions();
        options.includeSubscriptions = options.includeDns = options.includeRules = false;
        options.securityPolicy.password = "اختر عبارة مرور طويلة";
        var out = new ByteArrayOutputStream();
        BackupManager.writeVtxBackupToStream(null, List.of(sample()), options, out);
        byte[] bytes = out.toByteArray();
        assertEquals(ShareException.Code.PASSWORD_REQUIRED, assertThrows(ShareException.class,
                () -> VortexFileCodec.decodeFromBytes(bytes)).getCode());
        var preview = ShareEngine.inspectArchiveStream(null, new ByteArrayInputStream(bytes),
                options.securityPolicy.password, List.of());
        assertFalse(preview.lockedReadOnly);
        assertEquals(1, preview.getTotalProfileCount());
        assertTrue(ShareValidator.areProxiesEquivalent(sample(), preview.items.get(0).incomingProxy));
    }

    @Test public void refuseMixedOrdinaryAndEncryptedArchivesBeforePreview() throws Exception {
        byte[] plain = ShareEngine.exportVtxBytes(List.of(sample()), true);
        var entries = unzip(plain);
        entries.put("envelope.json", new byte[]{1, 2, 3});
        var manifest = new com.google.gson.Gson().fromJson(new String(entries.get("manifest.json"), UTF_8),
                VortexFileCodec.VtxManifest.class);
        manifest.files.put("envelope.json", new VortexFileCodec.FileDigestEntry(
                3, ShareValidator.sha256Hex(entries.get("envelope.json"))));
        entries.put("manifest.json", new com.google.gson.Gson().toJson(manifest).getBytes(UTF_8));
        byte[] mixed = zip(entries);
        assertThrows(ShareException.class, () -> VortexFileCodec.decodeFromBytes(mixed));
        assertEquals(1, VortexFileCodec.decodeFromBytes(plain).profiles.size());
    }

    @Test public void refuseUnknownEncryptionVersionsInsteadOfChangingTheFormat() {
        var policy = new SecurityPolicy();
        policy.envelopeVersion = 99;
        policy.encrypt = true;
        assertThrows(ShareException.class, () -> ShareEngine.exportSmartLink(null, sample(), true, policy));
    }

    @Test public void closingExportWipesItsPasswordAndNeverExportsAnOrdinaryCopy() throws Exception {
        var policy = new SecurityPolicy();
        char[] chars = "اختبار موقت 🌍".toCharArray();
        policy.takePassword(chars);
        String url = ShareEngine.exportSmartLink(null, sample(), true, policy).link;
        assertTrue(url.startsWith(VortexLinkCodec.V2_ENCRYPTED_PREFIX));
        assertEquals(sample().note, VortexLinkCodec.decodeWithPassword(null, url, chars).profiles.get(0).note);
        policy.close();
        assertArrayEquals(new char[chars.length], chars);
        assertThrows(ShareException.class, () -> ShareEngine.exportSmartLink(null, sample(), true, policy));
        var options = new BackupManager.BackupOptions();
        options.securityPolicy = policy;
        var out = new ByteArrayOutputStream();
        assertThrows(ShareException.class, () -> BackupManager.writeVtxBackupToStream(
                null, List.of(sample()), options, out));
        assertEquals(0, out.size());
    }

    @Test public void eachVaultRecordNeedsItsOriginalDeviceKey() throws Exception {
        String config = sample().config;
        String first = LockedProfileVault.sealConfigForAtRestStorage(null, "ssh", config, 0);
        String second = LockedProfileVault.sealConfigForAtRestStorage(null, "ssh", config, 0);
        assertNotEquals(first, second);
        assertFalse(first.contains("demo.invalid"));
        assertArrayEquals(config.getBytes(UTF_8), LockedProfileVault.unsealToWipeableBytes(null, first));
        ShadowDeviceVaultKey.reset();
        assertFalse(assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class, () ->
                LockedProfileVault.unsealToWipeableBytes(null, first)).expired);
        assertThrows(java.security.GeneralSecurityException.class, () -> DeviceVaultKey.load(false));
        String current = LockedProfileVault.sealConfigForAtRestStorage(null, "ssh", config, 0);
        assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class, () ->
                LockedProfileVault.unsealToWipeableBytes(null, second));
        assertArrayEquals(config.getBytes(UTF_8), LockedProfileVault.unsealToWipeableBytes(null, current));
    }

    @Test public void cannotReissueALockedShareOrCommitAnExpiredPreview() throws Exception {
        var policy = new SecurityPolicy();
        policy.lockConfigReadOnly = true;
        var link = ShareEngine.exportSmartLink(null, sample(), true, policy);
        var decoded = ShareEngine.parseAnyText(link.link);
        assertThrows(ShareException.class, () -> VortexFileCodec.encodeToBytes(decoded));
        assertThrows(ShareException.class, () -> VortexLinkCodec.encode(decoded));
        var expired = new ImportPreview(ShareFormatDetector.FormatType.VORTEX_URL, 1, SharePayload.KIND_PROFILE,
                true, true, 1L, List.of(), List.of(), null, null);
        assertEquals(ShareException.Code.PROFILE_EXPIRED, assertThrows(ShareException.class, () ->
                ImportManager.commitPreviewToDatabase(null, expired,
                        ImportPreview.ConflictResolutionPolicy.ADD_AND_RENAME_CONFLICTS, false)).getCode());
    }

    @Test public void earlierProtectedFormatsAreRecognizedButNeverOpenedAsPlainData() {
        var old = VortexLinkCodec.V1_ENCRYPTED_PREFIX + Base64.encodeToString(
                "previous format".getBytes(UTF_8), Base64.NO_PADDING | Base64.NO_WRAP | Base64.URL_SAFE);
        assertEquals(ShareException.Code.PROTECTED_FORMAT_UNSUPPORTED,
                assertThrows(ShareException.class, () -> ShareEngine.parseAnyText(old)).getCode());
        String legacy = "{\"vortexLocked\":true,\"vortexSealed\":\"legacy\"}";
        assertTrue(LockedProfileVault.isLockedConfig(legacy));
        assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class, () ->
                LockedProfileVault.unsealToWipeableBytes(null, legacy));
    }

    @Test public void missingDeviceIdentityIsNeverSharedAndDoesNotBlockUnboundShares() throws Exception {
        var app = org.robolectric.RuntimeEnvironment.getApplication();
        var resolver = app.getContentResolver();
        String id = android.provider.Settings.Secure.ANDROID_ID;
        android.provider.Settings.Secure.putString(resolver, id, "a12bc34de56ff789");
        String recipient = VortexCryptoEngine.getDeviceHwid(app);
        assertTrue(VortexCryptoEngine.validDeviceId(recipient));
        var request = new SecurityPolicy();
        request.lockConfigReadOnly = true;
        request.targetHwid = recipient.toLowerCase(java.util.Locale.ROOT);
        String bound = ShareEngine.exportSmartLink(app, sample(), true, request).link;
        assertTrue(ShareEngine.parseAnyText(app, bound, null).lockedReadOnly);
        request.targetHwid = "VTX-INCOMPLETE";
        assertThrows(ShareException.class, () -> ShareEngine.exportVtxBytes(app, List.of(sample()), true, request));
        android.provider.Settings.Secure.putString(resolver, id, null);
        assertEquals("", VortexCryptoEngine.getDeviceHwid(app));
        assertEquals(ShareException.Code.HWID_MISMATCH, assertThrows(ShareException.class,
                () -> ShareEngine.parseAnyText(app, bound, null)).getCode());
        request.targetHwid = "";
        String unbound = ShareEngine.exportSmartLink(app, sample(), true, request).link;
        assertTrue(ShareEngine.parseAnyText(app, unbound, null).lockedReadOnly);
    }
}
