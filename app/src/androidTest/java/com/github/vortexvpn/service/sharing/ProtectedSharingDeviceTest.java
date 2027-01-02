package com.github.vortexvpn.service.sharing;

import static org.junit.Assert.*;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.net.Uri;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.Base64;

import androidx.core.content.FileProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.ui.ProtectedShareProvider;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;

/** Uses Android's real package manager, APK verifier, keystore and crypto providers. */
@RunWith(AndroidJUnit4.class)
public class ProtectedSharingDeviceTest {
    private static final String PASSWORD = "اختبار مستقل 44 ☁";
    private static final String PROFILE = "trojan://synthetic-only@demo.example.invalid:443?security=tls#sample";
    private final Context app = InstrumentationRegistry.getInstrumentation().getTargetContext();

    private static Proxy sample() throws Exception {
        return ShareLinkRegistry.parse(PROFILE);
    }

    private static VortexCryptoEngine.SecurityPolicy encrypted() {
        VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
        policy.encrypt = true;
        return policy;
    }

    private static ImportPreview open(Context context, byte[] archive, String password) throws Exception {
        return ShareEngine.inspectArchiveStream(context, new ByteArrayInputStream(archive), password,
                Collections.emptyList());
    }

    @Test
    public void installedPublisherAndBaseApkAgree() throws Exception {
        byte[] current = app.getPackageManager()
                .getPackageInfo(app.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo.getApkContentsSigners()[0].toByteArray();
        byte[] expected = MessageDigest.getInstance("SHA-256").digest(current);
        assertArrayEquals(expected, ProtectedBuild.signerDigest(app));
        assertArrayEquals(expected, ProtectedBuild.signerDigest(null));
    }

    @Test
    public void unverifiedContextOnlyDisablesProtectedSharing() throws Exception {
        Context unknown = new ContextWrapper(app) {
            @Override public String getPackageName() { return "example.unverified"; }
            @Override public Context getApplicationContext() { return this; }
        };
        Proxy profile = sample();
        byte[] archive = ShareEngine.exportVtxBytes(app, Collections.singletonList(profile), true, encrypted());
        String link = ShareEngine.exportSmartLink(app, profile, true, encrypted()).link;
        ShareException denied = assertThrows(ShareException.class, () -> ProtectedBuild.requireTrusted(unknown));
        assertEquals(ShareException.Code.PROTECTED_BUILD_UNAVAILABLE, denied.getCode());
        assertEquals(ShareException.Code.PROTECTED_BUILD_UNAVAILABLE,
                assertThrows(ShareException.class, () -> open(unknown, archive, null)).getCode());
        assertThrows(ShareException.class, () -> ShareEngine.inspectText(unknown, link, null, Collections.emptyList()));
        assertThrows(ShareException.class, () -> ShareEngine.exportSmartLink(unknown, profile, true, encrypted()));
        assertThrows(ShareException.class, () -> ShareEngine.exportVtxBytes(unknown,
                Collections.singletonList(profile), true, encrypted()));
        assertThrows(ShareException.class, () -> LockedProfileVault.sealConfigForAtRestStorage(
                unknown, profile.protocol, profile.config, 0));
        String sealed = LockedProfileVault.sealConfigForAtRestStorage(app, profile.protocol, profile.config, 0);
        assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class,
                () -> LockedProfileVault.unsealToWipeableBytes(unknown, sealed));
        BackupManager.BackupOptions options = new BackupManager.BackupOptions();
        options.includeSubscriptions = options.includeRules = options.includeDns = false;
        options.securityPolicy.encrypt = true;
        ByteArrayOutputStream destination = new ByteArrayOutputStream();
        assertThrows(ShareException.class, () -> BackupManager.writeVtxBackupToStream(unknown,
                Collections.singletonList(profile), options, destination));
        assertEquals(0, destination.size());

        byte[] plain = ShareEngine.exportVtxBytes(unknown, Collections.singletonList(profile), true, null);
        assertEquals(1, open(unknown, plain, null).getTotalProfileCount());
        String ordinary = ShareEngine.exportSmartLink(unknown, profile, true, null).link;
        assertEquals(1, ShareEngine.inspectText(unknown, ordinary, null, Collections.emptyList()).getTotalProfileCount());
        assertEquals(1, open(app, archive, null).getTotalProfileCount());
    }

    @Test
    public void passwordBackupAuthenticatesBeforeRestoring() throws Exception {
        Proxy profile = sample();
        profile.note = "تعليمات الملف";
        BackupManager.BackupOptions options = new BackupManager.BackupOptions();
        options.includeSubscriptions = options.includeRules = options.includeDns = false;
        options.securityPolicy.password = PASSWORD;
        options.securityPolicy.encrypt = true;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        BackupManager.writeVtxBackupToStream(app, Collections.singletonList(profile), options, output);
        byte[] file = output.toByteArray();
        assertThrows(ShareException.class, () -> open(app, file, null));
        assertThrows(ShareException.class, () -> open(app, file, PASSWORD + "x"));
        Proxy restored = open(app, file, PASSWORD).items.get(0).incomingProxy;
        assertEquals(profile.note, restored.note);
        assertTrue(ShareValidator.areProxiesEquivalent(profile, restored));
    }

    @Test
    public void lockedLinkUsesAndroidKeyStoreAndKeepsInstructionsPublic() throws Exception {
        Proxy profile = sample();
        profile.note = "<b>للقراءة فقط</b>";
        VortexCryptoEngine.SecurityPolicy policy = encrypted();
        policy.lockConfigReadOnly = true;
        String link = ShareEngine.exportSmartLink(app, profile, true, policy).link;
        Proxy locked = ShareEngine.inspectText(app, link, null, Collections.emptyList()).items.get(0).incomingProxy;
        assertTrue(LockedProfileVault.isLockedConfig(locked.config));
        assertEquals(profile.note, locked.note);
        assertTrue(locked.config.contains("vortexKeystore"));
        assertFalse(locked.config.contains("synthetic-only"));
        assertThrows(ShareException.class, () -> ShareEngine.exportSmartLink(app, locked, true, null));
        byte[] data = LockedProfileVault.unsealToWipeableBytes(app, locked.config);
        try {
            assertNotNull(data);
            assertTrue(new String(data, StandardCharsets.UTF_8).contains("synthetic-only"));
        } finally {
            if (data != null) Arrays.fill(data, (byte) 0);
        }
    }

    @Test
    public void oversizedProtectedShareUsesOneReadOnlyAttachment() throws Exception {
        byte[] fixture = new byte[4600];
        new java.util.Random(212L).nextBytes(fixture);
        Proxy p = new Proxy();
        p.label = "Synthetic attachment";
        p.protocol = "openvpn";
        p.config = "{\"protocol\":\"openvpn\",\"settings\":{\"ovpnConfig\":\"client\\ndev tun\\n"
                + "<ca>\\n" + Base64.encodeToString(fixture, Base64.NO_WRAP) + "\\n</ca>\\n\"}}";
        Intent send;
        try (var policy = encrypted()) {
            policy.lockConfigReadOnly = true;
            var link = ShareEngine.exportSmartLink(app, p, true, policy);
            assertFalse(link.fitsInPracticalUrl);
            assertTrue(link.link.startsWith(VortexLinkCodec.V2_ENCRYPTED_PREFIX));
            assertTrue(ShareEngine.parseAnyText(app, link.link, null).lockedReadOnly);
            send = ProtectedShareProvider.prepare(app, p, true, policy);
        }
        Uri uri = send.getParcelableExtra(Intent.EXTRA_STREAM);
        assertNotNull(uri);
        assertEquals("content", uri.getScheme());
        assertEquals(app.getPackageName() + ".protectedshare", uri.getAuthority());
        assertEquals(1, send.getClipData().getItemCount());
        assertEquals(uri, send.getClipData().getItemAt(0).getUri());
        assertFalse(send.hasExtra(Intent.EXTRA_TEXT));
        assertEquals(Intent.FLAG_GRANT_READ_URI_PERMISSION, send.getFlags());
        assertFalse(app.getPackageManager().resolveContentProvider(uri.getAuthority(), 0).exported);
        assertThrows(IllegalArgumentException.class, () -> FileProvider.getUriForFile(app,
                uri.getAuthority(), new File(app.getCacheDir(), "outside.vtx")));
        assertThrows(FileNotFoundException.class, () -> app.getContentResolver().openFileDescriptor(uri, "rw"));
        try (var input = app.getContentResolver().openInputStream(uri)) {
            assertNotNull(input);
            var preview = ShareEngine.inspectArchiveStream(app, input, null, Collections.emptyList());
            assertEquals(1, preview.getTotalProfileCount());
            assertTrue(preview.lockedReadOnly);
            assertTrue(LockedProfileVault.isLockedConfig(preview.items.get(0).incomingProxy.config));
        }
    }

    /** The CI runner passes only a synthetic encrypted fixture between independent installations. */
    @Test
    public void portableArchiveMatchesItsPublisherAfterReinstall() throws Exception {
        Bundle args = InstrumentationRegistry.getArguments();
        String mode = args.getString("vortexFixtureMode", "local");
        byte[] file = ShareEngine.exportVtxBytes(app, Collections.singletonList(sample()), true, encrypted());
        assertEquals(1, open(app, file, null).getTotalProfileCount());
        if ("local".equals(mode)) return;
        if ("create".equals(mode)) {
            Proxy profile = sample();
            String sealed = LockedProfileVault.sealConfigForAtRestStorage(app, profile.protocol, profile.config, 0);
            Bundle result = new Bundle();
            result.putString("vortexRecord", Base64.encodeToString(sealed.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
            result.putString("vortexArchive", Base64.encodeToString(file, Base64.NO_WRAP));
            InstrumentationRegistry.getInstrumentation().sendStatus(2, result);
            return;
        }
        byte[] previous = Base64.decode(args.getString("vortexArchive"), Base64.NO_WRAP);
        String record = new String(Base64.decode(args.getString("vortexRecord"), Base64.NO_WRAP), StandardCharsets.UTF_8);
        assertTrue(LockedProfileVault.isLockedConfig(record));
        assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class,
                () -> LockedProfileVault.unsealToWipeableBytes(app, record));
        if ("same".equals(mode)) {
            assertTrue(ShareValidator.areProxiesEquivalent(sample(), open(app, previous, null).items.get(0).incomingProxy));
        } else {
            assertTrue("publisher".equals(mode) || "material".equals(mode));
            assertThrows(ShareException.class, () -> open(app, previous, null));
        }
    }
}
