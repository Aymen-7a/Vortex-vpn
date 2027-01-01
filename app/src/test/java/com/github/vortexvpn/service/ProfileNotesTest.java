package com.github.vortexvpn.service;

import android.app.Application;
import android.content.Context;

import androidx.room.Room;
import androidx.test.core.app.ApplicationProvider;

import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.service.sharing.BackupManager;
import com.github.vortexvpn.service.sharing.ImportManager;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.ShareValidator;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.VortexFileCodec;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class,
        shadows = { com.github.vortexvpn.service.sharing.ShadowDeviceVaultKey.class,
                com.github.vortexvpn.service.sharing.ShadowInstalledSigner.class },
        instrumentedPackages = "com.github.vortexvpn.service.sharing.identity")
public class ProfileNotesTest {
    private static final String HTML = "<b>تعليمات</b><br><font color='#008577'>مرحبا 🌎</font>";

    private static Proxy sample(String label) throws Exception {
        return ShareLinkRegistry.parse("trojan://synthetic@demo.example.invalid:443?security=tls#" + label);
    }

    @Test public void notesForceLosslessLinksAndSurviveConflictResolutionOutsideConfig() throws Exception {
        Proxy original = sample("office");
        Proxy previous = sample("office");
        original.note = HTML;
        ShareEngine.SmartShareLinkResult link = ShareEngine.exportSmartLink(original, true);
        assertFalse(link.isStandardProtocolUri);
        ImportPreview preview = ShareEngine.inspectText(link.link, Collections.singletonList(previous));
        assertEquals(1, preview.modifiedConflictCount);
        Proxy restored = ImportManager.applyToMemoryList(preview,
                ImportPreview.ConflictResolutionPolicy.REPLACE_DUPLICATES,
                Collections.singletonList(previous)).finalProxies.get(0);
        assertEquals(HTML, restored.note);
        assertFalse(restored.config.contains("تعليمات"));
        assertTrue(ShareValidator.areProxiesEquivalent(original, restored));
    }

    @Test public void sealedProfilesRetainPublicInstructionsButCannotBeExportedAgain() throws Exception {
        Proxy p = sample("locked");
        p.note = HTML;
        VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
        policy.lockConfigReadOnly = true;
        String link = ShareEngine.exportSmartLink(null, p, true, policy).link;
        Proxy imported = ShareLinkRegistry.parse(link);
        assertTrue(LockedProfileVault.isLockedConfig(imported.config));
        assertEquals(HTML, imported.note);
        assertFalse(imported.config.contains("synthetic"));
        assertThrows(ShareException.class, () -> ShareEngine.exportSmartLink(imported, true));
    }

    @Test public void selectedBackupKeepsPerProfileNotesAndExcludesGlobalSettings() throws Exception {
        Proxy one = sample("one");
        Proxy two = sample("two");
        one.note = HTML;
        two.note = "Second";
        BackupManager.BackupOptions options = new BackupManager.BackupOptions();
        options.includeRules = options.includeDns = options.includeSubscriptions = false;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        BackupManager.writeVtxBackupToStream(null, Arrays.asList(one, two), options, bytes);
        SharePayload payload = VortexFileCodec.decodeFromBytes(bytes.toByteArray());
        assertEquals(2, payload.profiles.size());
        assertEquals(HTML, payload.toProxies().get(0).note);
        assertEquals("Second", payload.toProxies().get(1).note);
        assertNull(payload.rulesJson);
        assertNull(payload.dnsJson);
        assertTrue(payload.subscriptions.isEmpty());
        assertNull(SharePayload.fromSingleProxy(one, false).profiles.get(0).note);

        // Manifest + profiles.json + one attachment per OpenVPN profile exceeds the reader limit.
        Proxy attached = sample("attached");
        attached.protocol = "openvpn";
        attached.config = "{\"protocol\":\"openvpn\",\"settings\":{\"ovpnConfig\":\"client\"}}";
        ByteArrayOutputStream rejected = new ByteArrayOutputStream();
        assertEquals(ShareException.Code.SIZE_LIMIT_EXCEEDED, assertThrows(ShareException.class,
                () -> BackupManager.writeVtxBackupToStream(null,
                        Collections.nCopies(VortexFileCodec.MAX_ARCHIVE_ENTRIES, attached), options, rejected)).getCode());
        assertEquals(0, rejected.size());
    }

    @Test public void noteLengthBoundAndIntegrityAreCheckedOnImport() throws Exception {
        Proxy profile = sample("limit");
        profile.note = "A".repeat(Proxy.MAX_NOTE_LENGTH);
        SharePayload payload = SharePayload.fromSingleProxy(profile, true);
        ShareValidator.validatePayload(payload);
        payload.profiles.get(0).note = "edited";
        assertEquals(ShareException.Code.CHECKSUM_MISMATCH,
                assertThrows(ShareException.class, () -> ShareValidator.validatePayload(payload)).getCode());
        payload.profiles.get(0).note = profile.note + "B";
        assertEquals(ShareException.Code.SIZE_LIMIT_EXCEEDED,
                assertThrows(ShareException.class, () -> ShareValidator.validatePayload(payload)).getCode());
    }

    @Test public void subscriptionRefreshPreservesOnlyMatchingAnnotationsAndRollsBackOnFailure() {
        Context context = ApplicationProvider.getApplicationContext();
        AppDatabase previous = AppDatabase.getInstance();
        AppDatabase db = Room.inMemoryDatabaseBuilder(context, AppDatabase.class).allowMainThreadQueries().build();
        AppDatabase.setInstance(db);
        try {
            Subscription owner = new Subscription();
            owner.label = "sub";
            owner.type = "xray-json";
            owner.url = "https://example.invalid";
            db.subscriptionDao().insert(owner);
            Subscription saved = db.subscriptionDao().findByLabel("sub");
            String body = "[{\"remarks\":\"one\"},{\"remarks\":\"other\"}]";
            SubscriptionWork.refreshProfiles(saved, body);
            db.proxyDao().updateConfigAndNote("one", "sub", "{}", HTML);
            SubscriptionWork.refreshProfiles(saved, body);
            assertEquals(HTML, db.proxyDao().find("one", "sub").note);
            assertNull(db.proxyDao().find("other", "sub").note);
            assertThrows(RuntimeException.class, () -> SubscriptionWork.refreshProfiles(saved, "invalid"));
            assertEquals(HTML, db.proxyDao().find("one", "sub").note);
        } finally {
            AppDatabase.setInstance(previous);
            db.close();
        }
    }
}
