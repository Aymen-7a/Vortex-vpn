package com.github.vortexvpn.ui;

import static org.junit.Assert.*;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.view.ContextThemeWrapper;
import androidx.core.content.FileProvider;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShadowDeviceVaultKey;
import com.github.vortexvpn.service.sharing.ShadowInstalledSigner;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareValidator;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy;
import com.github.vortexvpn.service.sharing.VortexFileCodec;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;
import org.robolectric.shadows.ShadowLooper;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.Base64;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class,
        shadows = {ShadowDeviceVaultKey.class, ShadowInstalledSigner.class},
        instrumentedPackages = "com.github.vortexvpn.service.sharing.identity")
public class ProtectedShareFileTest {
    private final Context app = RuntimeEnvironment.getApplication();
    private final String authority = app.getPackageName() + ".protectedshare";

    private static Proxy sample() {
        var p = new Proxy();
        p.label = "Hidden profile name";
        p.protocol = "ssh";
        p.subscription = "none";
        byte[] fixture = new byte[5000];
        new Random(11L).nextBytes(fixture);
        p.config = "{\"protocol\":\"ssh\",\"settings\":{\"address\":\"example.invalid\",\"testData\":\""
                + Base64.getEncoder().encodeToString(fixture) + "\"}}";
        return p;
    }

    private ProtectedShareProvider provider() {
        var info = app.getPackageManager().resolveContentProvider(authority, PackageManager.GET_META_DATA);
        assertNotNull(info);
        assertFalse(info.exported);
        assertTrue(info.grantUriPermissions);
        return Robolectric.buildContentProvider(ProtectedShareProvider.class).create(info).get();
    }

    private static TextView find(View view, String text) {
        if (view instanceof TextView label && text.contentEquals(label.getText())) return label;
        if (view instanceof ViewGroup group) {
            for (int i = 0; i < group.getChildCount(); i++) {
                TextView child = find(group.getChildAt(i), text);
                if (child != null) return child;
            }
        }
        return null;
    }

    private static void waitFor(BooleanSupplier done) {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(25);
        while (System.nanoTime() < end) {
            ShadowLooper.idleMainLooper();
            if (done.getAsBoolean()) return;
            LockSupport.parkNanos(8_000_000L);
        }
        fail("No UI result");
    }

    @Test public void lockPanelOpensDirectlyOnTheOptionalFields() {
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var ctx = new ContextThemeWrapper(controller.get(), R.style.Theme_VortexVPN);
            ShareUiHelper.showShareProfileDialog(ctx, sample(), null, null);
            var dialog = (AlertDialog) ShadowDialog.getLatestDialog();
            View root = dialog.getWindow().getDecorView();
            var lock = (CheckBox) find(root, ctx.getString(R.string.share_lock_config));
            var panel = (ViewGroup) find(root, ctx.getString(R.string.share_expiry_label)).getParent();
            assertEquals(View.GONE, panel.getVisibility());
            lock.performClick();
            assertEquals(View.VISIBLE, panel.getVisibility());
            assertEquals(ctx.getString(R.string.share_recipient_hwid_hint),
                    ((EditText) panel.getChildAt(0)).getHint().toString());
            assertEquals(ctx.getString(R.string.share_password_hint),
                    ((EditText) panel.getChildAt(1)).getHint().toString());
            lock.performClick();
            assertEquals(View.GONE, panel.getVisibility());
            dialog.dismiss();
        }
    }

    @Test @Config(qualifiers = "ar")
    public void oversizedEncryptedLinkOffersAndroidChooserWithoutAPublicLabelOrText() throws Exception {
        var provider = provider();
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var ctx = new ContextThemeWrapper(controller.get(), R.style.Theme_VortexVPN);
            var p = sample();
            ShareUiHelper.showShareProfileDialog(ctx, p, null, null);
            var source = (AlertDialog) ShadowDialog.getLatestDialog();
            View root = source.getWindow().getDecorView();
            ((CheckBox) find(root, ctx.getString(R.string.share_lock_config))).setChecked(true);
            assertTrue(find(root, ctx.getString(R.string.share_via_apps)).performClick());
            waitFor(() -> ShadowDialog.getLatestDialog() != source && ShadowDialog.getLatestDialog().isShowing());
            var offer = (AlertDialog) ShadowDialog.getLatestDialog();
            assertNull(Shadows.shadowOf(controller.get()).peekNextStartedActivity());
            assertTrue(offer.getButton(AlertDialog.BUTTON_NEUTRAL).performClick());
            waitFor(() -> Shadows.shadowOf(controller.get()).peekNextStartedActivity() != null);
            Intent chooser = Shadows.shadowOf(controller.get()).getNextStartedActivity();
            assertEquals(Intent.ACTION_CHOOSER, chooser.getAction());
            Intent send = chooser.getParcelableExtra(Intent.EXTRA_INTENT);
            assertEquals(Intent.ACTION_SEND, send.getAction());
            assertFalse(send.hasExtra(Intent.EXTRA_TEXT));
            assertFalse(send.hasExtra(Intent.EXTRA_SUBJECT));
            assertEquals(Intent.FLAG_GRANT_READ_URI_PERMISSION, send.getFlags());
            Uri uri = send.getParcelableExtra(Intent.EXTRA_STREAM);
            assertEquals("content", uri.getScheme());
            assertEquals(authority, uri.getAuthority());
            assertEquals(uri, send.getClipData().getItemAt(0).getUri());
            assertTrue(uri.getLastPathSegment().endsWith(".vtx"));
            assertFalse(uri.getLastPathSegment().contains(p.label));
            try (var input = new ParcelFileDescriptor.AutoCloseInputStream(provider.openFile(uri, "r"))) {
                var restored = VortexFileCodec.decodeFromStream(app, input, null);
                assertTrue(restored.lockedReadOnly);
                assertTrue(ShareValidator.areProxiesEquivalent(p, restored.toProxies().get(0)));
            }
        }
    }

    @Test public void onlyEncryptedExportsCanBeStagedAndPasswordSurvivesTransfer() throws Exception {
        var provider = provider();
        try (var policy = new SecurityPolicy()) {
            assertThrows(IllegalArgumentException.class,
                    () -> ProtectedShareProvider.prepare(app, sample(), true, policy));
            policy.password = "مشاركة اختبار";
            Intent send = ProtectedShareProvider.prepare(app, sample(), true, policy);
            Uri uri = send.getParcelableExtra(Intent.EXTRA_STREAM);
            try (var input = new ParcelFileDescriptor.AutoCloseInputStream(provider.openFile(uri, "r"))) {
                byte[] archive = input.readAllBytes();
                assertEquals(ShareException.Code.PASSWORD_REQUIRED, assertThrows(ShareException.class,
                        () -> VortexFileCodec.decodeFromBytes(app, archive, null)).getCode());
                assertEquals(1, VortexFileCodec.decodeFromBytes(app, archive, policy.password).profiles.size());
            }
        }
    }

    @Test public void grantsAreScopedReadOnlyAndTemporary() throws Exception {
        var provider = provider();
        try (var policy = new SecurityPolicy()) {
            policy.encrypt = true;
            Intent send = ProtectedShareProvider.prepare(app, sample(), false, policy);
            Uri uri = send.getParcelableExtra(Intent.EXTRA_STREAM);
            assertThrows(IllegalArgumentException.class, () -> FileProvider.getUriForFile(app, authority,
                    new File(app.getCacheDir(), "outside.vtx")));
            assertThrows(FileNotFoundException.class, () -> provider.openFile(uri, "rw"));
            assertThrows(UnsupportedOperationException.class, () -> provider.delete(uri, null, null));
            File staged = new File(app.getCacheDir(), "protected-shares/" + uri.getLastPathSegment());
            assertTrue(staged.setLastModified(System.currentTimeMillis() - TimeUnit.MINUTES.toMillis(16)));
            assertThrows(FileNotFoundException.class, () -> provider.openFile(uri, "r"));
            ProtectedShareProvider.purge(app);
            assertFalse(staged.exists());
        }
    }
}
