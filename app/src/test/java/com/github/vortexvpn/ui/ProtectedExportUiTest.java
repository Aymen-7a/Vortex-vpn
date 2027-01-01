package com.github.vortexvpn.ui;

import static org.junit.Assert.*;

import android.app.Activity;
import android.app.Application;
import android.net.Uri;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.view.ContextThemeWrapper;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;
import org.robolectric.shadows.ShadowLooper;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class)
public class ProtectedExportUiTest {
    private static <T> List<T> views(View root, Class<T> type) {
        List<T> result = new ArrayList<>();
        if (type.isInstance(root)) result.add(type.cast(root));
        if (root instanceof ViewGroup parent) {
            for (int i = 0; i < parent.getChildCount(); i++) result.addAll(views(parent.getChildAt(i), type));
        }
        return result;
    }

    private static TextView find(AlertDialog dialog, int label) {
        String text = dialog.getContext().getString(label);
        return views(dialog.getWindow().getDecorView(), TextView.class).stream()
                .filter(v -> text.contentEquals(v.getText())).findFirst().orElseThrow();
    }

    @Test
    @Config(qualifiers = "ar-rSA")
    public void bothBackupScreensExplainPlainFilesNextToTheEncryptionOption() {
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var context = new ContextThemeWrapper(controller.get(), R.style.Theme_VortexVPN);
            String notice = context.getString(R.string.backup_plain_notice);
            assertTrue(notice.contains("بيانات الدخول"));
            for (int layout : new int[]{R.layout.activity_backup, R.layout.profile_backup_options}) {
                View root = View.inflate(context, layout, null);
                CheckBox option = root.findViewById(R.id.backup_encrypt);
                assertTrue(option.isEnabled());
                assertEquals(View.VISIBLE, option.getVisibility());
                assertTrue(views(root, TextView.class).stream().anyMatch(v ->
                        v.getVisibility() == View.VISIBLE && notice.contentEquals(v.getText())));
            }
        }
    }

    @Test public void passwordConfirmationIsPrivateAndRequiresAMatchBeforeExport() {
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var context = new ContextThemeWrapper(controller.get(), R.style.Theme_VortexVPN);
            var received = new AtomicReference<SecurityPolicy>();
            ShareUiHelper.requestBackupPassword(context, received::set);
            AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
            assertNotEquals(0, dialog.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE);
            var fields = views(dialog.getWindow().getDecorView(), EditText.class);
            assertEquals(2, fields.size());
            for (EditText field : fields) {
                assertFalse(field.isSaveEnabled());
                assertEquals(View.IMPORTANT_FOR_AUTOFILL_NO, field.getImportantForAutofill());
            }
            View save = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            save.performClick();
            assertNull(received.get());
            fields.get(0).setText("عبارة للتجربة");
            fields.get(1).setText("مختلفة");
            save.performClick();
            assertTrue(dialog.isShowing());
            assertNull(received.get());
            fields.get(1).setText(fields.get(0).getText());
            save.performClick();
            ShadowLooper.idleMainLooper();
            try (SecurityPolicy policy = received.get()) {
                assertTrue(policy.isEncryptionRequired());
                assertFalse(policy.lockConfigReadOnly);
                assertEquals("", policy.password);
                for (EditText field : fields) assertEquals(0, field.length());
            }
        }
    }

    @Test @Config(qualifiers = "ar")
    public void lockingOpenVpnRemovesThePlainFileActionAndGuardsTheWriter() throws Exception {
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var context = new ContextThemeWrapper(controller.get(), R.style.Theme_VortexVPN);
            var p = new Proxy();
            p.protocol = "openvpn";
            p.label = "Template";
            p.config = "{\"protocol\":\"openvpn\",\"settings\":{}}";
            ShareUiHelper.showShareProfileDialog(context, p, null, (proxy, creds) -> fail());
            AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
            CheckBox lock = (CheckBox) find(dialog, R.string.share_lock_config);
            View plain = find(dialog, R.string.share_export_ovpn_file);
            assertEquals(View.VISIBLE, plain.getVisibility());
            lock.setChecked(true);
            assertEquals(View.GONE, plain.getVisibility());
            plain.performClick();
            assertTrue(dialog.isShowing());
            lock.setChecked(false);
            assertEquals(View.VISIBLE, plain.getVisibility());
            dialog.cancel();
            try (var policy = new SecurityPolicy()) {
                policy.lockConfigReadOnly = true;
                var error = assertThrows(ShareException.class, () ->
                        DocumentExport.writeProfile(context, Uri.EMPTY, p, true, policy, true));
                assertEquals(ShareException.Code.PROFILE_LOCKED, error.getCode());
            }
        }
    }

    @Test public void restoreAfterProcessLossDoesNotDefaultToPlainText() {
        try (var controller = Robolectric.buildActivity(Activity.class).setup()) {
            var message = new AtomicReference<Integer>();
            new DocumentExport().completeBackup(controller.get(), Uri.EMPTY, message::set);
            assertEquals(Integer.valueOf(R.string.share_export_restart), message.get());
        }
    }
}
