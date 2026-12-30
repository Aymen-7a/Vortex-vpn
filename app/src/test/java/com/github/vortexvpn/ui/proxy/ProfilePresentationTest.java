package com.github.vortexvpn.ui.proxy;

import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.os.Looper;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.PopupMenu;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.room.Room;
import androidx.test.core.app.ApplicationProvider;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.google.android.material.chip.Chip;
import com.google.android.material.materialswitch.MaterialSwitch;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class, qualifiers = "ar-w360dp-h720dp")
public class ProfilePresentationTest {
    private AppDatabase previous;
    private AppDatabase db;
    private static final String ORIGINAL = """
            {"protocol":"ssh","settings":{"hostPort":"example.test:22"},"extra":"preserve"}
            """;

    @Before public void setup() {
        Context context = ApplicationProvider.getApplicationContext();
        previous = AppDatabase.getInstance();
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase.class).allowMainThreadQueries().build();
        AppDatabase.setInstance(db);
    }

    @After public void close() {
        AppDatabase.setInstance(previous);
        db.close();
    }

    private Proxy create(String label) {
        Proxy row = new Proxy();
        row.subscription = "none";
        row.protocol = "ssh";
        row.label = label;
        row.config = ORIGINAL;
        row.note = "<b>رسالة</b>";
        db.proxyDao().add(row);
        return db.proxyDao().find(label, "none");
    }

    private static Intent open(Proxy row) {
        return new Intent().putExtra("LABEL", row.label).putExtra("SUBSCRIPTION", row.subscription)
                .putExtra("PROFILE_ID", row.id).putExtra("CONFIG", row.config).putExtra("NOTE", "stale");
    }

    private static void save(AppCompatActivity editor) {
        var menu = new PopupMenu(editor, editor.findViewById(R.id.main)).getMenu();
        editor.onOptionsItemSelected(menu.add(0, R.id.save, 0, R.string.save));
    }

    private static AlertDialog noteDialog(AppCompatActivity editor) {
        assertTrue(editor.findViewById(R.id.btn_profile_note).performClick());
        var manager = editor.getSupportFragmentManager();
        manager.executePendingTransactions();
        NoteEditor note = (NoteEditor) manager.findFragmentByTag(NoteEditor.KEY);
        assertNotNull(note);
        return (AlertDialog) note.requireDialog();
    }

    private Proxy insert(String protocol, String body) {
        Proxy row = new Proxy();
        row.subscription = "none";
        row.protocol = protocol;
        row.label = "Imported " + protocol;
        row.config = body;
        db.proxyDao().add(row);
        return db.proxyDao().find(row.label, row.subscription);
    }

    private static Intent byId(Proxy row) {
        return new Intent().putExtra("LABEL", row.label).putExtra("SUBSCRIPTION", row.subscription)
                .putExtra("PROFILE_ID", row.id);
    }

    @Test public void editingGroupAndChainNotesKeepsMemberOrderSelectionAndUnknownFields() {
        for (String protocol : new String[]{"proxy-group", "proxy-chain"}) {
            String body = """
                    {"protocol":"%s","custom":"untouched","settings":{
                     "proxies":[{"label":"A","subscription":"none"},{"label":"B","subscription":"none"}],
                     "selected":{"label":"B","subscription":"none"}}}
                    """.formatted(protocol);
            Proxy row = insert(protocol, body);
            Class<? extends AppCompatActivity> type = protocol.equals("proxy-group")
                    ? ProxyGroupActivity.class : ProxyChainActivity.class;
            try (var controller = Robolectric.buildActivity(type, byId(row))) {
                var editor = controller.get();
                editor.setTheme(R.style.Theme_VortexVPN);
                controller.setup();
                var dialog = noteDialog(editor);
                dialog.<EditText>findViewById(R.id.edit_profile_note).setText("Instructions");
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
                Shadows.shadowOf(Looper.getMainLooper()).idle();
                save(editor);
                Proxy result = db.proxyDao().findById(row.id);
                assertEquals("Instructions", result.note);
                assertEquals(body, result.config);
            }
        }
    }

    @Test public void vlessOpensByIdAndDistinguishesNameChangesFromTransportChanges() {
        String body = """
                {"protocol":"vless","settings":{"vnext":[{"address":"example.test","port":443,
                  "users":[{"id":"test","encryption":"none"}]}]},
                  "streamSettings":{"network":"tcp","security":"none"},"extra":"preserve"}
                """;
        Proxy row = insert("vless", body);
        try (var controller = Robolectric.buildActivity(VlessActivity.class, byId(row))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            editor.<EditText>findViewById(R.id.edit_profile_label).setText("Edited");
            save(editor);
            row = db.proxyDao().findById(row.id);
            assertEquals("Edited", row.label);
            assertEquals(body, row.config);
        }
        try (var controller = Robolectric.buildActivity(VlessActivity.class, byId(row))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            editor.adapter.setValue("PORT", "8443");
            save(editor);
            assertTrue(db.proxyDao().findById(row.id).config.contains("8443"));
        }
    }

    @Test public void switchesAlsoSynchronizeAfterDragOnSshAndOpenVpnTcp() {
        for (var type : java.util.List.of(SshActivity.class, OpenVpnActivity.class)) {
            try (var controller = Robolectric.buildActivity(type, new Intent().putExtra("INLINE", true))) {
                var editor = controller.get();
                editor.setTheme(R.style.Theme_VortexVPN);
                controller.setup();
                editor.<Chip>findViewById(R.id.chip_payload).performClick();
                MaterialSwitch fragment = editor.findViewById(R.id.switch_fragment);
                MaterialSwitch split = editor.findViewById(R.id.switch_frag_payload);
                CompoundButton tls = editor.findViewById(R.id.switch_allow_insecure);
                assertTrue(split.isEnabled());
                assertFalse(tls.isChecked());
                split.setChecked(true);
                assertTrue(fragment.isChecked());
                fragment.setChecked(false);
                assertFalse(split.isChecked());
                MaterialSwitch mux = editor.findViewById(R.id.switch_mux);
                assertEquals(View.VISIBLE, mux.getVisibility());
                mux.setChecked(true);
                assertEquals(View.VISIBLE, editor.findViewById(R.id.mux_scope).getVisibility());
                assertFalse(fragment.isChecked());
                assertFalse(tls.isChecked());
            }

            boolean ssh = type == SshActivity.class;
            String protocol = ssh ? "ssh" : "openvpn";
            Proxy row = insert(protocol, """
                    {"protocol":"%s","settings":{"%s":"example.test:443","proto":"tcp"},
                     "vortexTunnel":{"mux":true,"allowInsecure":false}}
                    """.formatted(protocol, ssh ? "hostPort" : "remoteHostPort"));
            try (var controller = Robolectric.buildActivity(type, byId(row))) {
                var editor = controller.get();
                editor.setTheme(R.style.Theme_VortexVPN);
                controller.setup();
                assertTrue(editor.<CompoundButton>findViewById(R.id.switch_mux).isChecked());
                editor.<EditText>findViewById(ssh ? R.id.edit_ssh_host_port : R.id.edit_ovpn_remote)
                        .setText("example.test:8443");
                save(editor);
                String config = db.proxyDao().findById(row.id).config;
                assertTrue(config.contains("8443"));
                var tunnel = com.google.gson.JsonParser.parseString(config).getAsJsonObject()
                        .getAsJsonObject("vortexTunnel");
                assertTrue(tunnel.get("mux").getAsBoolean());
                assertFalse(tunnel.get("useTls").getAsBoolean());
                assertFalse(tunnel.get("allowInsecure").getAsBoolean());
                assertFalse(tunnel.get("fragmentEnabled").getAsBoolean());
            }
        }
        try (var controller = Robolectric.buildActivity(OpenVpnActivity.class,
                new Intent().putExtra("INLINE", true).putExtra("CONFIG",
                        "{\"protocol\":\"openvpn\",\"settings\":{\"proto\":\"udp\"}}"))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            assertEquals(View.GONE, editor.findViewById(R.id.switch_mux).getVisibility());
            assertFalse(editor.<CompoundButton>findViewById(R.id.switch_mux).isChecked());
        }
    }

    @Test public void savingNoteOnlyPreservesExactOriginalJsonAndRow() {
        Proxy row = create("One");
        try (var controller = Robolectric.buildActivity(SshActivity.class, open(row))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            AlertDialog dialog = noteDialog(editor);
            EditText field = dialog.findViewById(R.id.edit_profile_note);
            assertEquals(row.note, field.getText().toString());
            field.setText("<font color='#117744'>تعليمات جديدة</font>");
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            assertEquals(row.note, db.proxyDao().findById(row.id).note);
            save(editor);
            Proxy updated = db.proxyDao().findById(row.id);
            assertEquals(field.getText().toString(), updated.note);
            assertEquals(ORIGINAL, updated.config);
            assertEquals("One", updated.label);
        }
    }

    @Test public void cancelAndConflictingNameCannotOverwriteAnotherProfile() {
        Proxy one = create("One");
        Proxy two = create("Two");
        try (var controller = Robolectric.buildActivity(SshActivity.class, open(one))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            AlertDialog dialog = noteDialog(editor);
            dialog.<EditText>findViewById(R.id.edit_profile_note).setText("Discard");
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            editor.<EditText>findViewById(R.id.edit_profile_label).setText(two.label);
            save(editor);
            assertFalse(editor.isFinishing());
            assertEquals(one, db.proxyDao().findById(one.id));
            assertEquals(two, db.proxyDao().findById(two.id));
        }
    }

    @Test public void newProfileGetsItsNameAndNoteFromOneEditor() {
        Intent add = new Intent().putExtra("LABEL", "SSH").putExtra("SUBSCRIPTION", "none");
        try (var controller = Robolectric.buildActivity(SshActivity.class, add)) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.setup();
            editor.<EditText>findViewById(R.id.edit_profile_label).setText("Local");
            editor.<EditText>findViewById(R.id.edit_ssh_host_port).setText("server.test:22");
            AlertDialog dialog = noteDialog(editor);
            EditText text = dialog.findViewById(R.id.edit_profile_note);
            text.setText("a".repeat(Proxy.MAX_NOTE_LENGTH + 1));
            assertEquals(Proxy.MAX_NOTE_LENGTH, text.length());
            text.setText("رسالة");
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            save(editor);
            Proxy result = db.proxyDao().find("Local", "none");
            assertNotNull(result);
            assertEquals("رسالة", result.note);
            assertFalse(result.config.contains("رسالة"));
            assertNull(db.proxyDao().find("SSH", "none"));
        }
    }

    @Test public void muxAndFragmentControlsAreSiblingsAndPreserveCertificateVerification() {
        try (var controller = Robolectric.buildActivity(VlessActivity.class, new Intent().putExtra("INLINE", true))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            MaterialSwitch mux = editor.findViewById(R.id.switch_mux);
            MaterialSwitch fragment = editor.findViewById(R.id.switch_fragment);
            MaterialSwitch split = editor.findViewById(R.id.switch_frag_payload);
            CompoundButton insecure = editor.findViewById(R.id.switch_allow_insecure);
            assertSame(fragment.getParent(), split.getParent());
            assertSame(fragment.getParent(), mux.getParent());
            assertEquals(View.VISIBLE, split.getVisibility());
            assertEquals(View.GONE, editor.findViewById(R.id.profile_details).getVisibility());
            assertFalse(editor.adapter.exists("MUX_ENABLED"));
            assertFalse(insecure.isChecked());
            assertFalse(split.isEnabled());
            editor.<Chip>findViewById(R.id.chip_payload).performClick();
            mux.performClick();
            split.performClick();
            assertTrue(mux.isChecked());
            assertTrue(fragment.isChecked());
            assertTrue(split.isChecked());
            assertEquals(View.VISIBLE, editor.findViewById(R.id.layout_fragment_fields).getVisibility());
            fragment.performClick();
            assertFalse(split.isChecked());
            split.setChecked(true);
            assertTrue(fragment.isChecked());
            fragment.setChecked(false);
            assertFalse(split.isChecked());
            assertTrue(mux.isChecked());
            assertFalse(insecure.isChecked());
        }
    }

    @Test public void standaloneMuxRoundTripPreservesLegacyDataAndStrictTls() {
        String config = """
                {"protocol":"vless","settings":{"vnext":[{"address":"example.test","port":443,
                  "users":[{"id":"test","encryption":"none"}]}]},
                  "streamSettings":{"network":"tcp","security":"none"},
                  "mux":{"enabled":false,"concurrency":4},
                  "vortexTunnel":{"mux":true,"allowInsecure":false}}
                """;
        try (var controller = Robolectric.buildActivity(VlessActivity.class, new Intent().putExtra("CONFIG", config))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            assertTrue(editor.<CompoundButton>findViewById(R.id.switch_mux).isChecked());
            assertFalse(editor.adapter.exists("PROFILE_LABEL"));
            var draft = editor.buildOutboundConfig(editor.adapter);
            assertTrue(draft.vortexTunnel.mux);
            assertFalse(draft.vortexTunnel.allowInsecure);
            assertEquals(4, draft.mux.concurrency);
            assertFalse(draft.mux.enabled);
        }
    }
}
