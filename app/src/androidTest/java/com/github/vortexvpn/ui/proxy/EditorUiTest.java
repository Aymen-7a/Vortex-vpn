package com.github.vortexvpn.ui.proxy;

import android.content.Context;
import android.content.Intent;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.EditText;

import androidx.appcompat.app.AlertDialog;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.github.vortexvpn.R;
import com.github.vortexvpn.ui.SafeRichText;

import org.junit.Test;
import org.junit.runner.RunWith;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class EditorUiTest {
    private static Context target() {
        return InstrumentationRegistry.getInstrumentation().getTargetContext();
    }

    @Test public void payloadSplitAndMuxNeverEnableCertificateBypass() {
        var open = new Intent(target(), VlessActivity.class).putExtra("INLINE", true);
        try (var screen = ActivityScenario.<VlessActivity>launch(open)) {
            screen.onActivity(editor -> {
                CompoundButton tls = editor.findViewById(R.id.switch_allow_insecure);
                CompoundButton fragment = editor.findViewById(R.id.switch_fragment);
                CompoundButton payload = editor.findViewById(R.id.switch_frag_payload);
                CompoundButton mux = editor.findViewById(R.id.switch_mux);
                assertEquals(View.GONE, editor.findViewById(R.id.profile_details).getVisibility());
                assertSame(fragment.getParent(), payload.getParent());
                assertSame(fragment.getParent(), mux.getParent());
                assertFalse(tls.isChecked());
                assertFalse(payload.isEnabled());
                editor.findViewById(R.id.chip_payload).performClick();
                mux.performClick();
                payload.performClick();
                assertTrue(fragment.isChecked());
                assertTrue(payload.isChecked());
                assertTrue(mux.isChecked());
                assertFalse(tls.isChecked());
                fragment.performClick();
                assertFalse(payload.isChecked());
                payload.setChecked(true);
                assertTrue(fragment.isChecked());
                fragment.setChecked(false);
                assertFalse(payload.isChecked());
                assertFalse(tls.isChecked());
            });
        }
    }

    @Test public void noteAndSingleNameSurviveEditorRecreation() {
        String html = "<font color='#165ebe'>أهلًا</font>";
        var open = new Intent(target(), SshActivity.class)
                .putExtra("LABEL", "SSH").putExtra("SUBSCRIPTION", "none");
        try (var screen = ActivityScenario.<SshActivity>launch(open)) {
            screen.onActivity(editor -> {
                editor.<EditText>findViewById(R.id.edit_profile_label).setText("New name");
                AlertDialog dialog = openNote(editor);
                dialog.<EditText>findViewById(R.id.edit_profile_note).setText(html);
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
            });
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();
            screen.recreate();
            screen.onActivity(editor -> {
                assertEquals("New name", editor.<EditText>findViewById(R.id.edit_profile_label).getText().toString());
                AlertDialog dialog = openNote(editor);
                String saved = dialog.<EditText>findViewById(R.id.edit_profile_note).getText().toString();
                assertEquals(html, saved);
                Spanned formatted = SafeRichText.render(saved);
                assertEquals("أهلًا", formatted.toString());
                assertEquals(0xff165ebe, formatted.getSpans(0, formatted.length(),
                        ForegroundColorSpan.class)[0].getForegroundColor());
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
            });
        }
    }

    private static AlertDialog openNote(SshActivity editor) {
        editor.findViewById(R.id.btn_profile_note).performClick();
        var manager = editor.getSupportFragmentManager();
        manager.executePendingTransactions();
        NoteEditor note = (NoteEditor) manager.findFragmentByTag(NoteEditor.KEY);
        assertNotNull(note);
        return (AlertDialog) note.requireDialog();
    }
}
