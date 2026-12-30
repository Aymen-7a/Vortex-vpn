package com.github.vortexvpn.ui.proxy;

import android.app.Dialog;
import android.os.Bundle;
import android.text.InputFilter;
import android.view.View;
import android.widget.EditText;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.DialogFragment;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.ui.SafeRichText;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputLayout;

public final class NoteEditor extends DialogFragment {
    static final String KEY = "profile_note_editor";

    @NonNull @Override
    public Dialog onCreateDialog(Bundle state) {
        View view = getLayoutInflater().inflate(R.layout.dialog_profile_note, null);
        TextInputLayout field = view.findViewById(R.id.layout_profile_note);
        field.setCounterMaxLength(Proxy.MAX_NOTE_LENGTH);
        EditText text = view.findViewById(R.id.edit_profile_note);
        text.setFilters(new InputFilter[] { new InputFilter.LengthFilter(Proxy.MAX_NOTE_LENGTH) });
        text.setText(requireArguments().getString("note", ""));
        text.setSelection(text.length());
        AlertDialog dialog = new MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.editor_note_title)
                .setIcon(R.drawable.ic_profile_note)
                .setView(view)
                .setNegativeButton(android.R.string.cancel, null)
                .setNeutralButton(R.string.editor_note_preview, null)
                .setPositiveButton(android.R.string.ok, (d, which) -> {
                    Bundle result = new Bundle();
                    result.putString("note", text.getText().toString());
                    getParentFragmentManager().setFragmentResult(KEY, result);
                }).create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> {
            String html = text.getText().toString();
            if (SafeRichText.render(html).length() == 0) {
                text.setError(getString(R.string.editor_note_hint));
                return;
            }
            SafeRichText.show(requireContext(), requireArguments().getString("title"), html);
        }));
        return dialog;
    }
}
