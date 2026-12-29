package com.github.vortexvpn.ui.proxy;

import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.ProfileRenameHelper;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.github.vortexvpn.xrayconfig.LabelSubscription;

import java.util.ArrayList;
import java.util.List;

/** Shared metadata editor. Drafts never rename a row while previewing or sharing it. */
final class ProfileFields {
    private final AppCompatActivity activity;
    private final TextInputEditText name;
    private final String subscription;
    private final String oldLabel;
    private final long id;
    private final boolean inline;
    final String config;
    private String note;
    private List<Object> initialControls;
    private java.util.function.Supplier<String> nestedDraft;
    private List<LabelSubscription> originalMembers;
    private static final String MEMBERS = "profile_members";

    ProfileFields(AppCompatActivity activity, String fallback) {
        this.activity = activity;
        Intent intent = activity.getIntent();
        inline = intent.getBooleanExtra("INLINE", false);
        name = activity.findViewById(R.id.edit_profile_label);
        oldLabel = intent.getStringExtra("LABEL");
        String sub = intent.getStringExtra("SUBSCRIPTION");
        subscription = sub == null || sub.isEmpty() ? "none" : sub;
        long expectedId = intent.getLongExtra("PROFILE_ID", 0);
        String extra = intent.getStringExtra("CONFIG");
        Proxy row = null;
        if (!inline && oldLabel != null && (sub != null || expectedId != 0)
                && (extra != null || expectedId != 0)) {
            AppDatabase db = AppDatabase.getInstance();
            if (db != null) row = db.proxyDao().find(oldLabel, subscription);
        }
        id = row == null ? 0 : row.id;
        config = row == null ? extra : row.config;
        if ((expectedId != 0 && id != expectedId) || (config != null && LockedProfileVault.isLockedConfig(config))) {
            Toast.makeText(activity, R.string.editor_unavailable, Toast.LENGTH_SHORT).show();
            activity.finish();
            return;
        }
        if (inline) {
            activity.findViewById(R.id.profile_details).setVisibility(View.GONE);
            return;
        }
        name.setText(oldLabel == null || oldLabel.isEmpty() ? fallback : oldLabel);
        note = row != null ? row.note : intent.getStringExtra("NOTE");
        Bundle saved = activity.getSavedStateRegistry().consumeRestoredStateForKey(NoteEditor.KEY);
        if (saved != null && saved.getLong("id") == id) note = saved.getString("note");
        activity.getSavedStateRegistry().registerSavedStateProvider(NoteEditor.KEY, () -> {
            Bundle state = new Bundle();
            state.putLong("id", id);
            state.putString("note", note);
            return state;
        });
        MaterialButton button = activity.findViewById(R.id.btn_profile_note);
        updateButton(button);
        var manager = activity.getSupportFragmentManager();
        manager.setFragmentResultListener(NoteEditor.KEY, activity, (key, result) -> {
            note = result.getString("note");
            updateButton(button);
        });
        button.setOnClickListener(v -> {
            if (manager.isStateSaved() || manager.findFragmentByTag(NoteEditor.KEY) != null) return;
            Bundle args = new Bundle();
            args.putString("note", note);
            args.putString("title", label());
            var editor = new NoteEditor();
            editor.setArguments(args);
            editor.show(manager, NoteEditor.KEY);
        });
    }

    private void updateButton(MaterialButton button) {
        boolean present = note != null && !note.trim().isEmpty();
        button.setText(present ? R.string.editor_note_edit : R.string.editor_note);
        button.setContentDescription(activity.getString(present ? R.string.editor_note_edit : R.string.editor_note_add));
    }

    private String label() {
        return name.getText() == null ? "" : name.getText().toString().trim();
    }

    // Snapshot the actual control values. Never rebuild a transport just to open
    // the editor: its optional defaults and imported fields may differ.
    void rememberControls(java.util.function.Supplier<String> nestedDraft) {
        this.nestedDraft = nestedDraft;
        if (id != 0) initialControls = controls();
    }

    private List<Object> controls() {
        List<Object> values = new ArrayList<>();
        if (nestedDraft != null) values.add(nestedDraft.get());
        collect(activity.findViewById(R.id.main), values);
        return values;
    }

    private static void collect(View view, List<Object> result) {
        if (view.getId() == R.id.profile_details) return;
        if (view instanceof androidx.recyclerview.widget.RecyclerView list
                && list.getAdapter() instanceof ProxyEditTextAdapter adapter) {
            // RecyclerView can have an arbitrary subset of its fields attached.
            for (var input : adapter.getInputs()) {
                result.add(input.key);
                result.add(adapter.getValue(input.key));
            }
        } else if (view instanceof EditText edit) result.add(edit.getText().toString());
        else if (view instanceof CompoundButton toggle) result.add(toggle.isChecked());
        else if (view instanceof ViewGroup group) {
            for (int i = 0; i < group.getChildCount(); i++) collect(group.getChildAt(i), result);
        }
    }

    // A group/chain editor owns the members, not every field of the imported JSON.
    // Keep the original bytes for metadata-only edits and the selected server if still present.
    boolean loadMembers(List<LabelSubscription> members) {
        try {
            Gson gson = new Gson();
            if (config != null) {
                JsonObject settings = JsonParser.parseString(config).getAsJsonObject().getAsJsonObject("settings");
                if (settings == null || !settings.has("proxies")) throw new IllegalArgumentException();
                for (var entry : settings.getAsJsonArray("proxies")) {
                    LabelSubscription member = gson.fromJson(entry, LabelSubscription.class);
                    if (member == null || member.label == null) throw new IllegalArgumentException();
                    members.add(member);
                }
            }
            originalMembers = new ArrayList<>(members);
            var registry = activity.getSavedStateRegistry();
            Bundle saved = registry.consumeRestoredStateForKey(MEMBERS);
            if (saved != null && saved.getLong("id") == id) {
                members.clear();
                var restored = gson.fromJson(saved.getString(MEMBERS), LabelSubscription[].class);
                java.util.Collections.addAll(members, restored);
            }
            registry.registerSavedStateProvider(MEMBERS, () -> {
                Bundle state = new Bundle();
                state.putLong("id", id);
                state.putString(MEMBERS, gson.toJson(members));
                return state;
            });
            return true;
        } catch (RuntimeException invalid) {
            Toast.makeText(activity, R.string.editor_unavailable, Toast.LENGTH_SHORT).show();
            activity.finish();
            return false;
        }
    }

    boolean saveMembers(String protocol, List<LabelSubscription> members) {
        if (config != null && members.equals(originalMembers)) return save(draft(protocol, config));
        Gson gson = new Gson();
        JsonObject root = config == null ? new JsonObject() : JsonParser.parseString(config).getAsJsonObject();
        root.addProperty("protocol", protocol);
        JsonObject settings = config == null ? new JsonObject() : root.getAsJsonObject("settings");
        settings.add("proxies", gson.toJsonTree(members));
        if (settings.has("selected") && !members.contains(gson.fromJson(settings.get("selected"), LabelSubscription.class))) {
            settings.remove("selected");
        }
        root.add("settings", settings);
        return save(draft(protocol, gson.toJson(root)));
    }

    Proxy draft(String protocol, String json) {
        Proxy draft = new Proxy();
        draft.id = id;
        draft.subscription = subscription;
        draft.label = inline ? (oldLabel == null ? protocol : oldLabel) : label();
        draft.note = note == null || note.trim().isEmpty() ? null : note;
        draft.protocol = protocol;
        draft.config = config != null && id != 0 && initialControls != null
                && initialControls.equals(controls()) ? config : json;
        return draft;
    }

    boolean save(Proxy draft) {
        if (draft.label.isEmpty()) {
            name.setError(activity.getString(R.string.label_help_text));
            name.requestFocus();
            return false;
        }
        if (config != null && id != 0 && !config.equals(draft.config)
                && JsonParser.parseString(config).equals(JsonParser.parseString(draft.config))) {
            draft.config = config;
        }
        try {
            if (ProfileRenameHelper.saveProfile(activity, id, oldLabel, draft)) return true;
        } catch (RuntimeException unavailable) {
            // Keep the draft and avoid exposing any routing or database details.
            Toast.makeText(activity, R.string.profile_action_failed, Toast.LENGTH_SHORT).show();
            return false;
        }
        name.setError(activity.getString(R.string.editor_save_conflict));
        name.requestFocus();
        return false;
    }
}
