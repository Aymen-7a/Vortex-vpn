package com.github.vortexvpn.verify;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import android.view.View;
import android.view.ViewGroup;
import android.view.inspector.WindowInspector;
import android.widget.CheckBox;
import android.widget.PopupMenu;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicReference;

/** Separate instrumentation APK for API 35. No references to the app's optimized Java types. */
public final class ReleaseSharingSmoke extends Instrumentation {
    private static final String LABEL = "Synthetic OpenVPN";
    private final AtomicReference<Intent> outgoing = new AtomicReference<>();
    private String phase = "launch";

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            runCase(false);
            result.putString("compact_link", "passed");
            runCase(true);
            result.putString("protected_file", "passed");
            finish(Activity.RESULT_OK, result);
        } catch (Exception | AssertionError failure) {
            // Report the stage without printing an intent, an exception message or profile data.
            result.putString("failure_stage", phase);
            result.putString("failure_type", failure.getClass().getSimpleName());
            finish(Activity.RESULT_CANCELED, result);
        }
    }

    private void runCase(boolean large) throws Exception {
        phase = large ? "file_editor" : "link_editor";
        byte[] fixture = new byte[large ? 6600 : 0];
        new Random(212L).nextBytes(fixture);
        String text = "client\ndev tun\nproto tcp\nremote example.invalid 443\n";
        if (large) text += "<ca>\n" + Base64.encodeToString(fixture, Base64.NO_WRAP) + "\n</ca>\n";
        var settings = new JSONObject().put("proto", "tcp").put("remoteHostPort", "example.invalid:443")
                .put("ovpnConfig", text);
        var config = new JSONObject().put("protocol", "openvpn").put("settings", settings);
        Activity editor = startActivitySync(screen(".ui.proxy.OpenVpnActivity")
                .putExtra("LABEL", LABEL).putExtra("CONFIG", config.toString()));
        // Consume the chooser inside this test. No recipient is launched.
        ActivityMonitor monitor = new ActivityMonitor() {
            @Override public ActivityResult onStartActivity(Intent intent) {
                if (!Intent.ACTION_CHOOSER.equals(intent.getAction())) return null;
                outgoing.set(intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent.class));
                return new ActivityResult(Activity.RESULT_CANCELED, null);
            }
        };
        outgoing.set(null);
        addMonitor(monitor);
        try {
            check(onUi(() -> {
                var menu = new PopupMenu(editor, editor.getWindow().getDecorView()).getMenu();
                return editor.onOptionsItemSelected(menu.add(0, id(editor, "id", "share_profile"), 0, "Share"));
            }));
            phase = "share_lock_config";
            String lock = editor.getString(id(editor, "string", phase));
            await(() -> {
                if (!(find(lock) instanceof CheckBox box) || !box.isEnabled()) return false;
                if (!box.isChecked()) box.performClick();
                return box.isChecked();
            });
            press(editor, "share_via_apps");
            if (large) press(editor, "share_vtx_attachment");
            phase = large ? "file_chooser" : "link_chooser";
            await(() -> outgoing.get() != null);
        } finally {
            removeMonitor(monitor);
            close(editor);
        }
        Intent send = outgoing.getAndSet(null);
        check(Intent.ACTION_SEND.equals(send.getAction()) && !send.hasExtra(Intent.EXTRA_SUBJECT));
        Uri uri;
        if (large) {
            check(!send.hasExtra(Intent.EXTRA_TEXT));
            check((send.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0);
            check((send.getFlags() & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) == 0);
            uri = send.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class);
            check(uri != null && "content".equals(uri.getScheme()));
            check((getTargetContext().getPackageName() + ".protectedshare").equals(uri.getAuthority()));
            check(uri.getLastPathSegment().endsWith(".vtx"));
        } else {
            String link = send.getStringExtra(Intent.EXTRA_TEXT);
            check(link != null && link.startsWith("vortexvpn://import/v2e/") && link.length() <= 4000);
            uri = Uri.parse(link);
        }
        phase = large ? "file_preview" : "link_preview";
        Activity preview = startActivitySync(screen(".ui.home.MainActivity").setAction(Intent.ACTION_VIEW).setData(uri));
        try {
            String locked = preview.getString(id(preview, "string", "import_summary_locked"));
            await(() -> find(locked) != null && find(LABEL) != null);
            press(preview, "cancel");
        } finally {
            close(preview);
        }
    }

    private Intent screen(String name) {
        Context app = getTargetContext();
        return new Intent().setClassName(app, app.getPackageName() + name)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
    }

    private void close(Activity screen) {
        runOnMainSync(screen::finish);
        waitForIdleSync();
    }

    private static int id(Context context, String type, String name) {
        int value = context.getResources().getIdentifier(name, type, context.getPackageName());
        check(value != 0);
        return value;
    }

    private void press(Activity screen, String name) throws Exception {
        phase = name;
        String label = screen.getString(id(screen, "string", name));
        await(() -> {
            TextView control = find(label);
            return control != null && control.isEnabled() && control.performClick();
        });
    }

    private static TextView find(String label) {
        var roots = WindowInspector.getGlobalWindowViews();
        for (int i = roots.size() - 1; i >= 0; i--) {
            var result = find(roots.get(i), label);
            if (result != null) return result;
        }
        return null;
    }

    private static TextView find(View view, String label) {
        if (view.getVisibility() != View.VISIBLE) return null;
        if (view instanceof TextView text && text.getText().toString().contains(label)) return text;
        if (view instanceof ViewGroup group) {
            for (int i = 0; i < group.getChildCount(); i++) {
                var result = find(group.getChildAt(i), label);
                if (result != null) return result;
            }
        }
        return null;
    }

    private boolean onUi(Callable<Boolean> action) throws Exception {
        var result = new FutureTask<>(action);
        runOnMainSync(result);
        return result.get();
    }

    private void await(Callable<Boolean> condition) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 60_000;
        while (!onUi(condition)) {
            check(SystemClock.elapsedRealtime() < deadline);
            SystemClock.sleep(80);
        }
    }

    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }
}
