package com.github.vortexvpn.ui.proxy;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static org.hamcrest.CoreMatchers.equalTo;
import static org.junit.Assert.*;

import android.content.Intent;
import android.widget.EditText;
import androidx.recyclerview.widget.RecyclerView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.github.vortexvpn.R;
import com.google.android.material.textfield.TextInputLayout;
import com.google.gson.Gson;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.concurrent.atomic.AtomicReference;

@RunWith(AndroidJUnit4.class)
public class TransportFieldsTest {
    private static ActivityScenario<VlessActivity> open(String config) {
        var context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        return ActivityScenario.launch(new Intent(context, VlessActivity.class)
                .putExtra("INLINE", true).putExtra("LABEL", "Test").putExtra("CONFIG", config));
    }

    @Test public void separateNamesAndAlpnSurviveEditorRoundTrip() {
        var saved = new AtomicReference<String>();
        try (var screen = open("""
                {"protocol":"vless","settings":{"vnext":[{"address":"initial.test","port":443,
                 "users":[{"id":"test","encryption":"none"}]}]},
                 "streamSettings":{"network":"xhttp","security":"tls","xHttpSettings":{
                   "host":"initial.test","path":"/stream"},"tlsSettings":{"serverName":"initial.test","allowInsecure":false}},
                 "vortexTunnel":{"useTls":true,"sni":"initial.test","allowInsecure":false}}
                """)) {
            screen.onActivity(editor -> {
                var adapter = editor.adapter;
                EditText card = editor.findViewById(R.id.edit_sni);
                assertEquals("initial.test", adapter.getValue("NETWORK_XHTTP_HOST"));
                assertEquals("/stream", adapter.getValue("NETWORK_XHTTP_PATH"));
                adapter.setValue("ADDRESS", "192.0.2.1");
                assertEquals("initial.test", card.getText().toString());
                card.setText("outer.test");
                assertEquals("initial.test", adapter.getValue("SECURITY_TLS_SNI"));
                adapter.setValue("SECURITY_TLS_SNI", "inner.test");
                assertEquals("outer.test", card.getText().toString());
                adapter.setValue("NETWORK_XHTTP_HOST", "authority.test");
                RecyclerView recycler = editor.findViewById(R.id.recycler_view);
                int row = 0;
                while (row < adapter.getItemCount()
                        && !adapter.getInputs().get(row).key.equals("SECURITY_TLS_ALPN")) row++;
                assertTrue(row < adapter.getItemCount());
                var holder = adapter.onCreateViewHolder(recycler, adapter.getItemViewType(row));
                adapter.onBindViewHolder(holder, row);
                TextInputLayout input = holder.itemView.findViewById(R.id.layout);
                assertEquals(TextInputLayout.END_ICON_CUSTOM, input.getEndIconMode());
                var icon = holder.itemView.findViewById(com.google.android.material.R.id.text_input_end_icon);
                assertEquals(editor.getString(R.string.choose_tls_alpn), icon.getContentDescription());
                assertTrue(icon.performClick());
            });
            onData(equalTo("h3,h2")).inRoot(isDialog()).perform(click());
            screen.onActivity(editor -> {
                assertEquals("h3,h2", editor.adapter.getValue("SECURITY_TLS_ALPN"));
                saved.set(new Gson().toJson(editor.buildOutboundConfig(editor.adapter)));
            });
        }
        try (var reopened = open(saved.get())) {
            reopened.onActivity(editor -> {
                assertEquals("192.0.2.1", editor.adapter.getValue("ADDRESS"));
                assertEquals("outer.test", editor.<EditText>findViewById(R.id.edit_sni).getText().toString());
                assertEquals("inner.test", editor.adapter.getValue("SECURITY_TLS_SNI"));
                assertEquals("authority.test", editor.adapter.getValue("NETWORK_XHTTP_HOST"));
                assertEquals("/stream", editor.adapter.getValue("NETWORK_XHTTP_PATH"));
                assertEquals("h3,h2", editor.adapter.getValue("SECURITY_TLS_ALPN"));
            });
        }
    }
}
