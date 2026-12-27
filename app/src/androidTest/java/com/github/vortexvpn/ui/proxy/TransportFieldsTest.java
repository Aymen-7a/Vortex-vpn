package com.github.vortexvpn.ui.proxy;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static org.hamcrest.Matchers.equalTo;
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

@RunWith(AndroidJUnit4.class)
public class TransportFieldsTest {
    private static ActivityScenario<VlessActivity> open(String config) {
        Intent intent = new Intent(InstrumentationRegistry.getInstrumentation().getTargetContext(), VlessActivity.class)
                .putExtra("INLINE", true).putExtra("LABEL", "Test").putExtra("CONFIG", config);
        return ActivityScenario.launch(intent);
    }

    @Test public void separateNamesAndAlpnSurviveEditorRoundTrip() {
        String[] config = {"""
                {"protocol":"vless","settings":{"vnext":[{"address":"server.test","port":443,
                  "users":[{"id":"test","encryption":"none"}]}]},
                  "streamSettings":{"network":"xhttp","xHttpSettings":{"host":"host.test","path":"/send"},
                  "security":"tls","tlsSettings":{"serverName":"inner.test","allowInsecure":false}},
                  "vortexTunnel":{"sni":"outer.test","useTls":true,"allowInsecure":false}}
                """};
        try (ActivityScenario<VlessActivity> scenario = open(config[0])) {
            scenario.onActivity(editor -> {
                var fields = editor.adapter;
                EditText sni = editor.findViewById(R.id.edit_sni);
                sni.setText("listener.test");
                fields.setValue("ADDRESS", "other.test");
                assertEquals("inner.test", fields.getValue("SECURITY_TLS_SNI"));
                fields.setValue("SECURITY_TLS_SNI", "native.test");
                assertEquals("listener.test", sni.getText().toString());
                assertEquals("host.test", fields.getValue("NETWORK_XHTTP_HOST"));
                int pos = 0;
                while (pos < fields.getItemCount() && !"SECURITY_TLS_ALPN".equals(fields.getInputs().get(pos).key)) pos++;
                assertTrue(pos < fields.getItemCount());
                RecyclerView recycler = editor.findViewById(R.id.recycler_view);
                var holder = fields.onCreateViewHolder(recycler, fields.getItemViewType(pos));
                fields.onBindViewHolder(holder, pos);
                TextInputLayout input = holder.itemView.findViewById(R.id.layout);
                assertEquals(TextInputLayout.END_ICON_CUSTOM, input.getEndIconMode());
                assertTrue(input.findViewById(com.google.android.material.R.id.text_input_end_icon).performClick());
            });
            onData(equalTo("h3,h2")).inRoot(isDialog()).perform(click());
            scenario.onActivity(editor -> {
                assertEquals("h3,h2", editor.adapter.getValue("SECURITY_TLS_ALPN"));
                config[0] = new Gson().toJson(editor.buildOutboundConfig(editor.adapter));
            });
        }
        try (ActivityScenario<VlessActivity> scenario = open(config[0])) {
            scenario.onActivity(editor -> {
                var fields = editor.adapter;
                assertEquals("other.test", fields.getValue("ADDRESS"));
                assertEquals("host.test", fields.getValue("NETWORK_XHTTP_HOST"));
                assertEquals("/send", fields.getValue("NETWORK_XHTTP_PATH"));
                assertEquals("native.test", fields.getValue("SECURITY_TLS_SNI"));
                assertEquals("listener.test", ((EditText) editor.findViewById(R.id.edit_sni)).getText().toString());
                assertEquals("h3,h2", fields.getValue("SECURITY_TLS_ALPN"));
            });
        }
    }
}
