package com.github.vortexvpn.ui.proxy;

import static org.junit.Assert.*;

import android.app.Activity;
import android.content.Intent;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import com.google.android.material.chip.Chip;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.XHttpExtraSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;
import com.github.vortexvpn.xrayconfig.XHttpStreamSettings;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class PayloadModeControlTest {
    @Test public void v2rayEditor() throws Exception {
        exercise(R.layout.activity_proxy);
        for (String transport : new String[]{"ws", "httpupgrade", "xhttp", "grpc"}) {
            exerciseCustomHeader(transport);
        }
    }
    @Test public void sshEditor() { exercise(R.layout.activity_ssh); }
    @Test public void openVpnEditor() { exercise(R.layout.activity_openvpn); }

    @Test public void editingANewTcpTemplateKeepsExistingTcpProfilesCompatible() throws Exception {
        String old = "GET /original HTTP/1.1[crlf][crlf]";
        String custom = "DELETE /my-path HTTP/1.1[crlf][crlf]GET /draft HTTP/1.1[crlf][crlf]";
        String config = """
                {"protocol":"vless","settings":{"vnext":[{"address":"inner.test","port":9443,
                 "users":[{"id":"test","encryption":"none"}]}]},
                 "streamSettings":{"network":"tcp","security":"none"},
                 "vortexTunnel":{"usePayload":true,"customPayload":"%s",
                 "useProxy":true,"remoteProxy":"outer.test:80"}}
                """.formatted(old);
        for (int pass = 0; pass < 2; pass++) {
            Intent open = new Intent().putExtra("LABEL", "lab").putExtra("CONFIG", config);
            try (var controller = Robolectric.buildActivity(VlessActivity.class, open)) {
                var editor = controller.get();
                editor.setTheme(R.style.Theme_VortexVPN);
                controller.create();
                assertSingleEditor(editor);
                var before = editor.buildOutboundConfig(editor.adapter).vortexTunnel;
                EditText payload = editor.findViewById(R.id.edit_payload);
                if (pass == 0) {
                    assertEquals(old, before.customPayload);
                    assertEquals(VortexTunnelSettings.PAYLOAD_MODE_LEGACY, before.payloadMode);
                    assertNotEquals(LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE,
                            LocalTunnelEngine.buildLayerPlan("vless", "tcp", "none", before).payloadKind);
                    payload.setText(custom);
                }
                assertEquals(custom, payload.getText().toString());
                var saved = editor.buildOutboundConfig(editor.adapter);
                assertEquals(custom, saved.vortexTunnel.customPayload);
                assertFalse(saved.vortexTunnel.isAcceptPayloads());
                assertEquals(LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE,
                        LocalTunnelEngine.buildLayerPlan("vless", "tcp", "none", saved.vortexTunnel).payloadKind);
                config = new Gson().toJson(saved);
            }
        }
    }

    @Test public void validatesTemplateAndProxyWithoutRewritingTheDraft() throws Exception {
        String config = """
                {"protocol":"vless","settings":{"vnext":[{"address":"[sni_host]","port":8443,
                 "users":[{"id":"test","encryption":"none"}]}]},
                 "streamSettings":{"network":"ws","security":"none"},
                 "vortexTunnel":{"usePayload":true,"useProxy":true,"sni":"inner.test",
                 "customPayload":"GET / [protocol][crlf*2]","remoteProxy":"socks4a://proxy.test"}}
                """;
        try (var controller = Robolectric.buildActivity(VlessActivity.class,
                new Intent().putExtra("LABEL", "lab").putExtra("CONFIG", config))) {
            var editor = controller.get();
            editor.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            EditText proxy = editor.findViewById(R.id.edit_remote_proxy);
            EditText payload = editor.findViewById(R.id.edit_payload);
            var validate = ProxyActivity.class.getDeclaredMethod("validateTunnelFields");
            validate.setAccessible(true);
            assertEquals(true, validate.invoke(editor));
            for (String endpoint : new String[]{"https://proxy.test", "[2001:db8::1]:1080",
                    "socks5://proxy.test", "[rotate=first;next].test:[port]"}) {
                proxy.setText(endpoint);
                assertEquals(true, validate.invoke(editor));
                assertEquals(endpoint, editor.buildOutboundConfig(editor.adapter).vortexTunnel.remoteProxy);
            }
            proxy.setText("http://proxy.test:70000");
            assertEquals(false, validate.invoke(editor));
            assertNotNull(proxy.getError());
            proxy.setText("proxy.test:81");
            payload.setText("[crlf*90000]");
            assertEquals(false, validate.invoke(editor));
            assertNotNull(payload.getError());
            assertEquals("[crlf*90000]", payload.getText().toString());
        }
    }

    private static void exerciseCustomHeader(String transport) throws Exception {
        String old = "GET /first HTTP/1.1[crlf][crlf][split]"
                + "GET /second HTTP/1.1[crlf]Upgrade: websocket[crlf][crlf]";
        String config = """
                {"protocol":"vless","settings":{"vnext":[{"address":"inner.test","port":443,
                 "users":[{"id":"test","encryption":"none"}]}]},
                 "streamSettings":{"network":"%s","security":"tls",
                 "tlsSettings":{"serverName":"inner.test","allowInsecure":false}},
                 "vortexTunnel":{"usePayload":true,"customPayload":"%s",
                 "useProxy":true,"remoteProxy":"outer.test:80"}}
                """.formatted(transport, old);
        for (int pass = 0; pass < 2; pass++) {
            Intent open = new Intent().putExtra("LABEL", "lab").putExtra("CONFIG", config);
            try (var controller = Robolectric.buildActivity(VlessActivity.class, open)) {
                VlessActivity activity = controller.get();
                activity.setTheme(R.style.Theme_VortexVPN);
                controller.create();
                assertSingleEditor(activity);
                EditText header = activity.findViewById(R.id.edit_payload);
                assertEquals(old, header.getText().toString());
                Chip payload = activity.findViewById(R.id.chip_payload);
                assertTrue(payload.isChecked());
                payload.performClick();
                assertEquals(View.GONE, activity.findViewById(R.id.layout_payload_fields).getVisibility());
                payload.performClick();
                assertEquals(View.VISIBLE, activity.findViewById(R.id.layout_payload_fields).getVisibility());
                assertEquals(old, header.getText().toString());
                var validate = ProxyActivity.class.getDeclaredMethod("validateTunnelFields");
                validate.setAccessible(true);
                assertEquals(true, validate.invoke(activity));
                var outbound = activity.buildOutboundConfig(activity.adapter);
                var vt = outbound.vortexTunnel;
                assertTrue(vt.usePayload);
                assertFalse(vt.isAcceptPayloads());
                assertEquals(old, vt.customPayload);
                assertTrue(vt.isProxyActive());
                assertEquals("outer.test:80", vt.remoteProxy);
                assertEquals(transport, outbound.streamSettings.network);
                assertEquals("tls", outbound.streamSettings.security);
                assertEquals("inner.test", outbound.streamSettings.tlsSettings.serverName);
                assertFalse(outbound.streamSettings.tlsSettings.allowInsecure);
                assertFalse(vt.allowInsecure);
                var plan = LocalTunnelEngine.buildLayerPlan("vless", transport, "tls", vt);
                assertEquals(LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE, plan.payloadKind);
                assertEquals(transport, plan.effectiveXrayNetwork);
                assertFalse(plan.engineOwnsWebSocket);
                assertFalse(plan.engineOwnsHttpUpgrade);
                assertEquals("tls", plan.effectiveXraySecurity);
                config = new Gson().toJson(outbound);
                activity.adapter.setValue("NETWORK", "tcp");
                assertEquals(old, header.getText().toString());
            }
        }
    }

    @Test public void listenerAndNativeTlsStayIndependentThroughEditsAndReloads() {
        String config = """
                {"protocol":"vless","settings":{"vnext":[{"address":"server.test","port":443,
                 "users":[{"id":"test","encryption":"none"}]}]},
                 "streamSettings":{"network":"ws","security":"tls","tlsSettings":{
                    "serverName":"inner.test","allowInsecure":false,"pinnedPeerCertSha256":"inner-pin"}},
                 "vortexTunnel":{"usePayload":true,"customPayload":"GET /first HTTP/1.1[crlf*2]",
                 "useProxy":true,"remoteProxy":"proxy.test:8443","useTls":true,
                 "sni":"outer.test","pinnedCertSha256":"outer-pin","allowInsecure":true}}
                """;
        for (int pass = 0; pass < 2; pass++) {
            Intent open = new Intent().putExtra("LABEL", "lab").putExtra("CONFIG", config);
            try (var controller = Robolectric.buildActivity(VlessActivity.class, open)) {
                var editor = controller.get();
                editor.setTheme(R.style.Theme_VortexVPN);
                controller.create();
                EditText card = editor.findViewById(R.id.edit_sni);
                android.widget.CompoundButton unsafe = editor.findViewById(R.id.switch_allow_insecure);
                var inputs = editor.adapter;
                assertEquals(pass == 0 ? "outer.test" : "", card.getText().toString());
                assertEquals(pass == 0, unsafe.isChecked());
                assertEquals(pass == 0 ? "inner.test" : "native.test", inputs.getValue("SECURITY_TLS_SNI"));
                assertEquals("False", inputs.getValue("SECURITY_TLS_ALLOW_INSECURE"));
                card.setText("changed.test");
                unsafe.setChecked(false);
                inputs.setValue("SECURITY_TLS_SNI", "native.test");
                inputs.setValue("SECURITY_TLS_ALLOW_INSECURE", "True");
                assertEquals("changed.test", card.getText().toString());
                assertFalse(unsafe.isChecked());
                inputs.setValue("SECURITY_TLS_ALLOW_INSECURE", "False");
                card.setText("");
                var saved = editor.buildOutboundConfig(inputs);
                assertEquals("native.test", saved.streamSettings.tlsSettings.serverName);
                assertEquals("inner-pin", saved.streamSettings.tlsSettings.pinnedPeerCertSha256);
                assertFalse(saved.streamSettings.tlsSettings.allowInsecure);
                assertEquals("", saved.vortexTunnel.sni);
                assertEquals("outer-pin", saved.vortexTunnel.pinnedCertSha256);
                assertFalse(saved.vortexTunnel.allowInsecure);
                config = new Gson().toJson(saved);
            }
        }
    }

    private static final String DOWNLOAD = """
            {
              "address": "download.test", "port": 8443, "security": "tls",
              "tlsSettings": {"serverName": "sni.test", "allowInsecure": false, "alpn": ["h2"]},
              "splithttpSettings": {"host": "down.test", "path": "/receive", "mode": "stream-up",
                "extra": {"noSSEHeader": true}}
            }
            """;

    @Test public void importedDownloadSurvivesManualAndJsonEditing() {
        String config = """
                {
                  "protocol": "vless",
                  "settings": {"vnext": [{"address":"server.test","port":443,
                    "users":[{"id":"test","encryption":"none"}]}]},
                  "streamSettings": {"network":"splithttp","xhttpSettings":{
                    "path":"/send","mode":"packet-up","extra":{"xPaddingBytes":"30-40"},
                    "downloadSettings":%s}}
                }
                """.formatted(DOWNLOAD);
        Intent open = new Intent().putExtra("CONFIG", config);
        try (var controller = Robolectric.buildActivity(VlessActivity.class, open)) {
            VlessActivity activity = controller.get();
            activity.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            var inputs = activity.adapter;
            assertEquals("xhttp", inputs.getValue("NETWORK"));
            for (String mode : new String[]{"Edit JSON", "Manual Input", "Edit JSON"}) {
                if (!inputs.getValue("NETWORK_XHTTP_EXTRA").equals(mode)) {
                    inputs.setValue("NETWORK_XHTTP_EXTRA", mode);
                }
                XHttpSettings up = activity.buildOutboundConfig(inputs).streamSettings.xHttpSettings;
                assertEquals("/send", up.path);
                XHttpExtraSettings extra = new Gson().fromJson(up.extra, XHttpExtraSettings.class);
                assertEquals("30-40", extra.xPaddingBytes);
                XHttpStreamSettings down = extra.downloadSettings;
                assertNotNull(down);
                assertEquals("download.test", down.address);
                assertEquals(8443, down.port.intValue());
                assertEquals("sni.test", down.tlsSettings.serverName);
                assertEquals(Boolean.FALSE, down.tlsSettings.allowInsecure);
                assertDownloadPath(down.xHttpSettings);
            }
        }
    }

    @Test public void inlineTlsEditorOnlyChangesTheSelectedSecurity() {
        var config = new JsonObject();
        config.addProperty("protocol", "xhttpstream");
        config.add("streamSettings", new Gson().fromJson(DOWNLOAD, JsonObject.class));
        Intent open = new Intent().putExtra("CONFIG", config.toString()).putExtra("INLINE", true);
        try (var controller = Robolectric.buildActivity(XHttpStreamActivity.class, open)) {
            XHttpStreamActivity activity = controller.get();
            activity.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            var inputs = activity.adapter;
            assertFalse(inputs.exists("NETWORK"));
            assertEquals("sni.test", inputs.getValue("SECURITY_TLS_SNI"));
            inputs.setValue("SECURITY_TLS_SNI", "new.test");
            var down = activity.buildOutboundConfig(inputs).streamSettings;
            assertEquals("xhttp", down.network);
            assertEquals("new.test", down.tlsSettings.serverName);
            assertEquals(Boolean.FALSE, down.tlsSettings.allowInsecure);
            assertDownloadPath(down.xHttpSettings);
            inputs.setValue("SECURITY", "none");
            var plain = activity.buildOutboundConfig(inputs).streamSettings;
            assertNull(plain.tlsSettings);
            assertDownloadPath(plain.xHttpSettings);
        }
    }

    @Test public void fallbackPathOnlyFillsMissingValues() {
        var down = new XHttpStreamSettings();
        ProxyActivity.ensureDownloadTransport(down, "/up");
        assertEquals("/up", down.xHttpSettings.path);
        down.xHttpSettings.host = "host.test";
        down.xHttpSettings.path = " ";
        ProxyActivity.ensureDownloadTransport(down, "/new");
        assertEquals("/new", down.xHttpSettings.path);
        assertEquals("host.test", down.xHttpSettings.host);
        ProxyActivity.ensureDownloadTransport(down, "/other");
        assertEquals("/new", down.xHttpSettings.path);
    }

    private static void assertDownloadPath(XHttpSettings settings) {
        assertNotNull(settings);
        assertEquals("/receive", settings.path);
        assertEquals("down.test", settings.host);
        assertEquals("stream-up", settings.mode);
        assertTrue(settings.extra.get("noSSEHeader").getAsBoolean());
    }

    private static void assertSingleEditor(Activity activity) {
        LinearLayout fields = activity.findViewById(R.id.layout_payload_fields);
        assertEquals(1, fields.getChildCount());
        assertSame(activity.findViewById(R.id.layout_payload), fields.getChildAt(0));
        assertTrue(fields.findViewById(R.id.edit_payload) instanceof EditText);
    }

    private void exercise(int layout) {
        try (var controller = Robolectric.buildActivity(Activity.class)) {
            Activity activity = controller.get();
            activity.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            activity.setContentView(layout);
            assertSingleEditor(activity);
            if (layout == R.layout.activity_proxy) return;
            PayloadModeControl mode = new PayloadModeControl(activity);
            EditText header = activity.findViewById(R.id.edit_payload);
            EditText proxy = activity.findViewById(R.id.edit_remote_proxy);
            assertEquals(VortexTunnelSettings.PAYLOAD_MODE_LEGACY, mode.selectedMode());
            assertTrue(mode.validate(false, false));
            assertFalse(mode.validate(true, true));
            assertNotNull(header.getError());
            assertNotNull(proxy.getError());
            String original = "GET / HTTP/1.1[crlf][crlf]GET /second HTTP/1.1[crlf][crlf]";
            header.setText(original);
            assertTrue(mode.validate(true, false));

            // Compatibility only: no control can select the old on-wire mode.
            VortexTunnelSettings saved = new VortexTunnelSettings();
            saved.usePayload = true;
            saved.payloadMode = VortexTunnelSettings.PAYLOAD_MODE_ACCEPT_PAYLOADS;
            Gson gson = new Gson();
            mode.restore(gson.fromJson(gson.toJson(saved), VortexTunnelSettings.class));
            assertEquals(saved.payloadMode, mode.selectedMode());
            assertEquals(original, header.getText().toString());
            assertFalse(mode.validate(true, false));
            header.setText("GET / HTTP/1.1[crlf]Host: outer.test[crlf][crlf]");
            assertTrue(mode.validate(true, false));
            proxy.setText("outer.test:80");
            assertTrue(mode.validate(true, true));
            proxy.setText("http://outer.test:8080/path");
            assertFalse(mode.validate(true, true));
            proxy.setText("http://outer.test:8080");
            assertTrue(mode.validate(true, true));
            mode.restore(null);
            assertEquals(VortexTunnelSettings.PAYLOAD_MODE_LEGACY, mode.selectedMode());
            mode.restore(gson.fromJson("{'usePayload':true}", VortexTunnelSettings.class));
            assertEquals(VortexTunnelSettings.PAYLOAD_MODE_LEGACY, mode.selectedMode());
        }
    }
}
