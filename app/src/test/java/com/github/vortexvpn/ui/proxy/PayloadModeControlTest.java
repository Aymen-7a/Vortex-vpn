package com.github.vortexvpn.ui.proxy;

import static org.junit.Assert.*;

import android.app.Activity;
import android.content.Intent;
import android.view.View;
import android.widget.EditText;
import android.widget.RadioGroup;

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
            exerciseSingleHeaderPreset(transport);
        }
    }
    @Test public void sshEditor() { exercise(R.layout.activity_ssh); }
    @Test public void openVpnEditor() { exercise(R.layout.activity_openvpn); }

    private static void exerciseSingleHeaderPreset(String transport) throws Exception {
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
            Intent open = new Intent().putExtra("INLINE", true).putExtra("CONFIG", config);
            try (var controller = Robolectric.buildActivity(VlessActivity.class, open)) {
                VlessActivity activity = controller.get();
                activity.setTheme(R.style.Theme_VortexVPN);
                controller.create();
                View preset = activity.findViewById(R.id.payload_single_header);
                EditText header = activity.findViewById(R.id.edit_payload);
                RadioGroup group = activity.findViewById(R.id.payload_mode);
                assertEquals(View.VISIBLE, preset.getVisibility());
                if (pass == 0) {
                    assertEquals(R.id.payload_mode_legacy, group.getCheckedRadioButtonId());
                    assertEquals(old, header.getText().toString());
                    preset.performClick();
                    assertEquals(R.id.payload_mode_accept, group.getCheckedRadioButtonId());
                    preset.performClick();
                    assertEquals(R.id.payload_mode_legacy, group.getCheckedRadioButtonId());
                    assertEquals(old, header.getText().toString());
                    preset.performClick();
                    group.check(R.id.payload_mode_legacy);
                    assertEquals(old, header.getText().toString());
                    preset.performClick();
                }
                var outbound = activity.buildOutboundConfig(activity.adapter);
                var vt = outbound.vortexTunnel;
                assertTrue(vt.isAcceptPayloads());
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
                var engine = new LocalTunnelEngine(null, vt, "inner.test", 443, transport, "inner.test", "/inner");
                var request = engine.buildFormattedPayload(vt.customPayload, "inner.test", 443, "", null, plan.payloadKind);
                assertEquals(1, request.expectedResponses);
                assertEquals("CONNECT inner.test:443 HTTP/1.1\r\nHost: inner.test:443\r\n\r\n", request.payload);
                config = new Gson().toJson(outbound);
                activity.adapter.setValue("NETWORK", "tcp");
                assertEquals(View.GONE, preset.getVisibility());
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

    private void exercise(int layout) {
        try (var controller = Robolectric.buildActivity(Activity.class)) {
            Activity activity = controller.get();
            activity.setTheme(R.style.Theme_VortexVPN);
            controller.create();
            activity.setContentView(layout);
            if (layout != R.layout.activity_proxy) assertNull(activity.findViewById(R.id.payload_single_header));
            PayloadModeControl mode = new PayloadModeControl(activity);
            RadioGroup group = activity.findViewById(R.id.payload_mode);
            EditText header = activity.findViewById(R.id.edit_payload);
            EditText proxy = activity.findViewById(R.id.edit_remote_proxy);
            View hint = activity.findViewById(R.id.payload_mode_accept_hint);
            assertEquals(VortexTunnelSettings.PAYLOAD_MODE_LEGACY, mode.selectedMode());
            assertEquals(View.GONE, hint.getVisibility());
            group.check(R.id.payload_mode_accept);
            assertEquals(View.VISIBLE, hint.getVisibility());
            assertTrue(mode.validate(false, false));
            assertFalse(mode.validate(true, true));
            assertNotNull(header.getError());
            assertNotNull(proxy.getError());
            header.setText("GET / HTTP/1.1[crlf][crlf]GET /second HTTP/1.1[crlf][crlf]");
            assertFalse(mode.validate(true, false));
            header.setText("GET / HTTP/1.1[crlf]Host: outer.test[crlf][crlf]");
            assertTrue(mode.validate(true, false));
            proxy.setText("outer.test:80");
            assertTrue(mode.validate(true, true));
            proxy.setText("http://outer.test:8080/path");
            assertFalse(mode.validate(true, true));
            proxy.setText("http://outer.test:8080");
            assertTrue(mode.validate(true, true));

            VortexTunnelSettings saved = new VortexTunnelSettings();
            saved.usePayload = true;
            saved.payloadMode = mode.selectedMode();
            assertTrue(saved.isAcceptPayloads());
            mode.restore(null);
            assertEquals(R.id.payload_mode_legacy, group.getCheckedRadioButtonId());
            Gson gson = new Gson();
            mode.restore(gson.fromJson(gson.toJson(saved), VortexTunnelSettings.class));
            assertEquals(R.id.payload_mode_accept, group.getCheckedRadioButtonId());
            assertEquals(View.VISIBLE, hint.getVisibility());
            mode.restore(gson.fromJson("{\"usePayload\":true}", VortexTunnelSettings.class));
            assertFalse(mode.isAcceptSelected());
            assertEquals(View.GONE, hint.getVisibility());
        }
    }
}
