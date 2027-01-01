package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import android.content.Intent;
import android.widget.CompoundButton;
import android.widget.EditText;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.ui.proxy.OpenVpnActivity;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class OpenVpnProxyTest {
    private static final String PROXY = "http-proxy vpn.test 80";
    private static final String RAW = "client\ndev tun\nproto tcp\nremote vpn.test 80\n" + PROXY
            + "\n<ca>TEST</ca>\n<auth-user-pass>\nuser\nfixture\n</auth-user-pass>\n";

    private static OpenVpnProfile prepare(String text) throws IOException {
        var settings = new OpenVpnSettings();
        settings.ovpnConfig = text;
        return OpenVpnProfile.prepare(settings);
    }

    private static Outbound<OpenVpnSettings> decode(Proxy proxy) {
        return new Gson().fromJson(proxy.config, new TypeToken<Outbound<OpenVpnSettings>>() {}.getType());
    }

    private static ActivityController<OpenVpnActivity> editor(String config) {
        var controller = Robolectric.buildActivity(OpenVpnActivity.class,
                new Intent().putExtra("INLINE", true).putExtra("CONFIG", config));
        controller.get().setTheme(R.style.Theme_VortexVPN);
        return controller.setup();
    }

    private static Proxy snapshot(OpenVpnActivity editor) throws Exception {
        var method = OpenVpnActivity.class.getDeclaredMethod("buildOpenVpnProxySnapshot");
        method.setAccessible(true);
        return (Proxy) method.invoke(editor);
    }

    @Test public void fileProxyDoesNotTriggerConfigInvalid() throws Exception {
        var profile = prepare(RAW);
        assertEquals("vpn.test", profile.host);
        assertEquals(80, profile.port);
        assertTrue(profile.profile.contains("remote-cert-tls server\n"));
        assertTrue(profile.profile.contains("remote vpn.test 80\n"));
        assertFalse(profile.profile.contains("http-proxy"));
        var settings = profile.resolveTunnel(null);
        assertTrue(settings.isProxyActive());
        assertFalse(settings.allowInsecure);
        assertEquals("vpn.test:80", settings.remoteProxy);
        assertNotNull(settings.openVpnHttpProxy);
    }

    @Test public void rawImportReflectsHttpProxy() throws Exception {
        var row = ShareEngine.inspectText(RAW, List.of()).items.get(0).incomingProxy;
        assertFalse(row.config.contains("openVpnHttpProxy"));
        var imported = decode(row);
        assertEquals("vpn.test:80", imported.vortexTunnel.remoteProxy);
        assertEquals("vpn.test:80", imported.settings.remoteHostPort);
        assertTrue(imported.vortexTunnel.isProxyActive());
        assertFalse(imported.vortexTunnel.allowInsecure);
        assertTrue(ShareEngine.exportOvpnFileContent(row, false).contains(PROXY));
        assertFalse(ShareEngine.exportOvpnFileContent(row, false).contains("fixture"));
    }

    @Test public void editorDisplaysTheFileProxy() throws Exception {
        try (var controller = editor(null)) {
            var activity = controller.get();
            var apply = OpenVpnActivity.class.getDeclaredMethod("applyParsedOvpn", String.class);
            apply.setAccessible(true);
            apply.invoke(activity, RAW);
            assertTrue(activity.<CompoundButton>findViewById(R.id.chip_proxy).isChecked());
            var field = activity.<EditText>findViewById(R.id.edit_remote_proxy);
            assertEquals("vpn.test:80", field.getText().toString());
            apply.invoke(activity, RAW.replace(PROXY, "http-proxy next.test 443"));
            assertEquals("next.test:443", field.getText().toString());
            apply.invoke(activity, RAW.replace(PROXY, ""));
            assertEquals("", field.getText().toString());
            assertFalse(activity.<CompoundButton>findViewById(R.id.chip_proxy).isChecked());
        }
    }

    @Test public void tlsKeepsTheFileConnectAndServerIdentity() throws Exception {
        var original = new Outbound<OpenVpnSettings>();
        var draft = new VortexTunnelSettings();
        draft.useTls = true;
        draft.allowInsecure = false;
        draft.sni = "outer.test";
        draft.verifyPeerCertByName = "outer.test";
        draft.pinnedCertSha256 = "fixture-pin";
        draft.normalizeAndMigrate();
        assertEquals(Boolean.FALSE, draft.proxyEnabled);
        original.vortexTunnel = prepare(RAW).resolveTunnel(draft);
        var plan = LocalTunnelEngine.buildLayerPlan("openvpn", "openvpn", "none", original.vortexTunnel);
        var active = VortexVpnService.prepareEffectiveTunnelSettings(original, plan);
        assertTrue(active.useProxy && active.useTls);
        assertNotNull(active.openVpnHttpProxy);
        assertEquals("outer.test", active.sni);
        assertEquals("outer.test", active.verifyPeerCertByName);
        assertEquals("fixture-pin", active.pinnedCertSha256);
        assertFalse(active.allowInsecure);
    }

    @Test public void payloadOwnsTheExchangeWithOrWithoutOuterTls() throws Exception {
        var profile = prepare(RAW);
        for (boolean tls : new boolean[]{false, true}) {
            var tunnel = profile.resolveTunnel(null);
            tunnel.useTls = tls;
            tunnel.usePayload = true;
            tunnel.customPayload = "GET / HTTP/1.1[crlf]Host: outer.test[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
            var active = profile.resolveTunnel(tunnel);
            var plan = LocalTunnelEngine.buildLayerPlan("openvpn", "openvpn", "none", active);
            assertTrue(plan.useProxy && plan.usePayload);
            assertEquals(tls, plan.useTls);
            assertEquals("vpn.test:80", active.remoteProxy);
            assertNull(active.openVpnHttpProxy);
        }
    }

    @Test public void proxyOptionsAreUsedOnceAndNeverReachTheNativeProfile() throws Exception {
        String text = RAW.replace(PROXY, "--http-proxy\t\"2001:db8::1\" '8080' none # note\n"
                + "http-proxy-retry\nhttp-proxy-option VERSION 1.0\n"
                + "http-proxy-option AGENT \"Sample App\"\nhttp-proxy-option CUSTOM-HEADER Accept \"*/*\"");
        var profile = prepare(text);
        var tunnel = profile.resolveTunnel(null);
        assertEquals("[2001:db8::1]:8080", tunnel.remoteProxy);
        assertEquals("CONNECT vpn.test:80 HTTP/1.0\r\nHost: vpn.test:80\r\n"
                        + "User-Agent: Sample App\r\naccept: */*\r\n\r\n",
                tunnel.openVpnHttpProxy.connectRequest("vpn.test:80", "Default"));
        assertFalse(profile.profile.contains("http-proxy"));
        assertFalse(new Gson().toJson(profile).contains("Sample App"));
        assertFalse(new Gson().toJson(tunnel).contains("Sample App"));
    }

    @Test public void badEndpointAuthenticationOrUdpNeverFallThroughToDirect() throws Exception {
        for (String invalid : List.of(PROXY + "\n" + PROXY, PROXY + " /tmp/auth", PROXY + " auto",
                "http-proxy user:pass@vpn.test 80", "http-proxy a/b 80", "http-proxy [abc::xyz] 80",
                "http-proxy vpn.test 0", "http-proxy vpn.test 65536", "http-proxy missing.test",
                "http-proxy-retry", PROXY + "\nhttp-proxy-retry\nhttp-proxy-retry",
                PROXY + "\nhttp-proxy-user-pass file", "http-proxy-option VERSION 1.1")) {
            var text = RAW.replace(PROXY, invalid);
            assertTrue(OvpnParser.parse(text).invalidProxy);
            assertThrows(IOException.class, () -> prepare(text));
            assertThrows(ShareException.class, () -> ShareEngine.inspectText(text, List.of()));
        }
        assertThrows(IOException.class, () -> prepare(RAW.replace("proto tcp", "proto udp")));
        assertThrows(IOException.class, () -> prepare(RAW.replace("<ca>TEST</ca>", "")));
        assertThrows(IOException.class, () -> prepare(RAW + "remote-cert-tls client\n"));
        assertThrows(IOException.class, () -> prepare(RAW + "socks-proxy vpn.test 80\n"));
        assertThrows(IOException.class, () -> prepare(RAW + "up script\n"));
    }

    @Test public void rejectConflictingOrUnsafeProxyHeaders() {
        for (String option : List.of("VERSION 2.0", "AGENT \"a\\r\\nb\"", "AGENT \"bad\rb\"",
                "AGENT \"bad\nb\"", "AGENT abc\nhttp-proxy-option CUSTOM-HEADER User-Agent second",
                "CUSTOM-HEADER Host other.test", "CUSTOM-HEADER Transfer-Encoding chunked",
                "CUSTOM-HEADER Content-Length 100", "CUSTOM-HEADER Proxy-Authorization secret",
                "CUSTOM-HEADER X-Forwarded-Host other.test", "CUSTOM-HEADER Cookie private",
                "CUSTOM-HEADER Accept ok\nhttp-proxy-option CUSTOM-HEADER ACCEPT again")) {
            var error = assertThrows(IOException.class, () -> prepare(RAW + "http-proxy-option " + option));
            assertFalse(error.getMessage().contains(option));
        }
    }

    @Test public void editingTheRawDirectivePreservesExplicitOverrideAndTlsChecks() throws Exception {
        var saved = decode(ShareEngine.inspectText(RAW, List.of()).items.get(0).incomingProxy);
        saved.vortexTunnel.useTls = true;
        saved.vortexTunnel.pinnedCertSha256 = "fixture-pin";
        saved.vortexTunnel.verifyPeerCertByName = "outer.test";
        try (var controller = editor(new Gson().toJson(saved))) {
            var activity = controller.get();
            activity.<EditText>findViewById(R.id.edit_remote_proxy).setText("manual.test:443");
            activity.<EditText>findViewById(R.id.edit_ovpn_raw_config).setText(RAW.replace(PROXY,
                    "http-proxy file.test 8080\nhttp-proxy-option AGENT file-agent"));
            var row = snapshot(activity);
            var edited = decode(row);
            var active = OpenVpnProfile.prepare(edited.settings).resolveTunnel(edited.vortexTunnel);
            assertEquals("manual.test:443", active.remoteProxy);
            assertNull(active.openVpnHttpProxy);
            assertEquals("fixture-pin", active.pinnedCertSha256);
            assertEquals("outer.test", active.verifyPeerCertByName);
            var exported = ShareEngine.exportOvpnFileContent(row, true);
            assertTrue(exported.contains("http-proxy manual.test 443"));
            assertFalse(exported.contains("file.test"));
            assertFalse(exported.contains("file-agent"));
        }
    }

    @Test public void exportNeverRewritesInlineTextOrEmbedsProxyCredentials() throws Exception {
        var tunnel = new VortexTunnelSettings();
        tunnel.useProxy = true;
        tunnel.remoteProxy = "http://[2001:db8::1]:3128";
        String text = RAW.replace("fixture", "http-proxy quoted.test 123").replace("\n", "\r\n");
        var exported = OpenVpnHttpProxy.forExport(text, false, tunnel);
        assertTrue(exported.contains("http-proxy [2001:db8::1] 3128"));
        assertEquals("http-proxy quoted.test 123", OvpnParser.parse(exported).password);
        tunnel.remoteProxy = "http://user:secret@manual.test:443";
        assertThrows(IOException.class, () -> OpenVpnHttpProxy.forExport(text, false, tunnel));
    }

    @Test public void explicitDisableSurvivesReopeningAndBackup() throws Exception {
        Proxy row;
        try (var controller = editor(null)) {
            var activity = controller.get();
            activity.<EditText>findViewById(R.id.edit_ovpn_raw_config).setText(RAW);
            assertTrue(decode(snapshot(activity)).vortexTunnel.isProxyActive());
            activity.<CompoundButton>findViewById(R.id.chip_proxy).setChecked(false);
            row = snapshot(activity);
        }
        assertTrue(decode(row).settings.ignoreFileProxy);
        assertFalse(ShareEngine.exportOvpnFileContent(row, true).contains("http-proxy"));
        var archive = new ByteArrayInputStream(ShareEngine.exportVtxBytes(List.of(row), true));
        var restored = ShareEngine.inspectArchiveStream(archive, List.of()).items.get(0).incomingProxy;
        try (var controller = editor(restored.config)) {
            var activity = controller.get();
            var chip = activity.<CompoundButton>findViewById(R.id.chip_proxy);
            assertFalse(chip.isChecked());
            var saved = decode(snapshot(activity));
            assertTrue(saved.settings.ovpnConfig.contains(PROXY));
            assertFalse(OpenVpnProfile.prepare(saved.settings).resolveTunnel(saved.vortexTunnel).isProxyActive());
            chip.setChecked(true);
            var enabled = decode(snapshot(activity));
            assertNotNull(OpenVpnProfile.prepare(enabled.settings).resolveTunnel(enabled.vortexTunnel).openVpnHttpProxy);
        }
    }

    @Test public void singleVersionLabelForTestAndStableBuilds() {
        assertTrue(BuildConfig.VERSION_LABEL.matches("[1-9][0-9]*(\\.[1-9][0-9]*)?"));
        assertEquals(BuildConfig.VERSION_NAME.replaceFirst("-debug$", ""), BuildConfig.VERSION_LABEL);
    }
}
