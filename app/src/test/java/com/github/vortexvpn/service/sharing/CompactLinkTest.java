package com.github.vortexvpn.service.sharing;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.*;

import android.app.Application;
import android.util.Base64;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.List;
import java.util.Random;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class,
        shadows = {ShadowDeviceVaultKey.class, ShadowInstalledSigner.class},
        instrumentedPackages = "com.github.vortexvpn.service.sharing.identity")
public class CompactLinkTest {
    private static Proxy sample(int size) {
        byte[] fixture = new byte[size];
        new Random(212L).nextBytes(fixture);
        var outbound = new Outbound<OpenVpnSettings>();
        outbound.protocol = "openvpn";
        outbound.vortexTunnel = new VortexTunnelSettings();
        outbound.settings = new OpenVpnSettings();
        outbound.settings.remoteHostPort = "example.invalid:443";
        outbound.settings.ovpnConfig = "client\ndev tun\nproto tcp\nremote example.invalid 443\n"
                + "<ca>\n" + java.util.Base64.getMimeEncoder(64, new byte[]{10}).encodeToString(fixture)
                + "\n</ca>\n";
        Proxy profile = new Proxy();
        profile.protocol = "openvpn";
        profile.label = "ملف تجريبي";
        profile.note = "Test 🌏";
        profile.subscription = "none";
        profile.config = new Gson().toJson(outbound);
        return profile;
    }

    /** Manufacture the previous public format using only the disposable test publisher. */
    private static String legacy(Proxy proxy, SecurityPolicy policy) throws Exception {
        var payload = SharePayload.fromSingleProxy(proxy, true).forProtectedExport(null, policy);
        var gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().disableHtmlEscaping().create();
        byte[] data = VortexLinkCodec.deflateRaw(gson.toJson(payload).getBytes(UTF_8));
        var envelope = VortexCryptoEngine.encrypt(null, data, policy, VortexCryptoEngine.CONTEXT_CONFIG,
                payload.createdAt, payload.expiresAtMillis);
        return VortexLinkCodec.V1_ENCRYPTED_PREFIX + Base64.encodeToString(envelope.toBytes(),
                Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    @Test public void compactOpenVpnMovesBelowTheMessageLimitWithoutLosingFields() throws Exception {
        Proxy p = sample(2450);
        try (SecurityPolicy policy = new SecurityPolicy()) {
            policy.lockConfigReadOnly = true;
            String old = legacy(p, policy);
            var current = ShareEngine.exportSmartLink(null, p, true, policy);
            assertTrue(old.length() > VortexLinkCodec.MAX_ENCRYPTED_MESSAGE_LENGTH);
            assertTrue(current.link.startsWith(VortexLinkCodec.V2_ENCRYPTED_PREFIX));
            assertTrue(current.fitsInPracticalUrl);
            assertFalse(current.fitsInQrCode);
            var restored = ShareEngine.parseAnyText(current.link);
            assertTrue(restored.protectedImport && restored.lockedReadOnly);
            assertEquals(p.note, restored.profiles.get(0).note);
            assertTrue(ShareValidator.areProxiesEquivalent(p, restored.toProxies().get(0)));
        }
    }

    @Test public void bothGenerationsCanBePastedAcrossManyLinesWithoutMergingProfiles() throws Exception {
        Proxy p = sample(6600);
        try (SecurityPolicy policy = new SecurityPolicy()) {
            policy.lockConfigReadOnly = true;
            String old = legacy(p, policy);
            String current = ShareEngine.exportSmartLink(null, p, true, policy).link;
            String paste = "1.4  " + old.substring(0, 4096) + "\r\n \t" + old.substring(4096) + "\n\n"
                    + current.substring(0, 4096) + "\n" + current.substring(4096, 8192) + "\r" + current.substring(8192);
            assertEquals(List.of(old, current), ShareLinkRegistry.extractShareUrisFromText(paste));
            var parsed = ShareEngine.parseAnyText(paste);
            assertEquals(2, parsed.profiles.size());
            assertTrue(parsed.lockedReadOnly && parsed.protectedImport);
            for (Proxy profile : parsed.toProxies()) assertTrue(ShareValidator.areProxiesEquivalent(p, profile));
            String ordinary = VortexLinkCodec.encode(SharePayload.fromSingleProxy(p, true));
            assertEquals(List.of(current, ordinary), ShareLinkRegistry.extractShareUrisFromText(
                    current + "\nشرح الإعداد\n" + ordinary + "\nEND"));
        }
    }

    @Test public void compactPasswordExpiryAndCredentialSelectionSurvivePaste() throws Exception {
        try (SecurityPolicy policy = new SecurityPolicy()) {
            policy.password = "وقت الاختبار";
            policy.lockConfigReadOnly = true;
            policy.expiresAtMillis = System.currentTimeMillis() + 86_400_000L;
            String url = ShareEngine.exportSmartLink(null, sample(128), false, policy).link;
            String paste = url.substring(0, 90) + "\r\n" + url.substring(90);
            assertEquals(ShareException.Code.INVALID_PASSWORD, assertThrows(ShareException.class,
                    () -> ShareEngine.parseAnyText(null, paste, "different")).getCode());
            var got = ShareEngine.parseAnyText(null, paste, policy.password);
            assertFalse(got.includesCredentials);
            assertNull(got.profiles.get(0).note);
            assertTrue(got.lockedReadOnly);
            assertEquals(policy.expiresAtMillis, got.expiresAtMillis);
        }
    }

    @Test public void malformedAndOverlongPartsDoNotProducePartialImports() throws Exception {
        try (SecurityPolicy policy = new SecurityPolicy()) {
            policy.encrypt = true;
            String url = ShareEngine.exportSmartLink(null, sample(32), true, policy).link;
            assertThrows(ShareException.class, () -> ShareEngine.parseAnyText(url.substring(0, url.length() - 6)));
            assertThrows(ShareException.class, () -> ShareEngine.parseAnyText(url.replace("/v2e/", "/v1e/")));
            String old = legacy(sample(32), policy);
            assertThrows(ShareException.class, () -> ShareEngine.parseAnyText(old.replace("/v1e/", "/v2e/")));
            String oversized = url + "\n" + "A".repeat(VortexLinkCodec.MAX_IMPORT_URL_LENGTH);
            assertEquals(ShareException.Code.SIZE_LIMIT_EXCEEDED,
                    assertThrows(ShareException.class, () -> ShareEngine.parseAnyText(oversized)).getCode());
        }
    }

    @Test public void fileStillSupportsValidProfilesAboveTheJsonLinkLimit() throws Exception {
        Proxy p = sample(0);
        p.config = "{\"protocol\":\"openvpn\",\"settings\":{\"ovpnConfig\":\""
                + "x".repeat(VortexLinkCodec.MAX_URL_DECOMPRESSED_BYTES) + "\"}}";
        try (SecurityPolicy policy = new SecurityPolicy()) {
            policy.lockConfigReadOnly = true;
            assertEquals(ShareException.Code.SIZE_LIMIT_EXCEEDED, assertThrows(ShareException.class,
                    () -> ShareEngine.exportSmartLink(null, p, true, policy)).getCode());
            var file = ShareEngine.exportVtxBytes(null, List.of(p), true, policy);
            var got = VortexFileCodec.decodeFromBytes(file);
            assertTrue(got.lockedReadOnly && got.protectedImport);
            assertEquals(VortexLinkCodec.MAX_URL_DECOMPRESSED_BYTES, got.profiles.get(0).outboundConfig
                    .getAsJsonObject("settings").get("ovpnConfig").getAsString().trim().length());
        }
    }

    @Test public void messageLimitIsSeparateFromQrAndImportLimits() {
        String prefix = VortexLinkCodec.V2_ENCRYPTED_PREFIX;
        String link = prefix + "x".repeat(4000 - prefix.length());
        assertTrue(new VortexLinkCodec.EncodedLinkResult(link, 0, 0).fitsInPracticalUrl());
        assertFalse(new VortexLinkCodec.EncodedLinkResult(link + "x", 0, 0).fitsInPracticalUrl());
        assertTrue(new VortexLinkCodec.EncodedLinkResult("x".repeat(8192), 0, 0).fitsInPracticalUrl());
        assertTrue(new VortexLinkCodec.EncodedLinkResult("x".repeat(2400), 0, 0).fitsInQrCode());
        assertFalse(new VortexLinkCodec.EncodedLinkResult("x".repeat(2401), 0, 0).fitsInQrCode());
        assertEquals(32768, VortexLinkCodec.MAX_IMPORT_URL_LENGTH);
    }

    @Test public void dictionaryIsFrozenAndNoVortexLinkIsLogged() {
        assertEquals("b5ae319f75a789ca09abd88e273e28e8cdd0c8ed9a707a506b195db3bed6f8ef",
                ShareValidator.sha256Hex(LinkDictionary.V2.getBytes(UTF_8)));
        for (String version : List.of("v1", "v1e", "V2E")) {
            assertEquals("[REDACTED_PROTECTED_PROFILE]",
                    VortexLogManager.redactSensitive("link VortexVPN://import/" + version + "/sample"));
        }
    }
}
