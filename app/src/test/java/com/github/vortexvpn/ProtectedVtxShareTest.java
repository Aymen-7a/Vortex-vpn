package com.github.vortexvpn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.VortexFileCodec;
import com.github.vortexvpn.service.sharing.VortexNativeBridge;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipInputStream;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class ProtectedVtxShareTest {
    private static final String CONFIG_SECRET = "synthetic-ssh-credential";
    private static final String TRANSFER_PASSWORD = "synthetic-transfer-passphrase";

    private static Proxy sample() {
        Proxy p = new Proxy();
        p.label = "Synthetic settings";
        p.protocol = "ssh";
        p.subscription = "none";
        p.config = "{\"protocol\":\"ssh\",\"settings\":{\"hostPort\":\"vpn.example:22\","
                + "\"username\":\"synthetic-account\",\"password\":\"" + CONFIG_SECRET + "\"}}";
        return p;
    }

    private static SharePayload decodeProtected(byte[] bytes, String password) throws Exception {
        return VortexFileCodec.decodeFromStream(null, new ByteArrayInputStream(bytes), password, true);
    }

    @Test
    public void protectedAttachmentRequiresExplicitPasswordForCredentialsAndNeverFallsBack() throws Exception {
        Proxy p = sample();
        ShareException required = assertThrows(ShareException.class,
                () -> ShareEngine.exportProtectedVtxBytes(null, List.of(p), true, null));
        assertEquals(ShareException.Code.PASSWORD_REQUIRED, required.getCode());

        byte[] encryptedTemplate = ShareEngine.exportProtectedVtxBytes(null, List.of(p), false, null);
        Set<String> entries = new HashSet<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(encryptedTemplate))) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry()) entries.add(entry.getName());
        }
        assertEquals(Set.of("manifest.json", "envelope.json"), entries);
        SharePayload opened = decodeProtected(encryptedTemplate, null);
        assertFalse(opened.includesCredentials);
        String output = opened.profiles.get(0).outboundConfig.toString();
        assertFalse(output.contains(CONFIG_SECRET));
        assertFalse(output.contains("synthetic-account"));
        assertTrue(output.contains("vpn.example:22"));
        assertTrue(p.config.contains(CONFIG_SECRET)); // source profile never mutated

        byte[] oldPlainVtx = ShareEngine.exportVtxBytes(List.of(p), false);
        assertEquals(1, VortexFileCodec.decodeFromBytes(oldPlainVtx).profiles.size());
        ShareException protectedOnly = assertThrows(ShareException.class,
                () -> decodeProtected(oldPlainVtx, null));
        assertEquals(ShareException.Code.PROTECTED_FILE_REQUIRED, protectedOnly.getCode());
    }

    @Test
    public void passwordAndFileFailureHaveNoEffectOnLaterValidImport() throws Exception {
        Proxy p = sample();
        VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
        policy.password = TRANSFER_PASSWORD;
        policy.lockConfigReadOnly = true;
        byte[] bytes = ShareEngine.exportProtectedVtxBytes(null, List.of(p), true, policy);
        String raw = new String(bytes, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(CONFIG_SECRET) || raw.contains(TRANSFER_PASSWORD));
        assertEquals(ShareException.Code.PASSWORD_REQUIRED,
                assertThrows(ShareException.class, () -> decodeProtected(bytes, null)).getCode());
        assertEquals(ShareException.Code.INVALID_PASSWORD,
                assertThrows(ShareException.class, () -> decodeProtected(bytes, "wrong-synthetic-password")).getCode());

        byte[] truncated = Arrays.copyOf(bytes, 15);
        assertThrows(ShareException.class, () -> decodeProtected(truncated, TRANSFER_PASSWORD));

        SharePayload ok = decodeProtected(bytes, TRANSFER_PASSWORD);
        assertTrue(ok.lockedReadOnly);
        assertTrue(ok.profiles.get(0).outboundConfig.toString().contains(CONFIG_SECRET));
    }

    @Test
    public void confirmedBuildParameterFailureBlocksOnlyEncryptedOperations() throws Exception {
        Proxy p = sample();
        byte[] protectedFile = ShareEngine.exportProtectedVtxBytes(null, List.of(p), false, null);
        byte[] legacyTemplate = ShareEngine.exportVtxBytes(List.of(p), false);
        String originalConfig = p.config;
        try {
            VortexNativeBridge.setSimulatedConstantTamperMaskForTest(0x10);
            VortexCryptoEngine.init(null);
            assertEquals(ShareException.Code.INTEGRITY_CHECK_FAILED,
                    assertThrows(ShareException.class,
                            () -> ShareEngine.exportProtectedVtxBytes(null, List.of(p), false, null)).getCode());
            assertEquals(ShareException.Code.INTEGRITY_CHECK_FAILED,
                    assertThrows(ShareException.class, () -> decodeProtected(protectedFile, null)).getCode());
            assertEquals(1, VortexFileCodec.decodeFromBytes(legacyTemplate).profiles.size());
            assertEquals(originalConfig, p.config);
        } finally {
            VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
            VortexCryptoEngine.init(null);
        }
        assertEquals(1, decodeProtected(protectedFile, null).profiles.size());
    }

    @Test
    public void omissionRemovesFreeFormCredentialsAndInlineKeys() {
        Proxy p = sample();
        p.config = p.config.substring(0, p.config.length() - 1)
                + ",\"vortexTunnel\":{\"usePayload\":true,\"customPayload\":\"synthetic-header\","
                + "\"remoteProxy\":\"https://user:synthetic-proxy-secret@proxy.example:8080?token=synthetic-token\"}}";
        String output = SharePayload.fromSingleProxy(p, false).profiles.get(0).outboundConfig.toString();
        assertFalse(output.contains("synthetic-"));
        assertTrue(output.contains("proxy.example:8080"));
        Proxy ovpn = new Proxy();
        ovpn.protocol = "openvpn";
        ovpn.label = "Synthetic OpenVPN";
        String raw = "client\nremote vpn.example 1194\n"
                + "<tls-crypt-v2>\nsynthetic-inline-key\n</tls-crypt-v2>\n"
                + "auth-user-pass synthetic-path\n";
        String template = SharePayload.sanitizeOvpnExternalPaths(raw, false);
        assertFalse(template.contains("synthetic"));
        assertTrue(template.contains("remote vpn.example"));
    }
}
