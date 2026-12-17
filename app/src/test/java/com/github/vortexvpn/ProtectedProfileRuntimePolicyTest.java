package com.github.vortexvpn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.BackupManager;
import com.github.vortexvpn.service.sharing.ImportManager;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.SecureTimeKeeper;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.VortexFileCodec;
import com.github.vortexvpn.service.sharing.VortexNativeBridge;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.util.List;
import java.util.TimeZone;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class ProtectedProfileRuntimePolicyTest {
    private static Proxy sample() {
        Proxy p = new Proxy();
        p.label = "Synthetic stored profile";
        p.protocol = "ssh";
        p.subscription = "none";
        p.config = "{\"protocol\":\"ssh\",\"settings\":{\"hostPort\":\"vpn.example:22\","
                + "\"username\":\"synthetic-account\",\"password\":\"synthetic-profile-secret\"}}";
        return p;
    }

    @Test
    public void expiryIsAbsoluteAndRecheckedAfterPreviewAndBeforeRuntimeParse() throws Exception {
        TimeZone previous = TimeZone.getDefault();
        long before = Math.max(System.currentTimeMillis(), VortexNativeBridge.getCompiledBuildTimestampMillis()) + 60000L;
        SecureTimeKeeper.setSimulatedWallClockAndRestartForTest(before);
        try {
            Proxy source = sample();
            long expires = before + 60000L;
            VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
            policy.encrypt = true;
            policy.lockConfigReadOnly = true;
            policy.expiresAtMillis = expires;
            byte[] archive = ShareEngine.exportProtectedVtxBytes(null, List.of(source), false, policy);
            ImportPreview preview = ShareEngine.inspectArchiveStream(
                    null, new ByteArrayInputStream(archive), null, List.of());
            String sealed = preview.items.get(0).incomingProxy.config;
            Gson gson = new Gson();
            assertEquals("ssh", LockedProfileVault.<JsonObject>unsealAndParseWithGson(null, gson, sealed, JsonObject.class)
                    .get("protocol").getAsString());
            TimeZone.setDefault(TimeZone.getTimeZone("Pacific/Honolulu"));
            SecureTimeKeeper.setSimulatedWallClockAndRestartForTest(expires);
            assertTrue(LockedProfileVault.isExpired(null, sealed));
            assertTrue(assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class,
                    () -> LockedProfileVault.unsealAndParseWithGson(null, gson, sealed, JsonObject.class)).expired);
            assertEquals(ShareException.Code.PROFILE_EXPIRED,
                    assertThrows(ShareException.class, () -> ImportManager.commitPreviewToDatabase(
                            null, preview, ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL, true)).getCode());
            assertEquals(ShareException.Code.PROFILE_EXPIRED,
                    assertThrows(ShareException.class, () -> VortexFileCodec.decodeFromBytes(null, archive, null)).getCode());
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Tokyo"));
            assertTrue(LockedProfileVault.isExpired(null, sealed));
        } finally {
            TimeZone.setDefault(previous);
            SecureTimeKeeper.resetForTest(null);
        }
    }

    @Test
    public void profileMarkerWithoutAnAuthenticatedVaultIsNeverExecutedAsPlainSettings() {
        Gson gson = new Gson();
        String syntheticPrivateValue = "synthetic-private-profile-value";
        String malformed = "{\"protocol\":\"ssh\",\"vortexExpiresAt\":42,\"settings\":{\"password\":\""
                + syntheticPrivateValue + "\"}}";
        assertTrue(LockedProfileVault.isLockedConfig(malformed));
        LockedProfileVault.ProtectedProfileUnavailable refusal =
                assertThrows(LockedProfileVault.ProtectedProfileUnavailable.class,
                        () -> LockedProfileVault.unsealAndParseWithGson(null, gson, malformed, JsonObject.class));
        assertFalse(refusal.expired);
        assertEquals("Protected profile could not be authenticated.", refusal.getMessage());
        assertFalse(refusal.getMessage().contains(syntheticPrivateValue));
        assertEquals(null, refusal.getCause());
        assertEquals("ssh", LockedProfileVault.<JsonObject>unsealAndParseWithGson(null, gson, sample().config, JsonObject.class)
                .get("protocol").getAsString());
    }

    @Test
    public void backupSecretsRequirePasswordAndWrongPasswordDoesNotMutateSource() throws Exception {
        Proxy p = sample();
        BackupManager.BackupOptions options = new BackupManager.BackupOptions();
        options.includeCredentials = true;
        options.includeSubscriptions = false;
        options.includeRules = false;
        options.includeDns = false;
        assertEquals(ShareException.Code.PASSWORD_REQUIRED,
                assertThrows(ShareException.class,
                        () -> BackupManager.encodeProtectedBackup(null, List.of(p), options)).getCode());
        options.securityPolicy.password = "synthetic-backup-passphrase";
        byte[] bytes = BackupManager.encodeProtectedBackup(null, List.of(p), options);
        assertEquals("", options.securityPolicy.password);
        assertEquals(ShareException.Code.INVALID_PASSWORD,
                assertThrows(ShareException.class,
                        () -> VortexFileCodec.decodeFromBytes(null, bytes, "wrong-synthetic-password")).getCode());
        SharePayload restored = VortexFileCodec.decodeFromBytes(null, bytes, "synthetic-backup-passphrase");
        assertTrue(restored.profiles.get(0).outboundConfig.toString().contains("synthetic-profile-secret"));
        assertTrue(p.config.contains("synthetic-profile-secret"));
    }

    @Test
    public void protectedDiagnosticsNeverPublishFreeFormValues() {
        VortexLogManager.clear();
        try {
            VortexLogManager.setProtectedSessionLogging(true);
            VortexLogManager.log("synthetic-private-label", "synthetic-profile-secret");
            VortexLogManager.DiagnosticRecord record = new VortexLogManager.DiagnosticRecord();
            record.reconnectReason = "synthetic-profile-secret";
            VortexLogManager.logDiagnostics(record);
            VortexLogManager.logError("synthetic-private-name", VortexLogManager.ErrorCode.PROTECTED_PROFILE_EXPIRED,
                    "synthetic-profile-secret");
            assertEquals("PROTECTED_PROFILE_EXPIRED", VortexLogManager.getLastErrorMessage());
            assertFalse(VortexLogManager.getAllLogsAsText().contains("synthetic-"));
            assertEquals(null, VortexLogManager.getLastDiagnosticRecord());
            assertFalse(VortexLogManager.ErrorCode.PROTECTED_PROFILE_EXPIRED.isRetryable());
        } finally {
            VortexLogManager.setProtectedSessionLogging(false);
            VortexLogManager.clear();
        }
    }
}
