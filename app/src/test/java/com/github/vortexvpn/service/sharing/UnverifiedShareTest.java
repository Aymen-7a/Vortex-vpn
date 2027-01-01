package com.github.vortexvpn.service.sharing;

import static org.junit.Assert.*;

import android.app.Application;

import com.github.vortexvpn.database.Proxy;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.util.List;

/** No installed signer is provided by this test. Only protected operations should be unavailable. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class)
public class UnverifiedShareTest {
    @Test public void plainDocumentsAndLinksWorkWhileProtectedExportsAndSealingAreUnavailable() throws Exception {
        var p = new Proxy();
        p.label = "Template";
        p.protocol = "ssh";
        p.subscription = "none";
        p.config = "{\"protocol\":\"ssh\",\"settings\":{\"address\":\"demo.invalid\"}}";
        byte[] file = ShareEngine.exportVtxBytes(List.of(p), true);
        String link = ShareEngine.exportSmartLink(p, true).link;
        assertEquals(p.label, VortexFileCodec.decodeFromBytes(file).profiles.get(0).label);
        assertEquals(p.label, ShareEngine.parseAnyText(link).profiles.get(0).label);

        var options = new BackupManager.BackupOptions();
        options.securityPolicy.lockConfigReadOnly = true;
        var out = new ByteArrayOutputStream();
        var unavailable = ShareException.Code.PROTECTED_BUILD_UNAVAILABLE;
        assertEquals(unavailable, assertThrows(ShareException.class, () ->
                BackupManager.writeVtxBackupToStream(null, List.of(p), options, out)).getCode());
        assertEquals(0, out.size());
        assertEquals(unavailable, assertThrows(ShareException.class, () ->
                ShareEngine.exportSmartLink(null, p, true, options.securityPolicy)).getCode());
        assertEquals(unavailable, assertThrows(ShareException.class, () ->
                LockedProfileVault.sealConfigForAtRestStorage(null, "ssh", p.config, 0)).getCode());
        assertEquals(p.label, ShareEngine.parseAnyText(link).profiles.get(0).label);
    }
}
