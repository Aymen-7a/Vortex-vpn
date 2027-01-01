package com.github.vortexvpn.service.sharing;

import android.content.Context;

import com.github.vortexvpn.service.sharing.identity.InstalledSigner;

import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Only explicitly opted-in JVM tests use this artificial publisher. */
@Implements(value = InstalledSigner.class, isInAndroidSdk = false)
public class ShadowInstalledSigner {
    @Implementation
    protected static byte[] verifiedDigest(Context ignored) throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest("Vortex JVM test certificate 1".getBytes(StandardCharsets.US_ASCII));
    }
}
