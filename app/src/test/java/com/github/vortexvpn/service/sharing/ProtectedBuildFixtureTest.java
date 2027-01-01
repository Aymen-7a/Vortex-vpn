package com.github.vortexvpn.service.sharing;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertNotSame;

import android.app.Application;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class, shadows = ShadowInstalledSigner.class,
        instrumentedPackages = "com.github.vortexvpn.service.sharing.identity")
public class ProtectedBuildFixtureTest {
    @Test
    public void verifiedIdentityIsOwnedByTheCaller() throws Exception {
        byte[] first = ProtectedBuild.signerDigest(null);
        Arrays.fill(first, (byte) 0);
        byte[] second = ProtectedBuild.signerDigest(null);
        assertNotSame(first, second);
        assertArrayEquals(MessageDigest.getInstance("SHA-256")
                .digest("Vortex JVM test certificate 1".getBytes(StandardCharsets.US_ASCII)), second);
    }
}
