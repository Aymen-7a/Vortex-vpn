package com.github.vortexvpn.service.sharing.identity;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import android.app.Application;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.service.sharing.ProtectedBuild;
import com.github.vortexvpn.service.sharing.ShareException;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowSigningInfo;

import java.security.MessageDigest;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class)
public class InstalledSignerTest {
    private static PackageInfo packageInfo(Signature... signatures) {
        PackageInfo info = new PackageInfo();
        info.packageName = BuildConfig.APPLICATION_ID;
        info.applicationInfo = new ApplicationInfo();
        info.setLongVersionCode(BuildConfig.VERSION_CODE);
        info.signingInfo = new SigningInfo();
        ((ShadowSigningInfo) Shadow.extract(info.signingInfo)).setSignatures(signatures);
        return info;
    }

    @Test
    public void pinIsExactlyOneSha256Digest() {
        assertNull(InstalledSigner.decodePin(null));
        assertNull(InstalledSigner.decodePin(""));
        assertNull(InstalledSigner.decodePin("ab".repeat(31)));
        assertNull(InstalledSigner.decodePin("ab".repeat(33)));
        assertNull(InstalledSigner.decodePin("gg".repeat(32)));
        byte[] pin = InstalledSigner.decodePin("ff".repeat(32));
        assertEquals(32, pin.length);
        for (byte b : pin) assertEquals((byte) 0xff, b);
    }

    @Test
    public void onlyTheCurrentSingleSignerIdentifiesAPublisher() throws Exception {
        Signature first = new Signature(new byte[]{1, 2, 3});
        Signature second = new Signature(new byte[]{4, 5, 6});
        byte[] oldPin = MessageDigest.getInstance("SHA-256").digest(first.toByteArray());
        byte[] newPin = MessageDigest.getInstance("SHA-256").digest(second.toByteArray());
        assertNull(InstalledSigner.matchingSigner(null, oldPin));
        assertNull(InstalledSigner.matchingSigner(packageInfo(), oldPin));
        assertNull(InstalledSigner.matchingSigner(packageInfo(first), null));
        assertNull(InstalledSigner.matchingSigner(packageInfo(first, second), oldPin));
        assertNull(InstalledSigner.matchingSigner(packageInfo(second), oldPin));
        PackageInfo rotated = packageInfo(second);
        ((ShadowSigningInfo) Shadow.extract(rotated.signingInfo))
                .setPastSigningCertificates(new Signature[]{first, second});
        assertNull(InstalledSigner.matchingSigner(rotated, oldPin));
        assertArrayEquals(newPin, InstalledSigner.matchingSigner(rotated, newPin));
    }

    @Test
    public void mismatchedPackageVersionAndAbsentSignerFailClosed() throws Exception {
        PackageInfo info = packageInfo(new Signature(new byte[]{1}));
        byte[] pin = MessageDigest.getInstance("SHA-256").digest(new byte[]{1});
        assertArrayEquals(pin, InstalledSigner.matchingSigner(info, pin));
        info.packageName = "example.other";
        assertNull(InstalledSigner.matchingSigner(info, pin));
        info.packageName = BuildConfig.APPLICATION_ID;
        info.setLongVersionCode(BuildConfig.VERSION_CODE + 1L);
        assertNull(InstalledSigner.matchingSigner(info, pin));
        info.setLongVersionCode(BuildConfig.VERSION_CODE);
        info.signingInfo = null;
        assertNull(InstalledSigner.matchingSigner(info, pin));
    }

    @Test
    public void unverifiableContextReturnsTheProtectedFeatureError() {
        ContextWrapper otherApp = new ContextWrapper(RuntimeEnvironment.getApplication()) {
            @Override public String getPackageName() { return "example.other"; }
        };
        ShareException e = assertThrows(ShareException.class,
                () -> ProtectedBuild.requireTrusted(otherApp));
        assertEquals(ShareException.Code.PROTECTED_BUILD_UNAVAILABLE, e.getCode());
    }
}
