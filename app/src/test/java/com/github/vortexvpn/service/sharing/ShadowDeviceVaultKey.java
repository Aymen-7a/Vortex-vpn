package com.github.vortexvpn.service.sharing;

import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.annotation.Resetter;

import java.security.GeneralSecurityException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Robolectric has no AndroidKeyStore provider. The APK never includes this test double. */
@Implements(value = DeviceVaultKey.class, isInAndroidSdk = false)
public final class ShadowDeviceVaultKey {
    private static SecretKey key;

    @Implementation
    protected static synchronized SecretKey load(boolean create) throws GeneralSecurityException {
        if (key == null && create) {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            key = generator.generateKey();
        }
        if (key == null) throw new GeneralSecurityException();
        return key;
    }

    @Resetter
    public static synchronized void reset() {
        key = null;
    }
}
