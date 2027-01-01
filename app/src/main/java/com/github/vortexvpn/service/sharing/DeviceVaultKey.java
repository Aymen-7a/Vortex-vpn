package com.github.vortexvpn.service.sharing;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Only the random per-record key is wrapped here. The installation key stays in AndroidKeyStore. */
final class DeviceVaultKey {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String ALIAS = "vortex.local.profiles.6";

    private DeviceVaultKey() {}

    static synchronized SecretKey load(boolean create) throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        Key key = store.getKey(ALIAS, null);
        if (key instanceof SecretKey secret) return secret;
        if (!create || key != null || store.containsAlias(ALIAS)) {
            throw new GeneralSecurityException("Device key unavailable.");
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }
}
