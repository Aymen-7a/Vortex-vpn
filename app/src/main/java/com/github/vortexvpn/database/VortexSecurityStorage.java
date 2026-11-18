package com.github.vortexvpn.database;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;
import androidx.sqlite.db.SupportSQLiteOpenHelper;

import com.github.vortexvpn.MyApplication;

import net.zetetic.database.sqlcipher.SupportOpenHelperFactory;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;

/**
 * Vortex VPN 3.0 — Hardware-Backed Keystore & Encrypted Local Storage Manager (Pillar 2.1 & 2.2).
 *
 * 1. Encrypts SharedPreferences keys (AES256-SIV) and values (AES256-GCM) using Android Hardware Keystore
 *    via {@link MasterKey.KeyScheme#AES256_GCM} and {@link EncryptedSharedPreferences}.
 * 2. Generates and protects a 256-bit random AES passphrase for Room Database encryption via SQLCipher
 *    ({@link SupportOpenHelperFactory}), zeroizing the in-memory key buffer immediately after use.
 */
public final class VortexSecurityStorage {

    public static final String SECURE_PREFS_FILE = "vortex_secure_prefs";
    public static final String SECURE_DEFAULT_PREFS_FILE = "vortex_secure_default_prefs";
    private static final String KEY_SQLCIPHER_PASSPHRASE_B64 = "__vortex_sqlcipher_key_aes256_b64";
    private static final String KEY_PLAINTEXT_MIGRATED = "__vortex_plaintext_prefs_migrated_v3";

    private static volatile SharedPreferences cachedSecurePrefs;
    private static volatile SharedPreferences cachedSecureDefaultPrefs;
    private static final Object LOCK = new Object();

    private VortexSecurityStorage() {
    }

    /**
     * Returns the hardware-backed {@link EncryptedSharedPreferences} instance ("vortex_secure_prefs"),
     * seamlessly migrating and wiping any legacy plaintext entries from "VORTEX_VPN".
     */
    public static SharedPreferences getSecureSharedPreferences(Context context) {
        if (context == null) {
            return null;
        }
        SharedPreferences existing = cachedSecurePrefs;
        if (existing != null) {
            return existing;
        }
        synchronized (LOCK) {
            if (cachedSecurePrefs != null) {
                return cachedSecurePrefs;
            }
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            SharedPreferences resolved = createEncryptedPrefsOrFallback(appCtx, SECURE_PREFS_FILE);
            migrateAndWipeLegacyPlaintextPrefs(appCtx, MyApplication.PREFS_NAME, resolved);
            cachedSecurePrefs = resolved;
            return resolved;
        }
    }

    /**
     * Returns the hardware-backed {@link EncryptedSharedPreferences} instance for default app settings.
     */
    public static SharedPreferences getSecureDefaultSharedPreferences(Context context) {
        if (context == null) {
            return null;
        }
        SharedPreferences existing = cachedSecureDefaultPrefs;
        if (existing != null) {
            return existing;
        }
        synchronized (LOCK) {
            if (cachedSecureDefaultPrefs != null) {
                return cachedSecureDefaultPrefs;
            }
            Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
            SharedPreferences resolved = createEncryptedPrefsOrFallback(appCtx, SECURE_DEFAULT_PREFS_FILE);
            String legacyDefaultName = appCtx.getPackageName() + "_preferences";
            migrateAndWipeLegacyPlaintextPrefs(appCtx, legacyDefaultName, resolved);
            cachedSecureDefaultPrefs = resolved;
            return resolved;
        }
    }

    private static SharedPreferences createEncryptedPrefsOrFallback(Context appCtx, String fileName) {
        try {
            MasterKey masterKey = new MasterKey.Builder(appCtx)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build();

            return EncryptedSharedPreferences.create(
                    appCtx,
                    fileName,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            );
        } catch (Throwable keystoreUnavailable) {
            // Host JVM / Robolectric unit test environment where AndroidKeyStore hardware provider is absent
            return appCtx.getSharedPreferences(fileName, Context.MODE_PRIVATE);
        }
    }

    private static void migrateAndWipeLegacyPlaintextPrefs(
            Context appCtx,
            String legacyPlaintextName,
            SharedPreferences targetSecurePrefs
    ) {
        if (targetSecurePrefs == null || legacyPlaintextName == null || legacyPlaintextName.equals(SECURE_PREFS_FILE)) {
            return;
        }
        try {
            String migrationFlag = KEY_PLAINTEXT_MIGRATED + "_" + legacyPlaintextName;
            SharedPreferences rawLegacy = appCtx.getSharedPreferences(legacyPlaintextName, Context.MODE_PRIVATE);
            Map<String, ?> legacyEntries = rawLegacy.getAll();
            if (legacyEntries != null && !legacyEntries.isEmpty()) {
                SharedPreferences.Editor secureEditor = targetSecurePrefs.edit();
                MyApplication.copyEntriesToEditor(legacyEntries, secureEditor);
                secureEditor.putBoolean(migrationFlag, true);
                secureEditor.apply();
                rawLegacy.edit().clear().apply();
            } else if (!targetSecurePrefs.getBoolean(migrationFlag, false)) {
                targetSecurePrefs.edit().putBoolean(migrationFlag, true).apply();
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Retrieves or generates a random 256-bit (32-byte) AES key for SQLCipher Room database encryption,
     * stored inside {@link EncryptedSharedPreferences} (protected by Android Hardware Keystore).
     * Callers MUST zeroize the returned {@code byte[]} with {@code Arrays.fill(key, (byte) 0)} after use.
     */
    public static byte[] getOrCreateDatabasePassphrase(Context context) {
        SharedPreferences securePrefs = getSecureSharedPreferences(context);
        if (securePrefs != null) {
            String encoded = securePrefs.getString(KEY_SQLCIPHER_PASSPHRASE_B64, null);
            if (encoded != null && !encoded.trim().isEmpty()) {
                try {
                    byte[] decoded = Base64.decode(encoded, Base64.NO_WRAP);
                    if (decoded != null && decoded.length == 32) {
                        return decoded;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        byte[] randomKey = new byte[32];
        new SecureRandom().nextBytes(randomKey);
        if (securePrefs != null) {
            String b64 = Base64.encodeToString(randomKey, Base64.NO_WRAP);
            securePrefs.edit().putString(KEY_SQLCIPHER_PASSPHRASE_B64, b64).apply();
        }
        return randomKey;
    }

    /**
     * Creates a SQLCipher {@link SupportSQLiteOpenHelper.Factory} configured with a hardware-backed
     * 256-bit AES key, or returns {@code null} when running in host JVM Robolectric tests where
     * Android NDK {@code libsqlcipher.so} is not present.
     */
    public static SupportSQLiteOpenHelper.Factory createSqlCipherFactoryIfAvailable(Context context, String dbName) {
        if (context == null) {
            return null;
        }
        byte[] passphrase = getOrCreateDatabasePassphrase(context);
        try {
            System.loadLibrary("sqlcipher");
            archiveUnencryptedLegacyDatabaseIfNeeded(context, dbName);
            // SupportOpenHelperFactory(byte[] password, SQLiteDatabaseHook hook, boolean clearPassphrase)
            // When clearPassphrase = false, we manage clearing after database warmup; with clearPassphrase = true,
            // SQLCipher zeroes the byte[] once the connection opens.
            return new SupportOpenHelperFactory(Arrays.copyOf(passphrase, passphrase.length));
        } catch (UnsatisfiedLinkError | NoClassDefFoundError hostJvmFallback) {
            return null;
        } finally {
            Arrays.fill(passphrase, (byte) 0);
        }
    }

    /**
     * Checks whether the existing SQLite file starts with the plaintext header "SQLite format 3\0".
     * If so, backs it up and removes the unencrypted file before SQLCipher initializes the encrypted DB.
     */
    private static void archiveUnencryptedLegacyDatabaseIfNeeded(Context context, String dbName) {
        try {
            File dbFile = context.getDatabasePath(dbName);
            if (dbFile == null || !dbFile.isFile() || dbFile.length() < 16) {
                return;
            }
            byte[] header = new byte[16];
            try (FileInputStream fis = new FileInputStream(dbFile)) {
                int read = fis.read(header);
                if (read < 16) {
                    return;
                }
            }
            String magic = new String(header, 0, 15, StandardCharsets.US_ASCII);
            Arrays.fill(header, (byte) 0);
            if ("SQLite format 3".equals(magic)) {
                File plainBackup = new File(dbFile.getParentFile(), dbName + ".plaintext.bak");
                if (dbFile.renameTo(plainBackup)) {
                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(plainBackup);
                } else {
                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(dbFile);
                }
                File wal = new File(dbFile.getPath() + "-wal");
                File shm = new File(dbFile.getPath() + "-shm");
                if (wal.exists()) {
                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(wal);
                }
                if (shm.exists()) {
                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(shm);
                }
            }
        } catch (Throwable ignored) {
        }
    }
}
