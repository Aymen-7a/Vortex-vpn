package com.github.vortexvpn;

import android.app.Application;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.AssetManager;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.preference.PreferenceManager;
import androidx.room.Room;
import androidx.room.migration.Migration;
import androidx.sqlite.db.SupportSQLiteDatabase;
import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;

import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;

import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.service.SubscriptionWork;
import com.github.vortexvpn.ui.CrashActivity;

public class MyApplication extends Application {

    private static final String TAG = "MyApplication";
    public static final String PREFS_NAME = "VORTEX_VPN";
    public static final String SECURE_PREFS_NAME = "vortex_secure_prefs";
    public static final String PREF_APP_LANGUAGE = "VORTEX_APP_LANGUAGE";
    public static final String LEGACY_PREFS_NAME = "XIVPN";
    public static final String DB_NAME = "vortexvpn";
    public static final String LEGACY_DB_NAME = "xivpn";

    /**
     * Returns hardware-backed {@link androidx.security.crypto.EncryptedSharedPreferences} ("vortex_secure_prefs")
     * using {@link androidx.security.crypto.MasterKey.KeyScheme#AES256_GCM} (Pillar 2.1).
     */
    public static SharedPreferences getSecureSharedPreferences(Context context) {
        return com.github.vortexvpn.database.VortexSecurityStorage.getSecureSharedPreferences(context);
    }

    private static String savedLanguage(Context context) {
        try {
            SharedPreferences sp = getSecureSharedPreferences(context);
            return sp == null ? "" : sp.getString(PREF_APP_LANGUAGE, "");
        } catch (RuntimeException unavailable) {
            return "";
        }
    }

    public static String getAppLanguage(Context context) {
        if (context == null) return "";
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            android.app.LocaleManager manager = context.getSystemService(android.app.LocaleManager.class);
            if (manager != null) {
                android.os.LocaleList locales = manager.getApplicationLocales();
                return locales.isEmpty() ? "" : locales.get(0).getLanguage();
            }
        }
        return savedLanguage(context);
    }

    public static void setAppLanguage(Context context, String langTag) {
        if (context == null) return;
        String tag = langTag == null ? "" : java.util.Locale.forLanguageTag(langTag.trim()).getLanguage();
        if (!tag.isEmpty() && !tag.equals("ar") && !tag.equals("en")) return;
        if (tag.equals(getAppLanguage(context))) return;
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            android.app.LocaleManager manager = context.getSystemService(android.app.LocaleManager.class);
            if (manager != null) {
                manager.setApplicationLocales(android.os.LocaleList.forLanguageTags(tag));
                return;
            }
        }
        SharedPreferences sp = getSecureSharedPreferences(context);
        if (sp != null) sp.edit().putString(PREF_APP_LANGUAGE, tag).apply();
        androidx.appcompat.app.AppCompatDelegate.setApplicationLocales(
                androidx.core.os.LocaleListCompat.forLanguageTags(tag));
    }

    private void restoreLanguage() {
        String saved = savedLanguage(this);
        if (saved == null || saved.isEmpty()) return;
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            // Migrate once. After that Android owns the preference, including
            // an explicit return to the device language in system settings.
            android.app.LocaleManager manager = getSystemService(android.app.LocaleManager.class);
            if (manager != null) {
                if (manager.getApplicationLocales().isEmpty()) setAppLanguage(this, saved);
                SharedPreferences sp = getSecureSharedPreferences(this);
                if (sp != null) sp.edit().remove(PREF_APP_LANGUAGE).apply();
                return;
            }
        }
        androidx.appcompat.app.AppCompatDelegate.setApplicationLocales(
                androidx.core.os.LocaleListCompat.forLanguageTags(saved));
    }

    public static Context getLocalizedContext(Context context) {
        if (context == null) return null;
        try {
            String lang = getAppLanguage(context);
            if (lang == null || lang.trim().isEmpty()) {
                androidx.core.os.LocaleListCompat appLocales = androidx.appcompat.app.AppCompatDelegate.getApplicationLocales();
                if (!appLocales.isEmpty() && appLocales.get(0) != null) {
                    lang = appLocales.get(0).toLanguageTag();
                }
            }
            if (lang == null || lang.trim().isEmpty()) {
                return context;
            }
            android.content.res.Configuration config = new android.content.res.Configuration(
                    context.getResources().getConfiguration());
            java.util.Locale locale = java.util.Locale.forLanguageTag(lang.trim());
            config.setLocale(locale);
            return context.createConfigurationContext(config);
        } catch (Throwable ignored) {
            return context;
        }
    }

    public static String getLocalizedString(Context context, int resId, Object... formatArgs) {
        try {
            Context localized = getLocalizedContext(context);
            if (localized == null || localized.getResources() == null) return "";
            if (formatArgs == null || formatArgs.length == 0) {
                return localized.getString(resId);
            }
            return localized.getString(resId, formatArgs);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static volatile com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport lastShieldStartupReport;

    /**
     * Validates at the main application entry point that all `VORTEX_BUILD_SECRET_HEX` derived
     * polymorphic shield constants are present, non-degenerate, and untampered, emitting
     * controlled non-sensitive diagnostic logging so tampering never fails silently.
     */
    public static com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport verifyPolymorphicShieldStartup(Context context) {
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.init(context);
        com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport report =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.getLastStartupReport();
        if (report == null) {
            report = com.github.vortexvpn.service.sharing.VortexNativeBridge.verifyPolymorphicShieldStartupIntegrity();
        }
        lastShieldStartupReport = report;
        String safeDiagnosticLine = report.toSafeDiagnosticLogLine();
        if (report.isVerified()) {
            Log.i(TAG, safeDiagnosticLine);
        } else {
            Log.w(TAG, safeDiagnosticLine);
        }
        return report;
    }

    public static com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport getLastShieldStartupReport() {
        return lastShieldStartupReport;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        final Context appContext = getApplicationContext();
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.bindApplication(appContext);

        restoreLanguage();

        // crash
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            Log.e("CRASH", "uncaught exception handler", throwable);

            String exceptionAsString = Utils.getExceptionString(throwable);

            Intent intent = new Intent(this, CrashActivity.class);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            intent.putExtra("EXCEPTION", exceptionAsString);
            startActivity(intent);
            System.exit(1);
        });

        // notification channels
        NotificationChannel channelVpnService = new NotificationChannel("VortexVPNService", "Vortex VPN Service", NotificationManager.IMPORTANCE_DEFAULT);
        channelVpnService.setSound(null, null);
        channelVpnService.setDescription("Vortex VPN Background Service");
        NotificationChannel channelSubscriptions = new NotificationChannel("VortexVPNSubscriptions", "Vortex VPN Subscription Update", NotificationManager.IMPORTANCE_DEFAULT);
        channelSubscriptions.setSound(null, null);
        channelSubscriptions.setDescription("Vortex VPN Subscription Update Worker");

        NotificationManager notificationManager = getSystemService(NotificationManager.class);
        notificationManager.createNotificationChannel(channelVpnService);
        notificationManager.createNotificationChannel(channelSubscriptions);

        // Migrate legacy database & SharedPreferences seamlessly if present
        migrateLegacyDataIfNeeded();
        PreferenceManager.setDefaultValues(this, R.xml.preferences, false);
        try {
            SharedPreferences defaultPrefs = PreferenceManager.getDefaultSharedPreferences(this);
            if (defaultPrefs.contains("logs")) {
                defaultPrefs.edit().remove("logs").apply();
            }
        } catch (Throwable ignored) {
        }

        // Initialize SQLCipher 256-bit AES Room database off the main thread (Pillar 2.2 & 3.1)
        AppDatabase.buildEncryptedDatabase(appContext, DB_NAME);

        // Offload polymorphic shield startup verification, disk artifact scrubbing, and file migrations
        // from the main UI thread so cold start never stalls on /proc/self/maps or base.apk I/O
        final File filesDir = getFilesDir();
        final File cacheDir = getCacheDir();
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                verifyPolymorphicShieldStartup(appContext);
            } catch (Throwable ignored) {
            }
            try {
                com.github.vortexvpn.service.sharing.SecureTimeKeeper.syncTrustedTimeBlocking(appContext, false);
            } catch (Throwable ignored) {
            }
            try {
                purgeSensitiveDiskArtifacts(filesDir, cacheDir);
            } catch (Throwable ignored) {
            }
            try {
                File rulesFile = new File(filesDir, "rules.json");
                migrateRulesFileSafely(rulesFile);
                writeAsset("default_rules.json", rulesFile);
                enforceOwnerOnlyPermissions(rulesFile);

                File dnsFile = new File(filesDir, "dns.json");
                migrateDnsFileSafely(dnsFile);
                writeAsset("default_dns.json", dnsFile);
                enforceOwnerOnlyPermissions(dnsFile);
            } catch (Throwable ignored) {
            }
        });

        // background work
        WorkManager workManager = WorkManager.getInstance(this);
        workManager.cancelUniqueWork("SUBSCRIPTION");
        workManager.enqueueUniquePeriodicWork(
                "SUBSCRIPTION",
                ExistingPeriodicWorkPolicy.UPDATE,
                new PeriodicWorkRequest.Builder(SubscriptionWork.class, Duration.ofDays(1))
                        .build()
        );
    }

    /**
     * Safely migrates rules.json if it is empty or contains the broken legacy empty inboundTag rule.
     * Always creates rules.json.bak before replacing so user rules are never silently destroyed.
     */
    public static void migrateRulesFileSafely(File rulesFile) {
        if (rulesFile == null || !rulesFile.exists()) return;
        try {
            String content = FileUtils.readFileToString(rulesFile, StandardCharsets.UTF_8).trim();
            if (content.equals("[]") || content.equals("[\n\n]") || content.isEmpty()
                    || (content.contains("\"Built-in DNS Server\"") && content.contains("\"inboundTag\": []"))) {
                File backupFile = new File(rulesFile.getParentFile(), rulesFile.getName() + ".bak");
                FileUtils.copyFile(rulesFile, backupFile);
                rulesFile.delete();
            }
        } catch (IOException e) {
            Log.w(TAG, "Failed to migrate rules.json safely", e);
        }
    }

    /**
     * Safely migrates dns.json in-place without deleting user-configured DNS servers.
     * Creates a dns.json.bak backup before modifying dns.json, upgrades bare default
     * 1.1.1.1 / 8.8.8.8 entries to tcp://, and ensures every server has tag="dns-out".
     */
    public static void migrateDnsFileSafely(File dnsFile) {
        if (dnsFile == null || !dnsFile.exists()) return;
        try {
            String content = FileUtils.readFileToString(dnsFile, StandardCharsets.UTF_8).trim();
            if (content.isEmpty()) {
                File backupFile = new File(dnsFile.getParentFile(), dnsFile.getName() + ".bak");
                FileUtils.copyFile(dnsFile, backupFile);
                dnsFile.delete();
                return;
            }
            com.google.gson.Gson gson = new com.google.gson.GsonBuilder().setPrettyPrinting().create();
            com.github.vortexvpn.xrayconfig.XrayDNS dns = gson.fromJson(content, com.github.vortexvpn.xrayconfig.XrayDNS.class);
            if (dns == null || dns.servers == null || dns.servers.isEmpty()) {
                File backupFile = new File(dnsFile.getParentFile(), dnsFile.getName() + ".bak");
                FileUtils.copyFile(dnsFile, backupFile);
                dnsFile.delete();
                return;
            }

            boolean modified = false;
            if (dns.queryStrategy == null || dns.queryStrategy.trim().isEmpty()) {
                dns.queryStrategy = "UseIPv4";
                modified = true;
            }
            for (com.github.vortexvpn.xrayconfig.DNSServer server : dns.servers) {
                if (server == null) continue;
                if (server.tag == null || server.tag.trim().isEmpty()) {
                    server.tag = "dns-out";
                    modified = true;
                }
                if ("1.1.1.1".equals(server.address)) {
                    server.address = "tcp://1.1.1.1";
                    modified = true;
                } else if ("8.8.8.8".equals(server.address)) {
                    server.address = "tcp://8.8.8.8";
                    modified = true;
                }
            }

            if (modified) {
                File backupFile = new File(dnsFile.getParentFile(), dnsFile.getName() + ".bak");
                FileUtils.copyFile(dnsFile, backupFile);
                FileUtils.writeStringToFile(dnsFile, gson.toJson(dns), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to parse/migrate dns.json in-place, backing up to dns.json.bak", e);
            try {
                File backupFile = new File(dnsFile.getParentFile(), dnsFile.getName() + ".bak");
                FileUtils.copyFile(dnsFile, backupFile);
                dnsFile.delete();
            } catch (IOException ignored) {
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void migrateLegacyDataIfNeeded() {
        try {
            File newDbFile = getDatabasePath(DB_NAME);
            File legacyDbFile = getDatabasePath(LEGACY_DB_NAME);
            if (!newDbFile.exists() && legacyDbFile.exists()) {
                Log.i(TAG, "Migrating legacy Room database 'xivpn' -> 'vortexvpn'");
                FileUtils.copyFile(legacyDbFile, newDbFile);
                File legacyWal = new File(legacyDbFile.getPath() + "-wal");
                File legacyShm = new File(legacyDbFile.getPath() + "-shm");
                if (legacyWal.exists()) {
                    FileUtils.copyFile(legacyWal, new File(newDbFile.getPath() + "-wal"));
                }
                if (legacyShm.exists()) {
                    FileUtils.copyFile(legacyShm, new File(newDbFile.getPath() + "-shm"));
                }
            }

            SharedPreferences newPrefs = getSecureSharedPreferences(this);
            if (newPrefs != null && !newPrefs.getBoolean("_migrated_from_legacy", false)) {
                SharedPreferences legacyPrefs = getSharedPreferences(LEGACY_PREFS_NAME, Context.MODE_PRIVATE);
                Map<String, ?> allLegacy = legacyPrefs.getAll();
                SharedPreferences.Editor editor = newPrefs.edit();
                if (allLegacy != null && !allLegacy.isEmpty()) {
                    copyEntriesToEditor(allLegacy, editor);
                    legacyPrefs.edit().clear().apply();
                }
                editor.putBoolean("_migrated_from_legacy", true);
                editor.apply();

                SharedPreferences defaultPrefs = PreferenceManager.getDefaultSharedPreferences(this);
                String[] legacyDefaultNames = new String[]{
                        "vortexvpn_legacy_preferences"
                };
                for (String legacyName : legacyDefaultNames) {
                    SharedPreferences oldDef = getSharedPreferences(legacyName, Context.MODE_PRIVATE);
                    Map<String, ?> entries = oldDef.getAll();
                    if (entries != null && !entries.isEmpty()) {
                        SharedPreferences.Editor defEditor = defaultPrefs.edit();
                        copyEntriesToEditor(entries, defEditor);
                        defEditor.apply();
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Error migrating legacy data", e);
        }
    }

    @SuppressWarnings("unchecked")
    public static void copyEntriesToEditor(Map<String, ?> entries, SharedPreferences.Editor editor) {
        for (Map.Entry<String, ?> entry : entries.entrySet()) {
            String key = entry.getKey();
            if ("logs".equals(key)) {
                // Never carry over legacy on-disk logging flag
                continue;
            }
            Object val = entry.getValue();
            if (val instanceof String) {
                editor.putString(key, (String) val);
            } else if (val instanceof Boolean) {
                editor.putBoolean(key, (Boolean) val);
            } else if (val instanceof Integer) {
                editor.putInt(key, (Integer) val);
            } else if (val instanceof Long) {
                editor.putLong(key, (Long) val);
            } else if (val instanceof Float) {
                editor.putFloat(key, (Float) val);
            } else if (val instanceof Set) {
                editor.putStringSet(key, new HashSet<>((Set<String>) val));
            }
        }
    }

    /**
     * Permanently zero-wipes and deletes any legacy on-disk core logs (/files/logs/*)
     * and any lingering ephemeral config.json or temporary files in filesDir and cacheDir.
     */
    public static void purgeSensitiveDiskArtifacts(File filesDir, File cacheDir) {
        if (filesDir != null && filesDir.exists()) {
            enforceOwnerOnlyPermissions(filesDir);
            File logsDir = new File(filesDir, "logs");
            if (logsDir.exists()) {
                secureWipeDirectoryRecursively(logsDir);
            }
            File lingeringConfig = new File(filesDir, "config.json");
            if (lingeringConfig.exists()) {
                com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(lingeringConfig);
            }
            File[] rootFiles = filesDir.listFiles();
            if (rootFiles != null) {
                for (File f : rootFiles) {
                    if (f == null || !f.isFile()) continue;
                    String name = f.getName();
                    if (name.endsWith(".log") || name.startsWith("vortexcore_") || name.startsWith("libxivpn")) {
                        com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(f);
                    } else if ("dns.json".equals(name) || "rules.json".equals(name)
                            || "dns.json.bak".equals(name) || "rules.json.bak".equals(name)) {
                        enforceOwnerOnlyPermissions(f);
                    }
                }
            }
        }
        if (cacheDir != null && cacheDir.exists()) {
            enforceOwnerOnlyPermissions(cacheDir);
            File cacheLogsDir = new File(cacheDir, "logs");
            if (cacheLogsDir.exists()) {
                secureWipeDirectoryRecursively(cacheLogsDir);
            }
            File cacheConfig = new File(cacheDir, "config.json");
            if (cacheConfig.exists()) {
                com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(cacheConfig);
            }
        }
    }

    private static void secureWipeDirectoryRecursively(File dir) {
        if (dir == null || !dir.exists()) return;
        if (dir.isDirectory()) {
            File[] children = dir.listFiles();
            if (children != null) {
                for (File child : children) {
                    secureWipeDirectoryRecursively(child);
                }
            }
            if (!dir.delete()) {
                dir.deleteOnExit();
            }
        } else {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(dir);
        }
    }

    public static void enforceOwnerOnlyPermissions(File file) {
        if (file == null || !file.exists()) return;
        try {
            file.setReadable(false, false);
            file.setReadable(true, true);
            file.setWritable(false, false);
            file.setWritable(true, true);
            if (file.isDirectory()) {
                file.setExecutable(false, false);
                file.setExecutable(true, true);
            }
        } catch (Throwable ignored) {
        }
    }

    private void writeAsset(String asset, File out) {
        Log.i(TAG, "write assets " + asset + " => " + out.getAbsolutePath());
        if (!out.exists()) {
            Log.i(TAG, "copy " + asset + " => " + out.getAbsolutePath());
            try {
                AssetManager assets = getAssets();
                InputStream inputStream = assets.open(asset);
                FileUtils.copyToFile(inputStream, out);
                inputStream.close();
            } catch (IOException e) {
                Log.e(TAG, "write asset", e);
            }
        }
    }
}
