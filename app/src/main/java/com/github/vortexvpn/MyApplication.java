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
    public static final String LEGACY_PREFS_NAME = "XIVPN";
    public static final String DB_NAME = "vortexvpn";
    public static final String LEGACY_DB_NAME = "xivpn";

    @Override
    public void onCreate() {
        super.onCreate();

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

        // database
        AppDatabase db = Room.databaseBuilder(getApplicationContext(), AppDatabase.class, DB_NAME)
                .setQueryCallback((s, list) -> {
                }, Executors.newSingleThreadExecutor())
                .allowMainThreadQueries()
                .addMigrations(new Migration(1, 2) {
                    @Override
                    public void migrate(@NonNull SupportSQLiteDatabase db) {
                        db.execSQL("ALTER TABLE subscription ADD COLUMN type TEXT;");
                        db.execSQL("UPDATE subscription SET type = 'v2rayng';");
                    }
                }, new Migration(2, 3) {
                    @Override
                    public void migrate(@NonNull SupportSQLiteDatabase db) {
                        db.execSQL("ALTER TABLE subscription ADD COLUMN ignoreRoutingDns INTEGER NOT NULL DEFAULT 0;");
                    }
                })
                .build();
        AppDatabase.setInstance(db);

        db.proxyDao().addFreedom();
        db.proxyDao().addBlackhole();
        db.proxyDao().addDNSOutbound();

        // background work
        WorkManager workManager = WorkManager.getInstance(this);
        workManager.cancelUniqueWork("SUBSCRIPTION");
        workManager.enqueueUniquePeriodicWork(
                "SUBSCRIPTION",
                ExistingPeriodicWorkPolicy.UPDATE,
                new PeriodicWorkRequest.Builder(SubscriptionWork.class, Duration.ofDays(1))
                        .build()
        );

        // copy assets and upgrade empty legacy rules/dns if needed
        File rulesFile = new File(getFilesDir(), "rules.json");
        if (rulesFile.exists()) {
            try {
                String content = FileUtils.readFileToString(rulesFile, StandardCharsets.UTF_8).trim();
                if (content.equals("[]") || content.equals("[\n\n]") || content.isEmpty()
                        || (content.contains("\"Built-in DNS Server\"") && content.contains("\"inboundTag\": []"))) {
                    rulesFile.delete();
                }
            } catch (IOException ignored) {
            }
        }
        writeAsset("default_rules.json", rulesFile);

        File dnsFile = new File(getFilesDir(), "dns.json");
        if (dnsFile.exists()) {
            try {
                String content = FileUtils.readFileToString(dnsFile, StandardCharsets.UTF_8);
                if (!content.contains("tcp://") || !content.contains("\"dns-out\"")) {
                    dnsFile.delete();
                }
            } catch (IOException ignored) {
            }
        }
        writeAsset("default_dns.json", dnsFile);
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

            SharedPreferences newPrefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            if (!newPrefs.getBoolean("_migrated_from_legacy", false)) {
                SharedPreferences legacyPrefs = getSharedPreferences(LEGACY_PREFS_NAME, Context.MODE_PRIVATE);
                Map<String, ?> allLegacy = legacyPrefs.getAll();
                SharedPreferences.Editor editor = newPrefs.edit();
                if (allLegacy != null && !allLegacy.isEmpty()) {
                    copyEntriesToEditor(allLegacy, editor);
                }
                editor.putBoolean("_migrated_from_legacy", true);
                editor.apply();

                SharedPreferences defaultPrefs = PreferenceManager.getDefaultSharedPreferences(this);
                String[] legacyDefaultNames = new String[]{
                        "io.github.exclude0122.xivpn_preferences",
                        "cn.gov.xivpn2_preferences"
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
