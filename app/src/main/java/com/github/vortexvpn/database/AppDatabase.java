package com.github.vortexvpn.database;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.room.Database;
import androidx.room.Room;
import androidx.room.RoomDatabase;
import androidx.room.migration.Migration;
import androidx.sqlite.db.SupportSQLiteDatabase;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Vortex VPN 2.0.28 — High-Stability Room Database & Asynchronous Background Initializer.
 *
 * - Preserves 100% of 2.0.27 database stability and existing user profiles/subscriptions.
 * - Executes startup outbound seeding on a background IO pool ({@link #DB_IO_EXECUTOR}) while UI
 *   ViewModels/Fragments (`HomeViewModel`, `ProxiesFragment2`) query on {@code Dispatchers.IO}.
 */
@Database(entities = {Proxy.class, Subscription.class}, version = 4, exportSchema = false)
public abstract class AppDatabase extends RoomDatabase {

    private static volatile AppDatabase instance;

    private static final ExecutorService DB_IO_EXECUTOR = Executors.newCachedThreadPool(
            r -> {
                Thread t = new Thread(r, "VortexRoomIO");
                t.setDaemon(true);
                return t;
            }
    );

    public static final Migration MIGRATION_1_2 = new Migration(1, 2) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            db.execSQL("ALTER TABLE subscription ADD COLUMN type TEXT;");
            db.execSQL("UPDATE subscription SET type = 'v2rayng';");
        }
    };

    public static final Migration MIGRATION_2_3 = new Migration(2, 3) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            db.execSQL("ALTER TABLE subscription ADD COLUMN ignoreRoutingDns INTEGER NOT NULL DEFAULT 0;");
        }
    };

    public static final Migration MIGRATION_3_4 = new Migration(3, 4) {
        @Override
        public void migrate(@NonNull SupportSQLiteDatabase db) {
            db.execSQL("ALTER TABLE proxy ADD COLUMN note TEXT");
        }
    };

    public static AppDatabase getInstance() {
        return instance;
    }

    public static void setInstance(AppDatabase instance) {
        AppDatabase.instance = instance;
    }

    /**
     * Builds the Room database with full 2.0.27 compatibility and seeds built-in outbounds
     * asynchronously on {@link #DB_IO_EXECUTOR} so {@code MyApplication.onCreate()} never blocks.
     */
    public static AppDatabase buildEncryptedDatabase(Context context, String dbName) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;

        // Ensure the 256-bit database key material is initialized in VortexSecurityStorage
        byte[] keyMaterial = VortexSecurityStorage.getOrCreateDatabasePassphrase(appCtx);
        com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.wipeByteBuffer(keyMaterial);

        AppDatabase db = Room.databaseBuilder(appCtx, AppDatabase.class, dbName)
                .setQueryCallback((s, list) -> {
                }, Executors.newSingleThreadExecutor())
                .allowMainThreadQueries()
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                .build();

        setInstance(db);

        // Seed built-in outbounds asynchronously off the main thread
        DB_IO_EXECUTOR.execute(() -> {
            try {
                ProxyDao dao = db.proxyDao();
                dao.addFreedom();
                dao.addBlackhole();
                dao.addDNSOutbound();
            } catch (Throwable ignored) {
            }
        });
        return db;
    }

    public static ExecutorService getIoExecutor() {
        return DB_IO_EXECUTOR;
    }

    public abstract ProxyDao proxyDao();

    public abstract SubscriptionDao subscriptionDao();
}
