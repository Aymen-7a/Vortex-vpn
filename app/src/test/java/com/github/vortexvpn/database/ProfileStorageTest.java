package com.github.vortexvpn.database;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;

import androidx.room.Room;
import androidx.test.core.app.ApplicationProvider;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.xrayconfig.RoutingRule;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.Collections;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class)
public class ProfileStorageTest {
    private Context context;
    private AppDatabase db;
    private AppDatabase previous;
    private ProxyDao dao;

    @Before public void open() {
        context = ApplicationProvider.getApplicationContext();
        previous = AppDatabase.getInstance();
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase.class).allowMainThreadQueries().build();
        AppDatabase.setInstance(db);
        dao = db.proxyDao();
    }

    @After public void close() {
        AppDatabase.setInstance(previous);
        db.close();
    }

    private static Proxy row(String label, String subscription) {
        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "ssh";
        p.config = "{\"protocol\":\"ssh\"}";
        p.subscription = subscription;
        return p;
    }

    private Proxy insert(String label) {
        dao.add(row(label, "none"));
        return dao.find(label, "none");
    }

    @Test public void migrateFrom1097PreservesIdsProtectedBytesAndIndexes() {
        String name = "profiles-1097.db";
        String locked = "{\"vortexLocked\":true,\"vortexSealed\":\"fixture\"}";
        try (SQLiteDatabase old = context.openOrCreateDatabase(name, Context.MODE_PRIVATE, null)) {
            old.execSQL("CREATE TABLE Proxy (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, "
                    + "subscription TEXT, protocol TEXT, label TEXT, config TEXT)");
            old.execSQL("CREATE UNIQUE INDEX index_Proxy_label_subscription ON Proxy(label, subscription)");
            old.execSQL("CREATE TABLE Subscription (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, "
                    + "label TEXT, url TEXT, autoUpdate INTEGER NOT NULL, type TEXT, "
                    + "ignoreRoutingDns INTEGER NOT NULL DEFAULT 0)");
            old.execSQL("CREATE UNIQUE INDEX index_Subscription_label ON Subscription(label)");
            old.execSQL("INSERT INTO Proxy VALUES(42, 'work', 'ssh', 'old', ?)", new Object[]{locked});
            old.execSQL("INSERT INTO Subscription VALUES(8, 'work', 'https://example.invalid', 1, 'v2rayng', 1)");
            old.setVersion(3);
        }
        AppDatabase upgraded = Room.databaseBuilder(context, AppDatabase.class, name)
                .addMigrations(AppDatabase.MIGRATION_3_4).allowMainThreadQueries().build();
        try {
            Proxy existing = upgraded.proxyDao().find("old", "work");
            assertEquals(42, existing.id);
            assertNull(existing.note);
            assertEquals(locked, existing.config);
            assertTrue(upgraded.subscriptionDao().findByLabel("work").ignoreRoutingDns);
            assertEquals(0, upgraded.proxyDao().updateConfigAndNote("old", "work", "{}", "new"));
        } finally {
            upgraded.close();
            context.deleteDatabase(name);
        }
    }

    @Test public void noteOnlySavePersistsAndClearsWithoutChangingConfigOrRowId() {
        Proxy draft = row("A", "none");
        assertTrue(ProfileRenameHelper.saveProfile(null, 0, null, draft));
        Proxy saved = dao.find("A", "none");
        draft.note = "<font color='#046666'>تعليمات</font>";
        assertTrue(ProfileRenameHelper.saveProfile(null, saved.id, "A", draft));
        Proxy changed = dao.findById(saved.id);
        assertEquals(saved.config, changed.config);
        assertEquals(draft.note, changed.note);
        assertNotEquals(saved, changed);
        assertEquals(1, dao.updateConfigAndNote("A", "none", saved.config, "  "));
        assertNull(dao.findById(saved.id).note);
        draft.note = "a".repeat(Proxy.MAX_NOTE_LENGTH + 1);
        assertFalse(ProfileRenameHelper.saveProfile(null, saved.id, "A", draft));
        assertNull(dao.findById(saved.id).note);
    }

    @Test public void saveRejectsStaleIdChangedOwnerAndConflictsWithoutPartialChanges() {
        Proxy old = insert("old");
        insert("taken");
        Proxy draft = row("taken", "none");
        draft.note = "changed";
        assertFalse(ProfileRenameHelper.saveProfile(null, old.id, "old", draft));
        assertFalse(ProfileRenameHelper.saveProfile(null, 0, null, draft));
        draft.label = "new";
        draft.subscription = "different";
        assertFalse(ProfileRenameHelper.saveProfile(null, old.id, "old", draft));
        assertNull(dao.findById(old.id).note);
        dao.delete("old", "none");
        Proxy replacement = insert("old");
        draft.subscription = "none";
        assertFalse(ProfileRenameHelper.saveProfile(null, old.id, "old", draft));
        assertEquals(replacement, dao.findById(replacement.id));
        assertFalse(ProfileRenameHelper.renameProfile(null, "missing", "new", "none"));
    }

    @Test public void renameUpdatesOnlyMatchingSubscriptionReferencesAndSelection() throws Exception {
        Proxy old = insert("old");
        dao.add(row("old", "work"));
        Proxy group = row("group", "work");
        group.protocol = "proxy-group";
        group.config = "{\"settings\":{\"selected\":{\"label\":\"old\"},"
                + "\"proxies\":[{\"label\":\"old\",\"subscription\":\"none\"},"
                + "{\"label\":\"old\",\"subscription\":\"work\"}]}}";
        dao.add(group);
        group.protocol = "proxy-chain";
        group.label = "chain";
        dao.add(group);
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        Rules.setCatchAll(sp, "old", "none");
        RoutingRule rule = new RoutingRule();
        rule.outboundLabel = "old";
        rule.outboundSubscription = "none";
        Rules.writeRules(context.getFilesDir(), Collections.singletonList(rule));
        Proxy draft = row("new", "none");
        draft.note = "visible";
        assertTrue(ProfileRenameHelper.saveProfile(context, old.id, old.label, draft));
        assertEquals("new", sp.getString("SELECTED_LABEL", ""));
        assertEquals("new", Rules.readRules(context.getFilesDir()).get(0).outboundLabel);
        assertEquals("visible", dao.findById(old.id).note);
        assertNotNull(dao.find("old", "work"));
        for (String name : new String[]{"group", "chain"}) {
            JsonObject settings = JsonParser.parseString(dao.find(name, "work").config)
                    .getAsJsonObject().getAsJsonObject("settings");
            assertEquals("new", settings.getAsJsonObject("selected").get("label").getAsString());
            assertEquals("new", settings.getAsJsonArray("proxies").get(0).getAsJsonObject().get("label").getAsString());
            assertEquals("old", settings.getAsJsonArray("proxies").get(1).getAsJsonObject().get("label").getAsString());
        }
    }

    @Test public void lockedRowCanOnlyBeDeletedAndIsNeverPartOfAnExport() {
        Proxy regular = insert("regular");
        Proxy locked = row("locked", "none");
        locked.config = "{\"vortexLocked\":true,\"vortexSealed\":\"fixture\"}";
        locked.note = "instructions";
        dao.add(locked);
        long id = dao.find("locked", "none").id;
        assertFalse(ProfileRenameHelper.renameProfile(null, "locked", "renamed", "none"));
        assertFalse(ProfileRenameHelper.saveProfile(null, id, "locked", row("new", "none")));
        assertEquals(0, dao.updateConfigAndNote("locked", "none", "{}", "changed"));
        assertEquals(locked.note, dao.findById(id).note);
        long[] ids = {regular.id, id};
        assertThrows(IllegalStateException.class, () -> ProfileSelection.forBackup(db, ids));
        // A profile may become protected while the system document picker is open.
        long[] beforePicker = {regular.id};
        assertEquals(1, ProfileSelection.forBackup(db, beforePicker).size());
        dao.updateConfig(regular.label, regular.subscription, locked.config);
        assertThrows(IllegalStateException.class, () -> ProfileSelection.forBackup(db, beforePicker));
        assertEquals(2, ProfileSelection.delete(db, ids).size());
        assertTrue(dao.findAll().isEmpty());
    }

    @Test public void exactSelectionIsAtomicAndNeverIncludesBuiltInsOrReplacementRows() {
        Proxy keep = insert("keep");
        Proxy removed = insert("reused");
        dao.delete(removed.label, "none");
        Proxy fresh = insert("reused");
        dao.addFreedom();
        long internal = dao.findByProtocol("freedom").get(0).id;
        for (long invalid : new long[]{removed.id, internal, keep.id}) {
            long[] ids = {keep.id, invalid};
            assertThrows(IllegalStateException.class, () -> ProfileSelection.delete(db, ids));
            assertThrows(IllegalStateException.class, () -> ProfileSelection.forBackup(db, ids));
        }
        assertThrows(IllegalArgumentException.class, () -> ProfileSelection.forBackup(db, new long[0]));
        assertEquals(Collections.singletonList(fresh), ProfileSelection.forBackup(db, new long[]{fresh.id}));
        assertEquals(3, dao.findAll().size());
    }

    @Test public void selectionOverSqliteBindLimitIsResolvedExactly() {
        db.runInTransaction(() -> {
            for (int i = 0; i < 1001; i++) dao.add(row("item" + i, "none"));
        });
        long[] ids = dao.findAll().stream().mapToLong(p -> p.id).toArray();
        assertEquals(1001, ProfileSelection.forBackup(db, ids).size());
        assertEquals(1001, ProfileSelection.delete(db, ids).size());
        assertTrue(dao.findAll().isEmpty());
    }
}
