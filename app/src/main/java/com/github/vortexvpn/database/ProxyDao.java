package com.github.vortexvpn.database;

import androidx.room.Dao;
import androidx.room.Delete;
import androidx.room.Insert;
import androidx.room.Query;
import androidx.room.Transaction;

import org.jspecify.annotations.NonNull;

import java.util.List;

@Dao
public abstract class ProxyDao {
    @Query("SELECT * FROM proxy ORDER BY id ASC")
    public abstract @NonNull List<@NonNull Proxy> findAll();

    @Query("SELECT * FROM proxy WHERE subscription = :subscription")
    public abstract @NonNull List<@NonNull Proxy> findBySubscription(String subscription);

    @Query("SELECT * FROM proxy WHERE subscription = :subscription AND label = :label LIMIT 1")
    public abstract Proxy find(String label, String subscription);

    @Insert()
    public abstract void add(Proxy proxy);

    @Query("INSERT OR IGNORE INTO proxy (label, protocol, subscription, config) VALUES ('No Proxy (Bypass Mode)', 'freedom', 'none', '{\"protocol\": \"freedom\"}')")
    public abstract void addFreedom();

    @Query("INSERT OR IGNORE INTO proxy (label, protocol, subscription, config) VALUES ('Block', 'blackhole', 'none', '{\"protocol\": \"blackhole\"}')")
    public abstract void addBlackhole();

    @Query("INSERT OR IGNORE INTO proxy (label, protocol, subscription, config) VALUES ('Built-in DNS Server', 'dns', 'none', '{\"protocol\": \"dns\", \"settings\": {}}')")
    public abstract void addDNSOutbound();

    @Query("SELECT count(*) FROM proxy WHERE label = :label AND subscription = :subscription LIMIT 1")
    public abstract int exists(String label, String subscription);

    @Query("UPDATE proxy SET config = :config WHERE label = :label AND subscription = :subscription")
    public abstract void updateConfig(String label, String subscription, String config);

    @Query("UPDATE proxy SET config = :config, note = :note WHERE id = :id")
    protected abstract int writeConfigAndNote(long id, String config, String note);

    @Transaction
    public int updateConfigAndNote(String label, String subscription, String config, String note) {
        Proxy existing = find(label, subscription);
        if (!ProfileRenameHelper.canEdit(existing)
                || (note != null && note.length() > Proxy.MAX_NOTE_LENGTH)) return 0;
        return writeConfigAndNote(existing.id, config, note == null || note.trim().isEmpty() ? null : note);
    }

    @Query("UPDATE proxy SET label = :label, config = :config, note = :note WHERE id = :id")
    protected abstract int updateProfile(long id, String label, String config, String note);

    @Query("SELECT label FROM proxy WHERE subscription = :subscription AND label IS NOT NULL")
    public abstract @NonNull List<@NonNull String> labelsIn(String subscription);

    @Query("SELECT * FROM proxy WHERE id IN (:ids) ORDER BY id")
    public abstract @NonNull List<@NonNull Proxy> findSelected(long[] ids);

    @Delete
    public abstract int deleteSelection(@NonNull List<@NonNull Proxy> profiles);

    @Query("UPDATE proxy SET label = :newLabel WHERE label = :oldLabel AND subscription = :subscription")
    public abstract int updateLabel(String oldLabel, String newLabel, String subscription);

    @Query("UPDATE proxy SET label = :newLabel, config = :config WHERE label = :oldLabel AND subscription = :subscription")
    public abstract void updateLabelAndConfig(String oldLabel, String newLabel, String subscription, String config);

    @Query("DELETE FROM proxy WHERE label = :label AND subscription = :subscription")
    public abstract void delete(String label, String subscription);

    @Query("UPDATE proxy SET note = :note WHERE id = :id AND note IS NULL")
    public abstract void restoreSubscriptionNote(long id, String note);

    @Query("DELETE FROM proxy WHERE subscription = :subscription")
    public abstract void deleteBySubscription(String subscription);

    @Query("SELECT * FROM proxy WHERE id = :id")
    public abstract Proxy findById(long id);

    @Query("SELECT * FROM proxy WHERE protocol = :protocol")
    public abstract @NonNull List<@NonNull Proxy> findByProtocol(String protocol);

    @Query("DELETE FROM proxy")
    public abstract void deleteAll();
}
