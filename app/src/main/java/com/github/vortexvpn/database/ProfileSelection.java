package com.github.vortexvpn.database;

import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.SharePayload;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Re-resolve the exact IDs after confirmation or a document picker. Never fall back to all. */
public final class ProfileSelection {
    private ProfileSelection() {}

    public static List<Proxy> forBackup(AppDatabase db, long[] ids) {
        return db.runInTransaction(() -> read(db.proxyDao(), ids, false));
    }

    public static List<Proxy> delete(AppDatabase db, long[] ids) {
        return db.runInTransaction(() -> {
            ProxyDao dao = db.proxyDao();
            List<Proxy> rows = read(dao, ids, true);
            if (dao.deleteSelection(rows) != rows.size()) throw new IllegalStateException("Selection changed");
            return rows;
        });
    }

    private static List<Proxy> read(ProxyDao dao, long[] ids, boolean allowLocked) {
        if (ids == null || ids.length == 0) throw new IllegalArgumentException("Empty selection");
        long[] sorted = ids.clone();
        Arrays.sort(sorted);
        List<Proxy> rows = new ArrayList<>(sorted.length);
        // Keep each query below the SQLite bind limit on older Android devices.
        for (int i = 0; i < sorted.length; i += 900) {
            rows.addAll(dao.findSelected(Arrays.copyOfRange(sorted, i, Math.min(i + 900, sorted.length))));
        }
        if (rows.size() != sorted.length) throw new IllegalStateException("Selection changed");
        for (int i = 0; i < rows.size(); i++) {
            Proxy row = rows.get(i);
            if (row.id != sorted[i] || (i > 0 && sorted[i] == sorted[i - 1])
                    || SharePayload.isInternalOutbound(row)
                    || (!allowLocked && LockedProfileVault.isLockedConfig(row.config))) {
                throw new IllegalStateException("Invalid profile selection");
            }
        }
        return rows;
    }
}
