package com.github.vortexvpn.tunnel;

import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.atomic.AtomicBoolean;

public class VortexLogManager {

    private static final String TAG = "VortexLog";
    private static final int MAX_LINES = 250;
    private static final long DEDUP_WINDOW_MS = 2000L;
    private static final long UI_UPDATE_THROTTLE_MS = 200L;

    private static final List<String> logs = new ArrayList<>();
    private static final CopyOnWriteArraySet<LogListener> listeners = new CopyOnWriteArraySet<>();
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());
    private static final SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss", Locale.US);
    private static final AtomicBoolean uiNotifyScheduled = new AtomicBoolean(false);

    private static String lastRawKey = "";
    private static long lastLogTimeMs = 0L;
    private static String latestLine = "";

    public interface LogListener {
        void onNewLog(String formattedLine, List<String> allLogs);
        void onLogsCleared();
    }

    public static void log(String category, String message) {
        if (message == null) return;
        long now = System.currentTimeMillis();
        String rawKey = category + "|" + message;
        String line;

        synchronized (logs) {
            if (rawKey.equals(lastRawKey) && (now - lastLogTimeMs) < DEDUP_WINDOW_MS) {
                return;
            }
            lastRawKey = rawKey;
            lastLogTimeMs = now;

            String timestamp = sdf.format(new Date(now));
            line = "[" + timestamp + "] [" + category + "] " + message;
            latestLine = line;
            logs.add(line);
            while (logs.size() > MAX_LINES) {
                logs.remove(0);
            }
        }

        Log.i(TAG, line);

        if (!listeners.isEmpty() && uiNotifyScheduled.compareAndSet(false, true)) {
            mainHandler.postDelayed(() -> {
                uiNotifyScheduled.set(false);
                List<String> snapshot;
                String last;
                synchronized (logs) {
                    snapshot = new ArrayList<>(logs);
                    last = latestLine;
                }
                for (LogListener listener : listeners) {
                    listener.onNewLog(last, snapshot);
                }
            }, UI_UPDATE_THROTTLE_MS);
        }
    }

    public static void clear() {
        synchronized (logs) {
            logs.clear();
            lastRawKey = "";
            lastLogTimeMs = 0L;
            latestLine = "";
        }
        mainHandler.post(() -> {
            for (LogListener listener : listeners) {
                listener.onLogsCleared();
            }
        });
    }

    public static List<String> getLogs() {
        synchronized (logs) {
            return new ArrayList<>(logs);
        }
    }

    public static String getAllLogsAsText() {
        synchronized (logs) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < logs.size(); i++) {
                sb.append(logs.get(i));
                if (i < logs.size() - 1) {
                    sb.append("\n");
                }
            }
            return sb.toString();
        }
    }

    public static void addListener(LogListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public static void removeListener(LogListener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }
}
