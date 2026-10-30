package cn.gov.xivpn2.tunnel;

import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArraySet;

public class VortexLogManager {

    private static final String TAG = "VortexLog";
    private static final int MAX_LINES = 500;
    private static final List<String> logs = new ArrayList<>();
    private static final CopyOnWriteArraySet<LogListener> listeners = new CopyOnWriteArraySet<>();
    private static final Handler mainHandler = new Handler(Looper.getMainLooper());

    public interface LogListener {
        void onNewLog(String formattedLine, List<String> allLogs);
        void onLogsCleared();
    }

    public static void log(String category, String message) {
        if (message == null) return;
        SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss", Locale.US);
        String timestamp = sdf.format(new Date());
        String line = "[" + timestamp + "] [" + category + "] " + message;
        Log.i(TAG, line);

        List<String> snapshot;
        synchronized (logs) {
            logs.add(line);
            while (logs.size() > MAX_LINES) {
                logs.remove(0);
            }
            snapshot = new ArrayList<>(logs);
        }

        mainHandler.post(() -> {
            for (LogListener listener : listeners) {
                listener.onNewLog(line, snapshot);
            }
        });
    }

    public static void clear() {
        synchronized (logs) {
            logs.clear();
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
