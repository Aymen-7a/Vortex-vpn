package com.github.vortexvpn.service;

import android.content.Context;
import android.content.res.Configuration;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;

import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Localized 1-second (1000ms) transition notification service for Vortex VPN.
 * Displays a 1-second localized confirmation ('Connected' / 'تم الاتصال بنجاح' or
 * 'Connection Failed — Retrying…' / 'فشل الاتصال — جارٍ إعادة المحاولة…') on every
 * tunnel state transition via both the in-app Compose Snackbar/Popup overlay and
 * an auto-cancelled 1-second Android Toast.
 */
public final class VortexTransitionNotificationService {

    public static final long NOTIFICATION_DURATION_MS = 1_000L;

    public static final class TransitionNotificationRecord {
        public final VortexVpnService.QuickPopupEvent event;
        public final String title;
        public final String subtitle;
        public final long durationMs;
        public final int attemptNumber;
        public final long timestampMs;

        public TransitionNotificationRecord(
                VortexVpnService.QuickPopupEvent event,
                String title,
                String subtitle,
                long durationMs,
                int attemptNumber,
                long timestampMs) {
            this.event = event;
            this.title = title;
            this.subtitle = subtitle;
            this.durationMs = durationMs;
            this.attemptNumber = attemptNumber;
            this.timestampMs = timestampMs;
        }
    }

    private final AtomicInteger totalNotificationsDispatched = new AtomicInteger(0);
    private final AtomicLong lastNotificationTimestampMs = new AtomicLong(0L);
    private volatile TransitionNotificationRecord lastRecord = null;
    private Toast activeToast = null;

    public TransitionNotificationRecord notifyStateTransition(
            Context context,
            VortexVpnService.QuickPopupEvent event,
            int attemptNumber,
            boolean hasActiveUiListeners) {
        if (event == null) {
            return null;
        }
        String title = resolveLocalizedTitle(context, event);
        String subtitle = resolveLocalizedSubtitle(context, event);
        long now = System.currentTimeMillis();

        TransitionNotificationRecord record = new TransitionNotificationRecord(
                event,
                title,
                subtitle,
                NOTIFICATION_DURATION_MS,
                attemptNumber,
                now
        );
        this.lastRecord = record;
        this.lastNotificationTimestampMs.set(now);
        this.totalNotificationsDispatched.incrementAndGet();

        // When no UI fragment listener is bound to render the in-app 1-second Snackbar/Card overlay,
        // display a 1-second localized Toast cancelled explicitly after NOTIFICATION_DURATION_MS (1000ms).
        if (context != null && !hasActiveUiListeners) {
            showOneSecondLocalizedToast(context, title);
        }
        return record;
    }

    private void showOneSecondLocalizedToast(Context context, String message) {
        if (context == null || message == null || message.isEmpty()) {
            return;
        }
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper == null) {
                return;
            }
            Handler handler = new Handler(mainLooper);
            handler.post(() -> {
                try {
                    if (activeToast != null) {
                        activeToast.cancel();
                    }
                    Context localizedCtx = MyApplication.getLocalizedContext(context);
                    Toast toast = Toast.makeText(localizedCtx, message, Toast.LENGTH_SHORT);
                    activeToast = toast;
                    toast.show();
                    handler.postDelayed(() -> {
                        try {
                            toast.cancel();
                        } catch (Throwable ignored) {
                        }
                    }, NOTIFICATION_DURATION_MS);
                } catch (Throwable ignored) {
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public static String resolveLocalizedTitle(Context context, VortexVpnService.QuickPopupEvent event) {
        if (event == null) return "";
        if (context != null) {
            try {
                int resId = getTitleResId(event);
                String resolved = MyApplication.getLocalizedString(context, resId);
                if (resolved != null && !resolved.isEmpty()) {
                    return resolved;
                }
            } catch (Throwable ignored) {
            }
        }
        String lang = resolveActiveLanguageCode(context);
        return resolveFallbackTitleForLanguage(lang, event);
    }

    public static String resolveLocalizedSubtitle(Context context, VortexVpnService.QuickPopupEvent event) {
        if (event == null) return "";
        if (context != null) {
            try {
                int resId = getSubtitleResId(event);
                String resolved = MyApplication.getLocalizedString(context, resId);
                if (resolved != null && !resolved.isEmpty()) {
                    return resolved;
                }
            } catch (Throwable ignored) {
            }
        }
        String lang = resolveActiveLanguageCode(context);
        return resolveFallbackSubtitleForLanguage(lang, event);
    }

    public static String resolveFallbackTitleForLanguage(String languageCode, VortexVpnService.QuickPopupEvent event) {
        if (event == null) return "";
        boolean isArabic = languageCode != null && languageCode.toLowerCase(Locale.ROOT).startsWith("ar");
        switch (event) {
            case CONNECTED_SUCCESS:
                return isArabic ? "تم الاتصال بنجاح" : "Connected Successfully";
            case CONNECTION_FAILED:
                return isArabic ? "فشل الاتصال" : "Connection failed";
            case CONNECTION_FAILED_RETRYING:
                return isArabic ? "فشل الاتصال — جارٍ إعادة المحاولة…" : "Connection Failed — Retrying…";
            case PAUSED_AIRPLANE_MODE:
                return isArabic ? "تم انقطاع الشبكة — في انتظار الاتصال" : "Network Disconnected — Waiting to Connect";
            case NETWORK_RESTORED_RESUMING:
                return isArabic ? "تم إعادة الاتصال" : "Reconnecting…";
            default:
                return "";
        }
    }

    public static String resolveFallbackSubtitleForLanguage(String languageCode, VortexVpnService.QuickPopupEvent event) {
        if (event == null) return "";
        boolean isArabic = languageCode != null && languageCode.toLowerCase(Locale.ROOT).startsWith("ar");
        switch (event) {
            case CONNECTED_SUCCESS:
                return isArabic ? "النفق نشط وجاهز لتمرير البيانات" : "VPN tunnel is active and ready";
            case CONNECTION_FAILED:
                return isArabic ? "راجع السجل لمعرفة السبب" : "See the log for details";
            case CONNECTION_FAILED_RETRYING:
                return isArabic ? "لم تتم المصادقة، تتم إعادة المحاولة تلقائياً" : "Authentication not completed, retrying automatically";
            case PAUSED_AIRPLANE_MODE:
                return isArabic ? "سيعاود الاتصال تلقائياً فور عودة الشبكة" : "Will resume automatically when network returns";
            case NETWORK_RESTORED_RESUMING:
                return isArabic ? "جارٍ الاتصال التلقائي بعنوان IP الجديد" : "Reconnecting automatically on new carrier IP";
            default:
                return "";
        }
    }

    private static int getTitleResId(VortexVpnService.QuickPopupEvent event) {
        switch (event) {
            case CONNECTED_SUCCESS:
                return R.string.quick_popup_connected_title;
            case CONNECTION_FAILED:
                return R.string.ui_status_failed;
            case CONNECTION_FAILED_RETRYING:
                return R.string.quick_popup_failed_retrying_title;
            case PAUSED_AIRPLANE_MODE:
                return R.string.quick_popup_airplane_paused_title;
            case NETWORK_RESTORED_RESUMING:
                return R.string.quick_popup_network_restored_title;
            default:
                return R.string.quick_popup_connected_title;
        }
    }

    private static int getSubtitleResId(VortexVpnService.QuickPopupEvent event) {
        switch (event) {
            case CONNECTED_SUCCESS:
                return R.string.quick_popup_connected_subtitle;
            case CONNECTION_FAILED:
                return R.string.ui_status_details;
            case CONNECTION_FAILED_RETRYING:
                return R.string.quick_popup_failed_retrying_subtitle;
            case PAUSED_AIRPLANE_MODE:
                return R.string.quick_popup_airplane_paused_subtitle;
            case NETWORK_RESTORED_RESUMING:
                return R.string.quick_popup_network_restored_subtitle;
            default:
                return R.string.quick_popup_connected_subtitle;
        }
    }

    private static String resolveActiveLanguageCode(Context context) {
        if (context != null) {
            try {
                String saved = MyApplication.getAppLanguage(context);
                if (saved != null && !saved.isEmpty() && !"system".equalsIgnoreCase(saved)) {
                    return saved;
                }
                Configuration cfg = context.getResources().getConfiguration();
                if (cfg != null && !cfg.getLocales().isEmpty()) {
                    return cfg.getLocales().get(0).getLanguage();
                }
            } catch (Throwable ignored) {
            }
        }
        return Locale.getDefault().getLanguage();
    }

    public TransitionNotificationRecord getLastRecord() {
        return lastRecord;
    }

    public int getTotalNotificationsDispatched() {
        return totalNotificationsDispatched.get();
    }
}
