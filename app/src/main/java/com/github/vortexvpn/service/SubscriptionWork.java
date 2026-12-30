package com.github.vortexvpn.service;

import static android.content.Context.MODE_PRIVATE;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.preference.PreferenceManager;
import androidx.work.ForegroundInfo;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import javax.net.ssl.X509TrustManager;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.NotificationID;
import com.github.vortexvpn.R;
import com.github.vortexvpn.Utils;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.ProxyDao;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.database.Rules;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.service.sharelink.BadShareLinkException;
import com.github.vortexvpn.service.sharelink.MarshalProxyException;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.ui.CrashLogActivity;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

public class SubscriptionWork extends Worker {
    private static final String TAG = "SubscriptionWorker";

    public SubscriptionWork(@NonNull Context context, @NonNull WorkerParameters workerParams) {
        super(context, workerParams);
    }

    @NonNull
    @Override
    public Result doWork() {
        Log.i(TAG, "doWork");

        boolean autoUpdate = getInputData().getBoolean("AUTO_UPDATE", true);
        String updateOne = getInputData().getString("UPDATE_ONE");

        Notification foregroundNotification = new Notification.Builder(getApplicationContext(), "VortexVPNSubscriptions")
                .setContentText(getApplicationContext().getString(R.string.subscription_updating))
                .setOngoing(true)
                .setSmallIcon(R.drawable.baseline_refresh_24)
                .build();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            setForegroundAsync(new ForegroundInfo(NotificationID.getID(), foregroundNotification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE));
        } else {
            setForegroundAsync(new ForegroundInfo(NotificationID.getID(), foregroundNotification));
        }

        try {
            Thread.sleep(1000);
        } catch (InterruptedException e) {
            Log.e(TAG, "sleep", e);
            return Result.success();
        }

        OkHttpClient.Builder builder = new OkHttpClient.Builder();

        if (PreferenceManager.getDefaultSharedPreferences(getApplicationContext()).getBoolean("subscription_no_verify", true)) {
            Log.w(TAG, "subscription no verify (HTTPS certificate verification disabled for subscription fetch only)");
            builder.sslSocketFactory(Utils.trustAllSslSocketFactory, ((X509TrustManager) Utils.trustAllCerts[0]));
            builder.hostnameVerifier((hostname, session) -> true);
        }

        OkHttpClient client = builder.build();
        for (Subscription subscription : AppDatabase.getInstance().subscriptionDao().findAll()) {

            if (subscription.autoUpdate == 0 && autoUpdate) {
                Log.d(TAG, "skip auto update: " + subscription.label);
                continue;
            }

            if (!autoUpdate && updateOne != null && !updateOne.isEmpty() && !updateOne.equals(subscription.label)) {
                Log.d(TAG, "skip update one: " + subscription.label);
                continue;
            }

            Log.i(TAG, "Updating subscription");

            Response response = null;
            int statusCode = -1;
            try {

                Request request = new Request.Builder()
                        .url(subscription.url)
                        .header("User-Agent", "VortexVPN/" + BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + ")")
                        .build();

                response = client.newCall(request).execute();

                statusCode = response.code();
                if (!response.isSuccessful() || response.body() == null) throw new IOException("Subscription unavailable");
                String body = response.body().string();
                refreshProfiles(subscription, body);

                Notification notification = new Notification.Builder(getApplicationContext(), "VortexVPNSubscriptions")
                        .setContentTitle(getApplicationContext().getString(R.string.subscription_updated) + subscription.label)
                        .setSmallIcon(R.drawable.outline_info_24)
                        .build();
                getApplicationContext().getSystemService(NotificationManager.class).notify(NotificationID.getID(), notification);

            } catch (Exception e) {

                Log.e(TAG, "Subscription update failed");

                String fileName = "subscription_" + UUID.randomUUID() + ".txt";
                File file = new File(getApplicationContext().getCacheDir(), fileName);

                try {
                    String report = "Could not update subscription (" + e.getClass().getSimpleName() + ")"
                            + (statusCode > 0 ? "\nHTTP status " + statusCode : "");
                    try (FileOutputStream outputStream = new FileOutputStream(file)) {
                        outputStream.write(report.getBytes(StandardCharsets.UTF_8));
                    }
                } catch (IOException e2) {
                    Log.e(TAG, "write crash log", e2);
                }

                Intent intent = new Intent(getApplicationContext(), CrashLogActivity.class);
                intent.putExtra("FILE", fileName);

                Notification notification = new Notification.Builder(getApplicationContext(), "VortexVPNSubscriptions")
                        .setContentTitle(getApplicationContext().getString(R.string.subscription_error) + subscription.label)
                        .setContentText(getApplicationContext().getString(R.string.click_for_details))
                        .setSmallIcon(R.drawable.baseline_error_24)
                        .setContentIntent(PendingIntent.getActivity(getApplicationContext(), NotificationID.getID(), intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE))
                        .build();

                getApplicationContext().getSystemService(NotificationManager.class).notify(NotificationID.getID(), notification);

            } finally {
                if (response != null) {
                    try {
                        response.close();
                    } catch (Exception e) {
                        Log.e(TAG, "close response", e);
                    }
                }
            }
        }

        try {
            android.content.SharedPreferences sp = MyApplication.getSecureSharedPreferences(getApplicationContext());
            if (sp != null) {
                Rules.resetDeletedProxies(sp, getApplicationContext().getFilesDir());
            }
        } catch (IOException e) {
            Log.e(TAG, "reset deleted proxies", e);
        }

        VortexVpnService.markConfigStale(getApplicationContext());

        Log.i(TAG, "doWork finish");
        return Result.success();
    }

    // A refresh replaces rows. Restore only local annotations owned by this subscription,
    // never carrying them to a protected profile or overwriting a new creator note.
    static void refreshProfiles(Subscription subscription, String body) {
        AppDatabase db = AppDatabase.getInstance();
        db.runInTransaction(() -> {
            Subscription owner = db.subscriptionDao().findByLabel(subscription.label);
            if (owner == null || owner.id != subscription.id || !java.util.Objects.equals(owner.url, subscription.url)) return;
            ProxyDao dao = db.proxyDao();
            Map<String, Proxy> annotated = new HashMap<>();
            for (Proxy old : dao.findBySubscription(subscription.label)) {
                if (old.note != null && !LockedProfileVault.isLockedConfig(old.config)) annotated.put(old.label, old);
            }
            dao.deleteBySubscription(subscription.label);
            if ("v2rayng".equals(subscription.type)) {
                parseV2rayng(body, subscription.label);
            } else if ("xray-json".equals(subscription.type)) {
                parseXrayJson(body, subscription.label);
            } else {
                throw new IllegalArgumentException("Unknown subscription type");
            }
            if (!annotated.isEmpty()) {
                for (Proxy fresh : dao.findBySubscription(subscription.label)) {
                    Proxy old = annotated.get(fresh.label);
                    if (old != null && fresh.note == null && java.util.Objects.equals(old.protocol, fresh.protocol)
                            && !LockedProfileVault.isLockedConfig(fresh.config)) {
                        dao.restoreSubscriptionNote(fresh.id, old.note);
                    }
                }
            }
        });
    }

    public static void parseXrayJson(String text, String subscription) {
        Gson gson = new Gson();
        JsonArray jsonArray = gson.fromJson(text, JsonArray.class);

        for (int i = 0; i < jsonArray.size(); i++) {
            JsonObject jsonObject = jsonArray.get(i).getAsJsonObject();

            String remarks = "";
            if (jsonObject.has("remarks") && !jsonObject.get("remarks").isJsonNull() && jsonObject.get("remarks").isJsonPrimitive()) {
                remarks = jsonObject.get("remarks").getAsString();
            }
            if (remarks == null || remarks.isBlank()) remarks = "Configuration " + i;
            jsonObject.remove("remarks");

            Proxy proxy = new Proxy();
            proxy.protocol = "xray-json";
            proxy.subscription = subscription;
            proxy.config = gson.toJson(jsonObject);
            proxy.label = remarks;

            String baseLabel = proxy.label;
            int n = 2;
            while (AppDatabase.getInstance().proxyDao().find(proxy.label, proxy.subscription) != null) {
                proxy.label = baseLabel + " " + n;
                n++;
            }

            AppDatabase.getInstance().proxyDao().add(proxy);
        }
    }

    public static void parseV2rayng(String text, String label) {
        String textDecoded = new String(Base64.decode(text, Base64.DEFAULT), StandardCharsets.UTF_8);
        String[] lines = textDecoded.split("\\r?\\n");

        for (String line : lines) {
            line = line.replace(" ", "%20").replace("|", "%7c");

            try {
                parseLine(line, label);
            } catch (Exception e) {
                Log.e(TAG, "Invalid subscription entry");
            }
        }
    }

    public static void parseLine(String line, String subscription) throws BadShareLinkException {
        Proxy proxy = ShareLinkRegistry.parse(line);
        if (proxy == null) return;

        proxy.subscription = subscription;
        int n = 2;
        String baseLabel = proxy.label;

        while (AppDatabase.getInstance().proxyDao().find(proxy.label, proxy.subscription) != null) {
            proxy.label = baseLabel + " " + n;
            n++;
        }
        AppDatabase.getInstance().proxyDao().add(proxy);
    }

    public static String marshalProxy(Proxy proxy) throws MarshalProxyException {
        return ShareLinkRegistry.marshal(proxy);
    }
}
