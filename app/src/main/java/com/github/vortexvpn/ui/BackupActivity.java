package com.github.vortexvpn.ui;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.MenuItem;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.button.MaterialButton;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;

import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;
import com.github.vortexvpn.Utils;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Rules;
import com.github.vortexvpn.database.Subscription;

public class BackupActivity extends AppCompatActivity {

    private static final String TAG = "BackupActivity";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_backup);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) {
            actionBar.setDisplayHomeAsUpEnabled(true);
            actionBar.setTitle(R.string.backup);
        }

        MaterialButton backupButton = findViewById(R.id.backup);
        MaterialButton restoreButton = findViewById(R.id.restore);

        backupButton.setOnClickListener(view -> {
            java.text.SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd_HH-mm", Locale.getDefault());
            String datetime = sdf.format(new Date());

            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/zip");
            intent.putExtra(Intent.EXTRA_TITLE, "vortex_backup_" + datetime + ".zip");

            startActivityForResult(intent, 1);
        });

        restoreButton.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/zip");

            startActivityForResult(intent, 2);
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (data == null) return;
        Uri uri = data.getData();
        if (uri == null) return;

        Gson gson = new GsonBuilder().excludeFieldsWithoutExposeAnnotation().setPrettyPrinting().create();

        if (requestCode == 1 && resultCode == RESULT_OK) {
            Log.d(TAG, "on activity result: save " + uri);

            try {
                ParcelFileDescriptor parcelFileDescriptor = getContentResolver().openFileDescriptor(uri, "w");
                if (parcelFileDescriptor == null)
                    throw new IOException("null parcel file descriptor");

                FileOutputStream fileOutputStream = new FileOutputStream(parcelFileDescriptor.getFileDescriptor());

                ZipOutputStream zip = new ZipOutputStream(fileOutputStream);
                zip.setComment("Vortex VPN");
                zip.setMethod(ZipOutputStream.STORED);

                Utils.addFileToZip(zip, "version.txt", String.valueOf(BuildConfig.VERSION_CODE).getBytes(StandardCharsets.UTF_8));

                List<Proxy> proxies = AppDatabase.getInstance().proxyDao().findAll();
                Utils.addFileToZip(zip, "proxies.json", gson.toJson(proxies).getBytes(StandardCharsets.UTF_8));

                List<Subscription> subscriptions = AppDatabase.getInstance().subscriptionDao().findAll();
                Utils.addFileToZip(zip, "subscriptions.json", gson.toJson(subscriptions).getBytes(StandardCharsets.UTF_8));

                Utils.addFileToZip(zip, "rules.json", new File(getFilesDir(), "rules.json"));
                Utils.addFileToZip(zip, "dns.json", new File(getFilesDir(), "dns.json"));

                zip.close();
                fileOutputStream.close();
                parcelFileDescriptor.close();
            } catch (IOException e) {
                Log.e(TAG, "backup error", e);
                new AlertDialog.Builder(this)
                        .setTitle(R.string.error)
                        .setMessage(getString(R.string.backup_error) + e.getClass().getName() + ": " + e.getMessage())
                        .setPositiveButton(R.string.ok, null)
                        .show();
            }

            Toast.makeText(this, R.string.backup_finished, Toast.LENGTH_SHORT).show();
        }

        if (requestCode == 2 && resultCode == RESULT_OK) {
            try {
                InputStream inputStream = getContentResolver().openInputStream(uri);
                if (inputStream == null) throw new IOException("null input stream");

                AppDatabase.getInstance().runInTransaction(() -> {
                    try {
                        ZipInputStream zipInputStream = new ZipInputStream(inputStream);

                        int versionCode = -1;
                        String proxiesJson = null;
                        String subscriptionsJson = null;

                        ZipEntry nextEntry = zipInputStream.getNextEntry();
                        while (nextEntry != null) {
                            byte[] bytes = new byte[Math.toIntExact(nextEntry.getSize())];
                            IOUtils.readFully(zipInputStream, bytes);
                            String content = new String(bytes, StandardCharsets.UTF_8);

                            String fileName = nextEntry.getName();

                            switch (fileName) {
                                case "proxies.json":
                                    proxiesJson = content;
                                    break;
                                case "subscriptions.json":
                                    subscriptionsJson = content;
                                    break;
                                case "rules.json":
                                    FileUtils.writeStringToFile(new File(getFilesDir(), "rules.json"), content, StandardCharsets.UTF_8);
                                    break;
                                case "dns.json":
                                    FileUtils.writeStringToFile(new File(getFilesDir(), "dns.json"), content, StandardCharsets.UTF_8);
                                    break;
                                case "version.txt":
                                    versionCode = Integer.parseInt(content.trim());
                                    break;
                            }
                            nextEntry = zipInputStream.getNextEntry();
                        }

                        if (proxiesJson != null) {
                            List<Proxy> proxies;
                            if (versionCode > 0 && versionCode < 390) {
                                JsonArray jsonArray = gson.fromJson(proxiesJson, JsonArray.class);
                                proxies = new ArrayList<>(jsonArray.size());
                                for (JsonElement jsonElement : jsonArray) {
                                    JsonObject jsonObject = jsonElement.getAsJsonObject();
                                    Proxy p = new Proxy();
                                    p.subscription = jsonObject.get("b").getAsString();
                                    p.protocol = jsonObject.get("c").getAsString();
                                    p.label = jsonObject.get("d").getAsString();
                                    p.config = jsonObject.get("e").getAsString();
                                    proxies.add(p);
                                }
                            } else {
                                proxies = gson.fromJson(proxiesJson, new TypeToken<List<Proxy>>() {}.getType());
                            }
                            AppDatabase.getInstance().proxyDao().deleteAll();
                            for (Proxy proxy : proxies) {
                                AppDatabase.getInstance().proxyDao().add(proxy);
                            }
                        }

                        if (subscriptionsJson != null) {
                            List<Subscription> subscriptions;
                            if (versionCode > 0 && versionCode < 390) {
                                JsonArray jsonArray = gson.fromJson(subscriptionsJson, JsonArray.class);
                                subscriptions = new ArrayList<>(jsonArray.size());
                                for (JsonElement jsonElement : jsonArray) {
                                    JsonObject jsonObject = jsonElement.getAsJsonObject();
                                    Subscription p = new Subscription();
                                    p.label = jsonObject.get("b").getAsString();
                                    p.url = jsonObject.get("c").getAsString();
                                    subscriptions.add(p);
                                }
                            } else {
                                subscriptions = gson.fromJson(subscriptionsJson, new TypeToken<List<Subscription>>() {}.getType());
                            }
                            AppDatabase.getInstance().subscriptionDao().deleteAll();
                            for (Subscription sub : subscriptions) {
                                AppDatabase.getInstance().subscriptionDao().insert(sub);
                            }
                        }

                        zipInputStream.close();
                    } catch (Exception e) {
                        Log.d(TAG, "restore in transaction", e);
                        throw new RuntimeException(e);
                    }
                });

                inputStream.close();
                Rules.resetDeletedProxies(getSharedPreferences(MyApplication.PREFS_NAME, MODE_PRIVATE), getApplicationContext().getFilesDir());

            } catch (Exception e) {
                Log.e(TAG, "restore error", e);
                new AlertDialog.Builder(this)
                        .setTitle(R.string.error)
                        .setMessage(getString(R.string.restore_error) + e.getClass().getName() + ": " + e.getMessage())
                        .setPositiveButton(R.string.ok, null)
                        .show();
            }

            Toast.makeText(this, R.string.restore_finished, Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
