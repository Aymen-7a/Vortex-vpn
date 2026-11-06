package com.github.vortexvpn.ui.home;

import android.Manifest;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.MenuItem;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.google.android.material.bottomnavigation.BottomNavigationView;

import com.github.vortexvpn.R;
import com.github.vortexvpn.ui.BlackBackground;

public class MainActivity extends AppCompatActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        BlackBackground.apply(this);

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);

        ActionBar actionBar = getSupportActionBar();

        // request notification permission
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ActivityCompat.requestPermissions(
                        this,
                        new String[]{Manifest.permission.POST_NOTIFICATIONS},
                        2
                );
            }
        }

        // show home by default
        if (savedInstanceState == null) {
            getSupportFragmentManager()
                    .beginTransaction()
                    .replace(R.id.nav_host_fragment, new HomeFragment())
                    .commit();
            if (actionBar != null) {
                actionBar.setTitle(R.string.app_name);
            }
        }

        BottomNavigationView navigationView = findViewById(R.id.navView);
        navigationView.setOnItemSelectedListener(item -> {
            Fragment fragment = null;
            int titleRes = 0;
            if (item.getItemId() == R.id.home) {
                fragment = new HomeFragment();
                titleRes = R.string.app_name;
            } else if (item.getItemId() == R.id.proxies) {
                fragment = new ProxiesFragment2();
                titleRes = R.string.proxies;
            } else if (item.getItemId() == R.id.logs) {
                fragment = new LogsFragment();
                titleRes = R.string.logs_tab;
            } else if (item.getItemId() == R.id.settings) {
                fragment = new AllSettingsFragment();
                titleRes = R.string.settings;
            }

            if (fragment != null) {
                getSupportFragmentManager()
                        .beginTransaction()
                        .replace(R.id.nav_host_fragment, fragment)
                        .commit();
                if (actionBar != null && titleRes != 0) {
                    actionBar.setTitle(titleRes);
                }
                return true;
            }

            return false;
        });
        if (savedInstanceState == null) {
            handleIncomingShareIntent(getIntent());
        }
    }

    public void openLogsTab() {
        BottomNavigationView navigationView = findViewById(R.id.navView);
        if (navigationView != null) {
            navigationView.setSelectedItemId(R.id.logs);
        }
    }

    @Override
    protected void onNewIntent(android.content.Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShareIntent(intent);
    }

    private void handleIncomingShareIntent(android.content.Intent intent) {
        if (intent == null || intent.getData() == null) return;
        String action = intent.getAction();
        if (!android.content.Intent.ACTION_VIEW.equals(action)) return;

        android.net.Uri uri = intent.getData();
        String scheme = uri.getScheme();
        try {
            if ("vortexvpn".equalsIgnoreCase(scheme)) {
                com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowTextImport(
                        this,
                        uri.toString(),
                        null,
                        null
                );
            } else if ("content".equalsIgnoreCase(scheme) || "file".equalsIgnoreCase(scheme)) {
                try (java.io.InputStream is = getContentResolver().openInputStream(uri)) {
                    if (is != null) {
                        byte[] rawBytes = org.apache.commons.io.IOUtils.toByteArray(is);
                        boolean isZipOrVtx = rawBytes.length >= 4 && rawBytes[0] == 0x50 && rawBytes[1] == 0x4B;
                        if (isZipOrVtx) {
                            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowArchiveImport(
                                    this,
                                    rawBytes,
                                    null,
                                    null
                            );
                        } else {
                            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowTextImport(
                                    this,
                                    new String(rawBytes, java.nio.charset.StandardCharsets.UTF_8),
                                    null,
                                    null
                            );
                        }
                    }
                }
            }
        } catch (Exception e) {
            new androidx.appcompat.app.AlertDialog.Builder(this)
                    .setTitle(R.string.error)
                    .setMessage(e.getMessage())
                    .setPositiveButton(R.string.ok, null)
                    .show();
        }
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        return super.onOptionsItemSelected(item);
    }
}
