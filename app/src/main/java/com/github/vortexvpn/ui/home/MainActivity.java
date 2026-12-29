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

    private int currentNavId = R.id.home;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        BlackBackground.apply(this);

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);
        getLifecycle().addObserver(new ConnectionUi(this));

        ActionBar actionBar = getSupportActionBar();

        // request notification permission
        if (savedInstanceState == null && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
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
            currentNavId = R.id.home;
            getSupportFragmentManager()
                    .beginTransaction()
                    .replace(R.id.nav_host_fragment, new HomeFragment())
                    .commit();
            if (actionBar != null) {
                actionBar.setTitle(R.string.app_name);
            }
        } else {
            currentNavId = savedInstanceState.getInt("CURRENT_NAV_ID", R.id.home);
        }

        BottomNavigationView navigationView = findViewById(R.id.navView);
        if (savedInstanceState != null) {
            MenuItem selected = navigationView.getMenu().findItem(currentNavId);
            if (selected != null) {
                selected.setChecked(true);
                if (actionBar != null) actionBar.setTitle(currentNavId == R.id.home
                        ? getString(R.string.app_name) : selected.getTitle());
            }
        }
        navigationView.setOnItemSelectedListener(item -> {
            int itemId = item.getItemId();
            if (itemId == currentNavId && getSupportFragmentManager().findFragmentById(R.id.nav_host_fragment) != null) {
                return true;
            }

            Fragment fragment = null;
            int titleRes = 0;
            if (itemId == R.id.home) {
                fragment = new HomeFragment();
                titleRes = R.string.app_name;
            } else if (itemId == R.id.proxies) {
                fragment = new ProxiesFragment2();
                titleRes = R.string.proxies;
            } else if (itemId == R.id.logs) {
                fragment = new LogsFragment();
                titleRes = R.string.logs_tab;
            } else if (itemId == R.id.settings) {
                fragment = new AllSettingsFragment();
                titleRes = R.string.settings;
            }

            if (fragment != null) {
                currentNavId = itemId;
                getSupportFragmentManager()
                        .beginTransaction()
                        .setReorderingAllowed(true)
                        .setCustomAnimations(R.anim.vortex_page_enter, R.anim.vortex_page_exit)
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

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt("CURRENT_NAV_ID", currentNavId);
    }

    /**
     * Switches to the Proxies tab when the user taps the Selected Profile Card on the Home screen.
     */
    public void openProxiesTab() {
        BottomNavigationView navigationView = findViewById(R.id.navView);
        if (navigationView != null) {
            navigationView.setSelectedItemId(R.id.proxies);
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
        if (com.github.vortexvpn.service.sharelink.ShareLinkRegistry.isSupportedShareScheme(uri.toString())) {
            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowTextImport(
                    this,
                    uri.toString(),
                    null,
                    null
            );
        } else if ("content".equalsIgnoreCase(scheme) || "file".equalsIgnoreCase(scheme)) {
            final android.content.Context appCtx = getApplicationContext();
            com.github.vortexvpn.database.AppDatabase.getIoExecutor().execute(() -> {
                try (java.io.InputStream is = appCtx.getContentResolver().openInputStream(uri)) {
                    if (is == null) {
                        return;
                    }
                    byte[] rawBytes = com.github.vortexvpn.service.sharing.ProfileImportFile.read(is);
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowFileImport(
                                MainActivity.this, rawBytes, null, null);
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        new androidx.appcompat.app.AlertDialog.Builder(MainActivity.this)
                                .setTitle(R.string.error)
                                .setMessage(e.getMessage())
                                .setPositiveButton(R.string.ok, null)
                                .show();
                    });
                }
            });
        }
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        return super.onOptionsItemSelected(item);
    }
}
