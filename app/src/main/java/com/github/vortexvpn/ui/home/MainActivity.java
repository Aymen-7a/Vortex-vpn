package com.github.vortexvpn.ui.home;

import android.Manifest;
import android.animation.ValueAnimator;
import android.content.Intent;
import android.net.Uri;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.MenuItem;

import androidx.activity.EdgeToEdge;
import androidx.activity.OnBackPressedCallback;
import androidx.annotation.NonNull;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.content.IntentCompat;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;
import androidx.fragment.app.FragmentTransaction;

import com.google.android.material.bottomnavigation.BottomNavigationView;

import com.github.vortexvpn.R;
import com.github.vortexvpn.service.sharing.ProtectedShareFileProvider;
import com.github.vortexvpn.ui.BlackBackground;

public class MainActivity extends AppCompatActivity {

    private int currentNavId = R.id.home;
    private boolean selectingFromHome;
    private final OnBackPressedCallback backToHome = new OnBackPressedCallback(false) {
        @Override public void handleOnBackPressed() {
            BottomNavigationView navigation = findViewById(R.id.navView);
            navigation.setSelectedItemId(R.id.home);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        BlackBackground.apply(this);

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);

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

        int restoredTab = savedInstanceState != null
                ? savedInstanceState.getInt("CURRENT_NAV_ID", R.id.home)
                : R.id.home;
        if (titleForTab(restoredTab) == 0) restoredTab = R.id.home;

        BottomNavigationView navigationView = findViewById(R.id.navView);
        getOnBackPressedDispatcher().addCallback(this, backToHome);
        selectingFromHome = restoredTab == R.id.proxies && savedInstanceState != null
                && savedInstanceState.getBoolean("SELECTING_FROM_HOME", false);
        switchTab(restoredTab, false);
        navigationView.setSelectedItemId(restoredTab);
        navigationView.setOnItemSelectedListener(item -> switchTab(item.getItemId(), true));
        if (savedInstanceState == null) {
            handleIncomingShareIntent(getIntent());
        }
    }

    private static int titleForTab(int tab) {
        if (tab == R.id.home) return R.string.app_name;
        if (tab == R.id.proxies) return R.string.proxies;
        if (tab == R.id.logs) return R.string.logs_tab;
        if (tab == R.id.settings) return R.string.settings;
        return 0;
    }

    private static Fragment createTab(int tab) {
        if (tab == R.id.proxies) return new ProxiesFragment2();
        if (tab == R.id.logs) return new LogsFragment();
        if (tab == R.id.settings) return new AllSettingsFragment();
        return new HomeFragment();
    }

    private boolean switchTab(int tab, boolean animate) {
        int titleRes = titleForTab(tab);
        if (titleRes == 0) return false;
        FragmentManager fm = getSupportFragmentManager();
        if (fm.isStateSaved()) return false;
        String tag = "vortex.tab." + tab;
        Fragment current = fm.getPrimaryNavigationFragment();
        if (current == null) current = fm.findFragmentById(R.id.nav_host_fragment);
        Fragment next = fm.findFragmentByTag(tag);
        if (current == null || current != next) {
            FragmentTransaction update = fm.beginTransaction().setReorderingAllowed(true);
            if (animate && current != null && ValueAnimator.areAnimatorsEnabled()) {
                update.setCustomAnimations(R.animator.tab_fade_in, R.animator.tab_fade_out);
            }
            if (current != null) {
                if (current.getTag() == null) {
                    update.remove(current);
                } else {
                    // Preserve the Fragment and its saved View state, but stop off-screen work.
                    update.detach(current);
                }
            }
            if (next == null) {
                next = createTab(tab);
                update.add(R.id.nav_host_fragment, next, tag);
            } else {
                update.attach(next);
            }
            update.setPrimaryNavigationFragment(next).commitNow();
        }
        currentNavId = tab;
        if (tab != R.id.proxies) selectingFromHome = false;
        backToHome.setEnabled(tab != R.id.home);
        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) actionBar.setTitle(titleRes);
        return true;
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt("CURRENT_NAV_ID", currentNavId);
        outState.putBoolean("SELECTING_FROM_HOME", selectingFromHome);
    }

    /**
     * Switches to the Proxies tab when the user taps the Selected Profile Card on the Home screen.
     */
    public void openProxiesTab() {
        BottomNavigationView navigationView = findViewById(R.id.navView);
        if (navigationView != null) {
            navigationView.setSelectedItemId(R.id.proxies);
            selectingFromHome = currentNavId == R.id.proxies;
        }
    }

    /** Browsing Profiles directly does not redirect after selecting a profile. */
    public void finishHomeSelection() {
        if (selectingFromHome && currentNavId == R.id.proxies) {
            BottomNavigationView navigationView = findViewById(R.id.navView);
            navigationView.setSelectedItemId(R.id.home);
        }
    }

    @Override
    protected void onNewIntent(android.content.Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShareIntent(intent);
    }

    private void handleIncomingShareIntent(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        boolean protectedOnly = ProtectedShareFileProvider.MIME_TYPE.equalsIgnoreCase(intent.getType());
        Uri uri;
        if (protectedOnly && Intent.ACTION_SEND.equals(action)) {
            try {
                uri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri.class);
            } catch (RuntimeException malformedShare) {
                return;
            }
        } else if (Intent.ACTION_VIEW.equals(action)) {
            uri = intent.getData();
        } else {
            return;
        }
        if (uri == null) return;

        String scheme = uri.getScheme();
        if (!protectedOnly
                && com.github.vortexvpn.service.sharelink.ShareLinkRegistry.isSupportedShareScheme(uri.toString())) {
            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowTextImport(
                    this,
                    uri.toString(),
                    null,
                    null
            );
        } else if ("content".equalsIgnoreCase(scheme)) {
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
                        if (protectedOnly) {
                            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowProtectedFileImport(
                                    MainActivity.this, rawBytes);
                        } else {
                            com.github.vortexvpn.ui.ShareUiHelper.inspectAndShowFileImport(
                                    MainActivity.this, rawBytes, null, null);
                        }
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) {
                            return;
                        }
                        new androidx.appcompat.app.AlertDialog.Builder(MainActivity.this)
                                .setTitle(R.string.error)
                                .setMessage(R.string.share_file_import_failed)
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
