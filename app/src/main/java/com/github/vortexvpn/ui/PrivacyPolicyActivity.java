package com.github.vortexvpn.ui;

import android.graphics.Color;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuItem;
import android.webkit.WebSettings;
import android.webkit.WebView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import java.util.Locale;

import com.github.vortexvpn.R;

/**
 * Displays the local bilingual HTML Privacy Policy & Terms of Use for Vortex VPN
 * (`file:///android_asset/privacy_policy_ar.html` for Arabic locale, or
 * `file:///android_asset/privacy_policy_en.html` for English/other locales)
 * inside an internal WebView without opening any external browser.
 */
public class PrivacyPolicyActivity extends AppCompatActivity {

    public static final String ASSET_URL_AR = "file:///android_asset/privacy_policy_ar.html";
    public static final String ASSET_URL_EN = "file:///android_asset/privacy_policy_en.html";

    private WebView webView;
    private boolean showingArabic;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_licenses);

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) {
            actionBar.setDisplayHomeAsUpEnabled(true);
            actionBar.setTitle(R.string.privacy_policy);
        }

        showingArabic = isArabicLocaleActive();

        webView = findViewById(R.id.webview);
        webView.setBackgroundColor(Color.TRANSPARENT);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(false);
        settings.setAllowFileAccess(true);
        settings.setLoadWithOverviewMode(true);
        settings.setUseWideViewPort(true);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);

        loadPolicyPage();
    }

    public boolean isArabicLocaleActive() {
        Locale locale = getResources().getConfiguration().getLocales().isEmpty()
                ? Locale.getDefault()
                : getResources().getConfiguration().getLocales().get(0);
        String lang = locale != null && locale.getLanguage() != null
                ? locale.getLanguage().toLowerCase(Locale.ROOT)
                : "";
        return lang.startsWith("ar");
    }

    public static String resolveAssetUrlForLanguage(String languageCode) {
        if (languageCode != null && languageCode.trim().toLowerCase(Locale.ROOT).startsWith("ar")) {
            return ASSET_URL_AR;
        }
        return ASSET_URL_EN;
    }

    private void loadPolicyPage() {
        if (webView == null) return;
        webView.setAlpha(0f);
        webView.loadUrl(showingArabic ? ASSET_URL_AR : ASSET_URL_EN);
        webView.animate().alpha(1f).setDuration(220L).start();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuItem toggleLang = menu.add(Menu.NONE, 1001, Menu.NONE, showingArabic ? "EN" : "عربي");
        toggleLang.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        } else if (item.getItemId() == 1001) {
            showingArabic = !showingArabic;
            item.setTitle(showingArabic ? "EN" : "عربي");
            loadPolicyPage();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
