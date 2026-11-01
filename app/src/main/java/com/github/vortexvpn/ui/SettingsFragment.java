package com.github.vortexvpn.ui;

import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.DisplayMetrics;
import android.util.Log;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;

import java.util.Objects;

import com.github.vortexvpn.BuildConfig;
import com.github.vortexvpn.R;

public class SettingsFragment extends PreferenceFragmentCompat {


    @Override
    public void onCreatePreferences(@Nullable Bundle savedInstanceState, @Nullable String rootKey) {
        setPreferencesFromResource(R.xml.preferences, rootKey);


        findPreference("black_background").setOnPreferenceChangeListener((preference, newValue) -> {
            Toast.makeText(getContext(), R.string.restart_to_apply, Toast.LENGTH_SHORT).show();
            return true;
        });

        findPreference("geoip_geosite").setOnPreferenceClickListener(preference -> {
            startActivity(new Intent(getContext(), GeoAssetsActivity.class));
            return true;
        });

        findPreference("split_tunnel_apps").setOnPreferenceClickListener(preference -> {
            startActivity(new Intent(getContext(), SplitTunnelActivity.class));
            return true;
        });

        findPreference("backup_or_restore").setOnPreferenceClickListener(preference -> {
            startActivity(new Intent(getContext(), BackupActivity.class));
            return true;
        });

        Preference subNoVerifyPref = findPreference("subscription_no_verify");
        if (subNoVerifyPref != null) {
            subNoVerifyPref.setSummary(R.string.subscription_no_verify_warning);
            subNoVerifyPref.setOnPreferenceChangeListener((preference, newValue) -> {
                if (Boolean.TRUE.equals(newValue) && getContext() != null) {
                    Toast.makeText(getContext(), R.string.subscription_no_verify_warning, Toast.LENGTH_LONG).show();
                }
                return true;
            });
        }

    }

}
