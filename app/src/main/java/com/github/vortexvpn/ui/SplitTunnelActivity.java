package com.github.vortexvpn.ui;

import java.util.HashSet;
import java.util.Set;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;

public class SplitTunnelActivity extends BaseAppListActivity {

    @Override
    protected Set<String> loadSelectedPackages() {
        return getSharedPreferences(MyApplication.PREFS_NAME, MODE_PRIVATE).getStringSet("APP_LIST", new HashSet<>());
    }

    @Override
    protected void saveSelectedPackages(Set<String> packages) {
        getSharedPreferences(MyApplication.PREFS_NAME, MODE_PRIVATE)
                .edit()
                .putStringSet("APP_LIST", packages)
                .apply();
    }

    @Override
    protected int getTitleResId() {
        return R.string.split_tunnel;
    }
}
