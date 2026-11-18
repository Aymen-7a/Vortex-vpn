package com.github.vortexvpn.ui;

import java.util.HashSet;
import java.util.Set;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;

public class SplitTunnelActivity extends BaseAppListActivity {

    @Override
    protected Set<String> loadSelectedPackages() {
        android.content.SharedPreferences sp = MyApplication.getSecureSharedPreferences(this);
        return sp != null ? sp.getStringSet("APP_LIST", new HashSet<>()) : new HashSet<>();
    }

    @Override
    protected void saveSelectedPackages(Set<String> packages) {
        android.content.SharedPreferences sp = MyApplication.getSecureSharedPreferences(this);
        if (sp != null) {
            sp.edit()
                    .putStringSet("APP_LIST", packages)
                    .apply();
        }
    }

    @Override
    protected int getTitleResId() {
        return R.string.split_tunnel;
    }
}
