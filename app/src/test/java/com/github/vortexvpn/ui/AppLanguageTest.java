package com.github.vortexvpn.ui;

import android.app.Application;
import android.app.LocaleManager;
import android.content.Context;
import android.os.LocaleList;
import android.view.View;

import androidx.test.core.app.ApplicationProvider;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;

import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class, qualifiers = "en")
public class AppLanguageTest {
    private final Context app = ApplicationProvider.getApplicationContext();
    private final LocaleManager manager = app.getSystemService(LocaleManager.class);

    @After public void reset() {
        manager.setApplicationLocales(LocaleList.getEmptyLocaleList());
    }

    @Test public void inAppChoiceChangesDirectionAndKeepsTabsDistinct() {
        MyApplication.setAppLanguage(app, "ar");
        assertEquals("ar", manager.getApplicationLocales().toLanguageTags());
        var ar = MyApplication.getLocalizedContext(app);
        assertEquals(View.LAYOUT_DIRECTION_RTL, ar.getResources().getConfiguration().getLayoutDirection());
        assertEquals("الملفات", ar.getString(R.string.proxies));
        assertEquals("الإعدادات", ar.getString(R.string.settings));

        MyApplication.setAppLanguage(app, "en");
        var en = MyApplication.getLocalizedContext(app);
        assertEquals(View.LAYOUT_DIRECTION_LTR, en.getResources().getConfiguration().getLayoutDirection());
        assertEquals("Profiles", en.getString(R.string.proxies));
        assertEquals("Settings", en.getString(R.string.settings));
    }

    @Test public void followsSystemEditsAndCanResetToDeviceLanguage() {
        MyApplication.setAppLanguage(app, "en");
        manager.setApplicationLocales(LocaleList.forLanguageTags("ar-SA"));
        assertEquals("ar", MyApplication.getAppLanguage(app));
        assertEquals("الملفات", MyApplication.getLocalizedString(app, R.string.proxies));
        MyApplication.setAppLanguage(app, "ar");
        assertEquals("ar-SA", manager.getApplicationLocales().toLanguageTags());
        MyApplication.setAppLanguage(app, "");
        assertTrue(manager.getApplicationLocales().isEmpty());
        assertEquals("", MyApplication.getAppLanguage(app));
        assertEquals("Settings", MyApplication.getLocalizedString(app, R.string.settings));
    }
}
