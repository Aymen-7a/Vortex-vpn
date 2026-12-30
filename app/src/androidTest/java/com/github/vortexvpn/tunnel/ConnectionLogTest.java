package com.github.vortexvpn.tunnel;

import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.widget.TextView;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.github.vortexvpn.R;
import com.github.vortexvpn.ui.ConnectionLog;
import com.github.vortexvpn.ui.LogActivity;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class ConnectionLogTest {
    @Before @After public void reset() {
        VortexLogManager.endServerMessage();
        VortexLogManager.setProtectedSessionLogging(false);
        VortexLogManager.clear();
    }

    @Test public void lockedProfileShowsOneFormattedGreetingOnlyOnScreen() {
        VortexLogManager.setProtectedSessionLogging(true);
        VortexLogManager.log("SSH", "private-endpoint.test");
        CharSequence greeting = TunnelNotice.serverMessage(
                "<b>أهلاً بك</b><br>Username: private-user<br>private-pass<br>Welcome", "private-pass");
        VortexLogManager.showVerifiedServerMessage(greeting);
        VortexLogManager.showVerifiedServerMessage(greeting);
        try (ActivityScenario<LogActivity> screen = ActivityScenario.launch(LogActivity.class)) {
            screen.onActivity(activity -> {
                TextView view = activity.findViewById(R.id.text_logs);
                assertTrue(view.isShown());
                Spanned rich = (Spanned) view.getText();
                String text = rich.toString();
                assertTrue(text.contains("[SSH]\nأهلاً بك\nWelcome"));
                assertEquals(text.indexOf("Welcome"), text.lastIndexOf("Welcome"));
                int start = text.indexOf("أهلاً");
                assertTrue(rich.getSpans(start, start + 1, StyleSpan.class).length > 0);
                assertFalse(text.contains("private-"));
                assertFalse(ConnectionLog.clipboard().getItemAt(0).getText().toString().contains("Welcome"));
                assertFalse(VortexLogManager.getAllLogsAsText().contains("Welcome"));
            });
        }
    }

    @Test public void sshGreetingIsInlineOnceAndCopiesAsSafeText() {
        VortexLogManager.log("SSH", "First");
        CharSequence greeting = TunnelNotice.serverMessage(
                "<html><body><font color='#ffffff'><b>مرحباً</b></font><br>Username: example<br>pi&#110;ned<br>Welcome</body></html>", "pinned");
        VortexLogManager.showVerifiedServerMessage(greeting);
        VortexLogManager.showVerifiedServerMessage(greeting);
        VortexLogManager.log("VPN", "Second");
        try (ActivityScenario<LogActivity> screen = ActivityScenario.launch(LogActivity.class)) {
            screen.onActivity(activity -> {
                TextView view = activity.findViewById(R.id.text_logs);
                String text = view.getText().toString();
                assertTrue(view.isShown());
                assertTrue(text.contains("[SSH]\nمرحباً\nWelcome"));
                assertTrue(text.indexOf("First") < text.indexOf("مرحباً"));
                assertTrue(text.indexOf("مرحباً") < text.indexOf("Second"));
                assertEquals(text.indexOf("مرحباً"), text.lastIndexOf("مرحباً"));
                assertFalse(text.contains("example"));
                assertFalse(text.contains("pinned"));
                Spanned rich = (Spanned) view.getText();
                int start = text.indexOf("مرحباً");
                assertTrue(rich.getSpans(start, start + 1, StyleSpan.class).length > 0);
                var colors = rich.getSpans(start, start + 1, ForegroundColorSpan.class);
                assertEquals(1, colors.length);
                var card = (com.google.android.material.card.MaterialCardView) view.getParent().getParent();
                int surface = card.getCardBackgroundColor().getDefaultColor();
                assertTrue(androidx.core.graphics.ColorUtils.calculateContrast(colors[0].getForegroundColor(), surface) >= 4.5);
                var item = ConnectionLog.clipboard().getItemAt(0);
                assertNull(item.getHtmlText());
                assertEquals(text, item.getText());
                assertFalse(VortexLogManager.getAllLogsAsText().contains("مرحباً"));
            });
        }
    }
}
