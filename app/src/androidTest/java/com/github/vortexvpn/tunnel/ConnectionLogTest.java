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
        VortexLogManager.clear();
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
