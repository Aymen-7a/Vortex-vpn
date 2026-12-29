package com.github.vortexvpn.ui;

import android.graphics.Typeface;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.google.android.material.color.MaterialColors;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Both log surfaces share the same presentation. Clipboard export uses the plain log. */
public final class ConnectionLog {
    private static final Pattern PREFIX = Pattern.compile("(?m)^(\\[\\d\\d:\\d\\d:\\d\\d]) (\\[[\\w -]{1,24}])");
    private ConnectionLog() {}

    public static void render(TextView label, ScrollView scroll) {
        boolean follow = !scroll.canScrollVertically(1);
        CharSequence lines = VortexLogManager.getDisplayLogs();
        if (lines.length() == 0) {
            label.setText(R.string.no_logs_yet);
            return;
        }
        int subtle = MaterialColors.getColor(label, com.google.android.material.R.attr.colorOnSurfaceVariant);
        int accent = MaterialColors.getColor(label, com.google.android.material.R.attr.colorPrimary);
        SpannableStringBuilder shown = new SpannableStringBuilder(lines);
        Matcher matcher = PREFIX.matcher(lines);
        while (matcher.find()) {
            shown.setSpan(new ForegroundColorSpan(subtle), matcher.start(1), matcher.end(1), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            shown.setSpan(new ForegroundColorSpan(accent), matcher.start(2), matcher.end(2), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            shown.setSpan(new StyleSpan(Typeface.BOLD), matcher.start(2), matcher.end(2), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        label.setText(shown);
        if (follow) scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
    }
}
