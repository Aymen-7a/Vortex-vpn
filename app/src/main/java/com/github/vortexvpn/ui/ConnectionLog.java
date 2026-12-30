package com.github.vortexvpn.ui;

import android.content.ClipData;
import android.content.ClipDescription;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.PersistableBundle;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.core.graphics.ColorUtils;

import com.github.vortexvpn.R;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.MaterialColors;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Both log surfaces share the same presentation. Clipboard export uses the plain log. */
public final class ConnectionLog {
    private static final Pattern PREFIX = Pattern.compile("(?m)^(\\[\\d\\d:\\d\\d:\\d\\d]) (\\[[\\w -]{1,24}])");
    private ConnectionLog() {}

    public static ClipData clipboard() {
        ClipData clip = ClipData.newPlainText("Vortex VPN Logs", VortexLogManager.getClipboardLogs());
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
        clip.getDescription().setExtras(extras);
        return clip;
    }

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
        // Preserve the server's hue while keeping pale and dark text readable in either theme.
        int surface = scroll.getParent() instanceof MaterialCardView card
                ? card.getCardBackgroundColor().getDefaultColor()
                : MaterialColors.getColor(label, com.google.android.material.R.attr.colorSurface);
        surface = ColorUtils.setAlphaComponent(surface, 255);
        int target = ColorUtils.calculateLuminance(surface) > 0.179 ? Color.BLACK : Color.WHITE;
        for (ForegroundColorSpan span : shown.getSpans(0, shown.length(), ForegroundColorSpan.class)) {
            int original = span.getForegroundColor();
            int readable = original;
            for (int step = 1; step <= 16 && ColorUtils.calculateContrast(readable, surface) < 4.5; step++) {
                readable = ColorUtils.blendARGB(original, target, step / 16f);
            }
            if (readable != original) {
                shown.setSpan(new ForegroundColorSpan(readable), shown.getSpanStart(span), shown.getSpanEnd(span),
                        shown.getSpanFlags(span));
                shown.removeSpan(span);
            }
        }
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
