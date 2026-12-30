package com.github.vortexvpn.ui;

import android.content.Context;
import android.text.Html;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.SpannedString;
import android.text.style.BulletSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.text.style.StrikethroughSpan;
import android.text.style.StyleSpan;
import android.text.style.SubscriptSpan;
import android.text.style.SuperscriptSpan;
import android.text.style.TypefaceSpan;
import android.text.style.UnderlineSpan;
import android.view.View;
import android.widget.TextView;

import com.github.vortexvpn.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Inert, bounded text for profile instructions and authenticated server messages. */
public final class SafeRichText {
    private SafeRichText() {}

    private static final int LIMIT = 8192;
    private static final Pattern HIDDEN = Pattern.compile(
            "(?is)<(script|style|head|iframe|object)\\b[^>]*>.*?(?:</\\1\\s*>|\\z)|<!--.*?(?:-->|\\z)");
    private static final Pattern TAG = Pattern.compile("<\\s*(/?)\\s*([a-zA-Z][a-zA-Z0-9]*)\\b([^<>]*)>");
    private static final Pattern COLOR = Pattern.compile(
            "(?i)(?:^|[;\\s\"'])color\\s*[:=]\\s*[\"']?\\s*(#[0-9a-f]{6}|#[0-9a-f]{3}|[a-z]{3,20})(?=[;\\s\"'/]|$)");
    private static final Pattern CONTROL = Pattern.compile(
            "\\x1b\\[[0-9;]*[a-zA-Z]|[\\p{Cc}&&[^\\n\\r\\t]]|[\\u202a-\\u202e\\u2066-\\u2069\\u200e\\u200f\\u061c]");

    public static Spanned render(String input) {
        if (input == null || input.isEmpty()) return new SpannedString("");
        int end = Math.min(input.length(), LIMIT);
        if (Character.isHighSurrogate(input.charAt(end - 1))) end--;
        String text = CONTROL.matcher(input.substring(0, end)).replaceAll("")
                .replace("\r\n", "\n").replace('\r', '\n');
        text = HIDDEN.matcher(text).replaceAll("");
        // Recreate only formatting tags. No URLs, images, handlers or arbitrary attributes.
        Matcher tags = TAG.matcher(text);
        if (!tags.find() && !text.contains("&")) return new SpannedString(text);
        StringBuilder safe = new StringBuilder(text.length());
        int from = 0;
        int remaining = 512;
        tags.reset();
        while (tags.find()) {
            appendText(safe, text, from, tags.start());
            from = tags.end();
            if (remaining-- <= 0) continue;
            String name = tags.group(2).toLowerCase(Locale.ROOT);
            boolean closing = !tags.group(1).isEmpty();
            switch (name) {
                case "span", "font" -> {
                    if (closing) safe.append("</font>");
                    else {
                        Matcher color = COLOR.matcher(tags.group(3));
                        safe.append("<font");
                        if (color.find()) {
                            String value = color.group(1);
                            if (value.startsWith("#") && value.length() == 4) {
                                value = value.replaceAll("([0-9a-fA-F])", "$1$1");
                            }
                            safe.append(" color=\"").append(value).append('"');
                        }
                        safe.append('>');
                    }
                }
                case "b", "strong", "i", "em", "u", "s", "strike", "del", "sub", "sup",
                        "tt", "p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "li" ->
                        safe.append(closing ? "</" : "<").append(name).append('>');
                case "br", "hr" -> safe.append("<br>");
                case "center" -> safe.append(closing ? "</div>" : "<div>");
            }
        }
        appendText(safe, text, from, text.length());
        Spanned parsed = Html.fromHtml(safe.toString(), Html.FROM_HTML_MODE_COMPACT | Html.FROM_HTML_OPTION_USE_CSS_COLORS);
        SpannableStringBuilder result = new SpannableStringBuilder(parsed);
        for (Object span : result.getSpans(0, result.length(), Object.class)) {
            if (!(span instanceof StyleSpan || span instanceof ForegroundColorSpan
                    || span instanceof UnderlineSpan || span instanceof StrikethroughSpan
                    || span instanceof BulletSpan || span instanceof TypefaceSpan
                    || span instanceof SubscriptSpan || span instanceof SuperscriptSpan
                    || span instanceof RelativeSizeSpan)) result.removeSpan(span);
        }
        // Numeric entities can also encode control characters.
        Matcher controls = CONTROL.matcher(result.toString());
        int deleted = 0;
        while (controls.find()) {
            result.delete(controls.start() - deleted, controls.end() - deleted);
            deleted += controls.end() - controls.start();
        }
        while (result.length() > 0 && result.charAt(result.length() - 1) == '\n') {
            result.delete(result.length() - 1, result.length());
        }
        return new SpannedString(result);
    }

    private static void appendText(StringBuilder out, String text, int start, int end) {
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            if (c == '\n') out.append("<br>");
            else if (c == '<') out.append("&lt;");
            else out.append(c);
        }
    }

    public static void show(Context context, String title, String html) {
        var dialog = new MaterialAlertDialogBuilder(context)
                .setIcon(R.drawable.ic_profile_note)
                .setTitle(title == null || title.trim().isEmpty() ? context.getString(R.string.profile_view_note) : title)
                .setMessage(render(html))
                .setPositiveButton(android.R.string.ok, null)
                .show();
        TextView message = dialog.findViewById(android.R.id.message);
        if (message != null) {
            message.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
            message.setLineSpacing(0, 1.18f);
            message.setTextIsSelectable(true);
        }
    }
}
