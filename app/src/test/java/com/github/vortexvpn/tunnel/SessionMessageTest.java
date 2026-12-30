package com.github.vortexvpn.tunnel;

import android.app.Application;
import android.text.Spanned;
import android.text.style.ClickableSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.ImageSpan;
import android.text.style.StyleSpan;
import android.text.style.UnderlineSpan;

import com.github.vortexvpn.ui.SafeRichText;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = Application.class)
public class SessionMessageTest {
    @Before @After public void reset() {
        VortexLogManager.endServerMessage();
        VortexLogManager.setProtectedSessionLogging(false);
        VortexLogManager.clear();
    }

    @Test public void notesKeepArabicFormattingAndExcludeActiveContent() {
        Spanned note = SafeRichText.render("<b>تعليمات</b><br><span style=\"color: #165ebe\">Test</span>"
                + "<a href=\"ignored\"><u>link</u></a><script>hidden</script><img src=\"ignored\">");
        assertEquals("تعليمات\nTestlink", note.toString());
        assertEquals(1, note.getSpans(0, note.length(), StyleSpan.class).length);
        assertEquals(1, note.getSpans(0, note.length(), UnderlineSpan.class).length);
        assertEquals(0, note.getSpans(0, note.length(), ClickableSpan.class).length);
        assertEquals(0, note.getSpans(0, note.length(), ImageSpan.class).length);
        var colors = note.getSpans(0, note.length(), ForegroundColorSpan.class);
        assertEquals(1, colors.length);
        assertEquals(0xff165ebe, colors[0].getForegroundColor());
        assertEquals("Test", note.subSequence(note.getSpanStart(colors[0]), note.getSpanEnd(colors[0])).toString());
    }

    @Test public void serverMessagesRespectFormattingAndRedaction() {
        CharSequence msg = TunnelNotice.serverMessage(
                "<html><body><font color='#0a7'>Welcome</font><br>مرحباً</body></html>", "");
        assertEquals("Welcome\nمرحباً", msg.toString());
        assertTrue(msg instanceof Spanned);
        assertEquals(0xff00aa77, ((Spanned) msg).getSpans(0, msg.length(), ForegroundColorSpan.class)[0].getForegroundColor());
        assertEquals("", TunnelNotice.serverMessage("<b>private</b>", "private").toString());
        assertEquals("", TunnelNotice.serverMessage("pri&#118;ate", "private").toString());
        assertEquals("", TunnelNotice.serverMessage("user&#110;ame=example", "").toString());
        assertEquals("", TunnelNotice.serverMessage("<script>hidden</script>", "").toString());
        assertEquals("", TunnelNotice.serverMessage("x".repeat(4097), "").toString());
    }

    @Test public void verifiedProxyMessageRetainsFormattingWithoutSendingHeadersToTheLog() {
        CharSequence msg = TunnelNotice.proxyDisplay("HTTP/1.1 101 Switching Protocols\r\n"
                + "X-SSH-Banner: <b>Welcome</b> <font color='#0a7'>online</font>\r\n"
                + "Set-Cookie: ignored\r\n\r\n");
        assertEquals("Welcome online", msg.toString());
        assertTrue(msg instanceof Spanned);
        assertEquals(1, ((Spanned) msg).getSpans(0, msg.length(), StyleSpan.class).length);
        assertEquals(1, ((Spanned) msg).getSpans(0, msg.length(), ForegroundColorSpan.class).length);
        assertEquals("", TunnelNotice.proxyDisplay("HTTP/1.1 403 Forbidden\r\nX-SSH-Banner: Ignored\r\n\r\n"));
        assertEquals("", TunnelNotice.proxyDisplay("HTTP/1.1 101 OK\r\nX-SSH-Banner: user&#110;ame=example\r\n\r\n"));
        CharSequence greeting = TunnelNotice.serverMessage("<a href='https://example.test/'>Hi</a>", "");
        assertEquals("Hi", greeting.toString());
        assertEquals(0, ((Spanned) greeting).getSpans(0, greeting.length(), ClickableSpan.class).length);
    }

    @Test public void accountRowsAndHtmlMetadataDoNotHideTheGreeting() {
        String banner = "<!doctype html><html><head><style>body{color:red}</style></head>"
                + "<body><font color='#165ebe'><b>أهلاً</b></font><br>"
                + "Username: example<br>كلمة المرور: example<br>https://example.test/account<br>"
                + "pri&#118;ate<br>العرض متاح</body></html>";
        CharSequence msg = TunnelNotice.serverMessage(banner, "private");
        assertEquals("أهلاً\nالعرض متاح", msg.toString());
        assertEquals(1, ((Spanned) msg).getSpans(0, msg.length(), ForegroundColorSpan.class).length);
        assertEquals("Welcome", TunnelNotice.serverMessage("<font color='#165ebe'>Welcome</font>", "165").toString());
        assertEquals("مرحباً", TunnelNotice.proxy("HTTP/1.1 101 Switching Protocols\r\n"
                + "X-SSH-Banner: <a href='https://example.test/'>مرحباً</a><br>token=example\r\n\r\n"));
    }

    @Test public void clipboardIncludesOnlyTheSafePlainTextBetweenTheSameLogEntries() {
        String banner = "<b>Welcome</b><br>Username:<br>example<br>token=example<br>"
                + "كلمة السر: example<br>pi&#110;ned<br>Bearer secret<br>مرحباً";
        CharSequence msg = TunnelNotice.serverMessage(banner, "pinned");
        VortexLogManager.log("SSH", "First");
        VortexLogManager.showVerifiedServerMessage(msg);
        VortexLogManager.showVerifiedServerMessage(msg);
        VortexLogManager.log("VPN", "Second");
        var clip = com.github.vortexvpn.ui.ConnectionLog.clipboard();
        assertTrue(clip.getDescription().getExtras().getBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE));
        assertNull(clip.getItemAt(0).getHtmlText());
        CharSequence copied = clip.getItemAt(0).getText();
        assertTrue(copied instanceof String);
        assertEquals(VortexLogManager.getDisplayLogs().toString(), copied);
        assertTrue(copied.toString().matches("(?s).*First\\n\\[.{8}] \\[SSH]\\nWelcome\\nمرحباً\\n\\[.{8}] \\[VPN] Second"));
        assertFalse(VortexLogManager.getAllLogsAsText().contains("Welcome"));
        VortexLogManager.clear();
        assertEquals("", VortexLogManager.getClipboardLogs());
    }

    @Test public void credentialEndingInALabelKeepsTheNextGreeting() {
        VortexLogManager.setProtectedSessionLogging(true);
        VortexLogManager.log("SSH", "private-endpoint.test");
        CharSequence greeting = TunnelNotice.serverMessage(
                "<b>أهلاً بك</b><br>Username: private-user<br>private-p&#97;ss<br>Welcome", "private-pass");
        assertEquals("أهلاً بك\nWelcome", greeting.toString());
        VortexLogManager.showVerifiedServerMessage(greeting);
        VortexLogManager.showVerifiedServerMessage(greeting);
        Spanned shown = (Spanned) VortexLogManager.getDisplayLogs();
        String text = shown.toString();
        assertTrue(text.contains("[SSH]\nأهلاً بك\nWelcome"));
        assertEquals(text.indexOf("Welcome"), text.lastIndexOf("Welcome"));
        int start = text.indexOf("أهلاً");
        assertTrue(shown.getSpans(start, start + 1, StyleSpan.class).length > 0);
        assertFalse(text.contains("private-"));
        assertFalse(VortexLogManager.getClipboardLogs().contains("Welcome"));
        assertFalse(VortexLogManager.getAllLogsAsText().contains("Welcome"));
    }

    @Test public void realOrAmbiguousAccountLabelsStillHideTheFollowingValue() {
        for (String label : new String[]{"Password", "token:", "Your password", "اسم المستخدم", "كلمة المرور:"}) {
            assertEquals("Welcome", TunnelNotice.serverMessage(
                    label + "<br><br>hidden-value<br>Welcome", label).toString());
        }
        assertEquals("Welcome", TunnelNotice.serverMessage(
                "unknown-pass<br>hidden-value<br>Welcome", "other").toString());
        assertEquals("Welcome", TunnelNotice.serverMessage(
                "private-pass<br>Token:<br>hidden-value<br>Welcome", "private-pass").toString());
    }

    @Test public void rejectedSecretsNeverReappearAsSeparateRowsOrLogEntries() {
        assertEquals("Welcome", TunnelNotice.safeLines("Welcome\nWith aLiCe\n[02:05:07] [VPN] Fake\n"
                + "to\u200bken=example\nTest-secret\nalice", "alice", "Test-secret").toString());
        assertEquals("", TunnelNotice.serverMessage("Hi\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", ""));
        assertEquals("", TunnelNotice.serverMessage("كلمة المرور:\n\ntest", "").toString());
    }

    @Test public void sanitizesRelayCredentialsBeforeClippingAndDropsSplitValues() {
        CharSequence relay = TunnelNotice.proxyDisplay("HTTP/1.1 101 Switching Protocols\r\n"
                + "X-SSH-Banner: Welcome<br>" + "س".repeat(628) + "al<b>i</b>ce<br>"
                + "pro&#120;ypass<br>مرحباً\r\n\r\n");
        assertEquals("Welcome\nمرحباً", TunnelNotice.bounded(
                TunnelNotice.safeLines(relay, "alice", "proxypass")).toString());
        assertEquals("", TunnelNotice.serverMessage("pri<br>vate", "private"));
        assertEquals("", TunnelNotice.serverMessage("private<br>pri<br>vate", "private"));
        assertEquals("مرحباً", TunnelNotice.serverMessage("private<br>مرحباً<br>private", "private").toString());
        assertEquals("Hello", TunnelNotice.serverMessage("<html><head><style>" + " ".repeat(4100)
                + "</style></head><body>Hello</body></html>", "").toString());
        assertEquals("", TunnelNotice.serverMessage("<b>" + "x".repeat(8192) + "</b>", ""));
        CharSequence bounded = TunnelNotice.bounded(TunnelNotice.serverMessage("🌐".repeat(1000), ""));
        assertEquals(640, Character.codePointCount(bounded, 0, bounded.length()));
        assertTrue(bounded.toString().endsWith("…"));
    }

    @Test public void protectedSessionHidesDetailsWithoutSuppressingTheNextLogin() {
        try {
            VortexLogManager.setProtectedSessionLogging(true);
            VortexLogManager.log("synthetic-profile", "synthetic-login");
            VortexLogManager.showVerifiedServerMessage("synthetic-greeting");
            VortexLogManager.logDiagnostics(new VortexLogManager.DiagnosticRecord());
            VortexLogManager.logError("synthetic-profile", VortexLogManager.ErrorCode.PROTECTED_PROFILE_EXPIRED,
                    "synthetic-detail");
            assertEquals("PROTECTED_PROFILE_EXPIRED", VortexLogManager.getLastErrorMessage());
            String display = VortexLogManager.getDisplayLogs().toString();
            assertTrue(display.contains("[SSH]\nsynthetic-greeting"));
            assertFalse(display.contains("synthetic-login"));
            assertFalse(display.contains("synthetic-detail"));
            assertFalse(VortexLogManager.getAllLogsAsText().contains("synthetic-"));
            assertFalse(VortexLogManager.getClipboardLogs().contains("synthetic-"));
            assertNull(VortexLogManager.getLastDiagnosticRecord());
            assertFalse(VortexLogManager.ErrorCode.PROTECTED_PROFILE_EXPIRED.isRetryable());
        } finally {
            VortexLogManager.endServerMessage();
            VortexLogManager.setProtectedSessionLogging(false);
        }
        VortexLogManager.showVerifiedServerMessage("Second login");
        assertTrue(VortexLogManager.getClipboardLogs().contains("Second login"));
        assertFalse(VortexLogManager.getDisplayLogs().toString().contains("synthetic-"));
    }

    @Test public void switchingProtectionCannotExportARemainingGreeting() {
        VortexLogManager.setProtectedSessionLogging(true);
        VortexLogManager.showVerifiedRelayMessage(SafeRichText.render("<b>أهلاً</b>"));
        VortexLogManager.showVerifiedRelayMessage("Second relay");
        assertTrue(VortexLogManager.getDisplayLogs().toString().contains("[Tunnel]\nأهلاً"));
        assertFalse(VortexLogManager.getDisplayLogs().toString().contains("Second relay"));
        assertEquals("", VortexLogManager.getClipboardLogs());
        VortexLogManager.setProtectedSessionLogging(false);
        assertEquals("", VortexLogManager.getClipboardLogs());
        VortexLogManager.showVerifiedServerMessage("New profile");
        assertTrue(VortexLogManager.getClipboardLogs().contains("New profile"));
        assertFalse(VortexLogManager.getDisplayLogs().toString().contains("أهلاً"));
    }

    @Test public void relayGreetingsRemoveDecodedAccountsAndEndpointValuesBeforeClipping() throws Exception {
        var ovpn = new OpenVpnProfile();
        ovpn.username = "test-account";
        ovpn.password = "pass-value";
        RelayNoticeFilter filter = RelayNoticeFilter.forSettings(ovpn);
        var proxy = V2RayProxy.parse("http://user%2Da:proxy%2Dpwd@relay.test:443", false);
        assertEquals("", proxy.filterNotice(proxy.authorization).toString());
        assertEquals("", proxy.filterNotice(proxy.authorization.substring(6)).toString());
        var text = TunnelNotice.serverMessage("<b>Welcome</b><br>Test&#45;Account<br>pass-value<br>"
                + "edge.test<br>user-a<br>proxy-pwd<br>relay.test<br>أهلاً", "");
        var cleaned = filter.display(proxy.filterNotice(text), "edge.test");
        assertEquals("Welcome\nأهلاً", cleaned.toString());
        assertEquals(1, ((Spanned) cleaned).getSpans(0, 7, StyleSpan.class).length);
        assertEquals("", filter.display("pass-\nvalue").toString());
        var trojan = new com.github.vortexvpn.xrayconfig.TrojanSettings();
        var server = new com.github.vortexvpn.xrayconfig.TrojanServerSettings();
        server.password = "private-value";
        trojan.servers.add(server);
        assertEquals("", RelayNoticeFilter.forSettings(trojan).display("ك".repeat(638) + "private-value").toString());
        assertNull(RelayNoticeFilter.forSettings(new Object()));
    }

    @Test public void plainTextAndEntitiesDoNotIntroduceHiddenOverrides() {
        assertEquals("سطر\nline 2", SafeRichText.render("سطر\r\nline 2").toString());
        assertEquals("1 < 3 & 4", SafeRichText.render("1 < 3 &amp; 4").toString());
        assertEquals("ABC", SafeRichText.render("A\u202eB&#8238;C").toString());
        assertEquals(8192, SafeRichText.render("x".repeat(9000)).length());
        assertEquals(8191, SafeRichText.render("x".repeat(8191) + "🌐").length());
    }

    @Test public void displayHasOneMessagePerSessionAndDiagnosticsHaveNone() {
        VortexLogManager.log("SSH", "First");
        var rich = SafeRichText.render("<b>Greeting</b>");
        VortexLogManager.showVerifiedServerMessage(rich);
        VortexLogManager.log("VPN", "Second");
        VortexLogManager.showVerifiedServerMessage(rich);
        VortexLogManager.showVerifiedServerMessage("Another pool member");
        Spanned display = (Spanned) VortexLogManager.getDisplayLogs();
        String text = display.toString();
        assertTrue(text.indexOf("First") < text.indexOf("Greeting"));
        assertTrue(text.indexOf("Greeting") < text.indexOf("Second"));
        assertEquals(text.indexOf("Greeting"), text.lastIndexOf("Greeting"));
        assertEquals(1, display.getSpans(0, display.length(), StyleSpan.class).length);
        assertFalse(text.contains("pool member"));
        assertFalse(VortexLogManager.getAllLogsAsText().contains("Greeting"));
        assertEquals(2, VortexLogManager.getLogs().size());
        VortexLogManager.endServerMessage();
        assertFalse(VortexLogManager.getDisplayLogs().toString().contains("Greeting"));
        VortexLogManager.showVerifiedServerMessage("Next connection");
        assertTrue(VortexLogManager.getDisplayLogs().toString().contains("Next connection"));
    }

    @Test public void clearingOrRollingLogsDoesNotReplayAMessage() {
        VortexLogManager.showVerifiedServerMessage("One");
        VortexLogManager.clear();
        VortexLogManager.showVerifiedServerMessage("One");
        assertEquals("", VortexLogManager.getDisplayLogs().toString());
        VortexLogManager.endServerMessage();
        VortexLogManager.showVerifiedServerMessage("Two");
        for (int i = 0; i < 320; i++) VortexLogManager.log("Test", "Line " + i);
        VortexLogManager.showVerifiedServerMessage("Two");
        assertFalse(VortexLogManager.getDisplayLogs().toString().contains("Two"));
        assertEquals(300, VortexLogManager.getLogs().size());
    }
}
