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

    @Test public void plainTextAndEntitiesDoNotIntroduceHiddenOverrides() {
        assertEquals("سطر\nline 2", SafeRichText.render("سطر\r\nline 2").toString());
        assertEquals("1 < 3 & 4", SafeRichText.render("1 < 3 &amp; 4").toString());
        assertEquals("ABC", SafeRichText.render("A\u202eB&#8238;C").toString());
        assertEquals(8192, SafeRichText.render("x".repeat(9000)).length());
        assertEquals(8191, SafeRichText.render("x".repeat(8191) + "🌐").length());
    }

    @Test public void displayHasOneMessagePerSessionAndExportsHaveNone() {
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
