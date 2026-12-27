package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class TunnelNoticeTest {
    @Test public void decodesOnlyTheSelectedProxyTextAsPlainUtf8() throws Exception {
        String header = "HTTP/1.1 101 <b><font color='blue'>مرحباً</font></b><br>Test &amp; echo\r\n"
                + "Server: ignored\r\nSet-Cookie: ignored\r\n\r\n";
        String octets = new String(header.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        assertEquals(101, LocalTunnelEngine.responseStatus(octets));
        assertEquals("مرحباً\nTest & echo", TunnelNotice.proxy(octets));
        assertEquals("Local echo", TunnelNotice.proxy("HTTP/1.1 200 Connection established\r\n"
                + "X-SSH-Message: <b>Local echo</b>\r\n\r\n"));
        assertEquals("Welcome", TunnelNotice.proxy("HTTP/1.1 101 Switching Protocols\r\n"
                + "X-Proxy-Message: Welcome\r\n\r\n"));
    }

    @Test public void ordinaryStatusesAndUnsuccessfulRequestsHaveNoNotice() {
        for (String line : new String[]{"101 Switching Protocols", "200 Connection established",
                "200 OK", "403 Forbidden", "407 Proxy Authentication Required", "404 Not Found"}) {
            assertEquals("", TunnelNotice.proxy("HTTP/1.1 " + line + "\r\nServer: internal.test\r\n\r\n"));
        }
        assertEquals("", TunnelNotice.proxy("HTTP/1.1 101 Custom\r\nX-Message: first\r\nX-Message: second\r\n\r\n"));
        assertEquals("", TunnelNotice.proxy("HTTP/1.1 403 Forbidden\r\nX-SSH-Banner: Ignore\r\n\r\n"));
    }

    @Test public void markupSecretsAndControlSequencesAreNotDisplayed() {
        for (String value : new String[]{"SSH-2.0-test", "HTTP/1.1 403", "<script>ignored</script>",
                "<img src='unsafe'>", "Password: example", "Proxy-Authorization: Basic placeholder",
                "https://example.test", "username=test", "a".repeat(4097), "[host][crlf]"}) {
            assertEquals("", TunnelNotice.plain(value));
        }
        assertEquals("Hello\nWorld", TunnelNotice.plain("\u001b[31mHello\u001b[0m\r\n\u202eWorld"));
        String bounded = TunnelNotice.plain("🌐".repeat(1000));
        assertEquals(640, bounded.codePointCount(0, bounded.length()));
        assertTrue(bounded.endsWith("…"));
    }
}
