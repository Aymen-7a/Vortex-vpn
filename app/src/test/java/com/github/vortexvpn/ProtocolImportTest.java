package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.ProfileImportFile;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareFormatDetector;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class ProtocolImportTest {
    private static final String PLAIN = "hysteria2://sample%3Apass+word@relay.example:443/?sni=tls.example#Plain";
    private static final String GECKO = "hy2://sample%3Apass+word@relay.example:8445/?sni=tls.example&obfs=gecko&obfs-password=mask%2F%2B%26#Gecko%20test";

    private static JsonObject config(Proxy proxy) {
        return JsonParser.parseString(proxy.config).getAsJsonObject();
    }

    private static Proxy preview(String text) throws ShareException {
        return ShareEngine.inspectText(text, Collections.emptyList()).items.get(0).incomingProxy;
    }

    @Test public void hysteriaLinksPreserveAuthTlsAndGeckoThroughRestore() throws Exception {
        ImportPreview multi = ShareEngine.inspectText(PLAIN + "\n" + GECKO, Collections.emptyList());
        assertEquals(2, multi.getTotalProfileCount());
        assertEquals(ShareFormatDetector.FormatType.STANDARD_HYSTERIA2, ShareFormatDetector.detectTextFormat(GECKO));
        assertFalse(config(multi.items.get(0).incomingProxy).getAsJsonObject("streamSettings").has("finalmask"));
        Proxy gecko = multi.items.get(1).incomingProxy;
        assertEquals("Gecko test", gecko.label);
        JsonObject outbound = config(gecko);
        assertEquals("hysteria", outbound.get("protocol").getAsString());
        assertEquals(8445, outbound.getAsJsonObject("settings").get("port").getAsInt());
        assertEquals(2, outbound.getAsJsonObject("settings").get("version").getAsInt());
        JsonObject stream = outbound.getAsJsonObject("streamSettings");
        assertEquals("hysteria", stream.get("network").getAsString());
        assertEquals("tls", stream.get("security").getAsString());
        assertFalse(stream.getAsJsonObject("tlsSettings").get("allowInsecure").getAsBoolean());
        assertEquals("tls.example", stream.getAsJsonObject("tlsSettings").get("serverName").getAsString());
        assertEquals("tls.example", stream.getAsJsonObject("tlsSettings").get("verifyPeerCertByName").getAsString());
        assertEquals(2, stream.getAsJsonObject("hysteriaSettings").get("version").getAsInt());
        assertEquals("sample:pass+word", stream.getAsJsonObject("hysteriaSettings").get("auth").getAsString());
        JsonObject mask = stream.getAsJsonObject("finalmask").getAsJsonArray("udp").get(0).getAsJsonObject();
        assertEquals("salamander", mask.get("type").getAsString());
        assertEquals("mask/+&", mask.getAsJsonObject("settings").get("password").getAsString());
        assertEquals("512-1200", mask.getAsJsonObject("settings").get("packetSize").getAsString());
        assertEquals(outbound, config(preview(ShareEngine.marshalBestLink(gecko, true))));
        assertTrue(SharePayload.hasSensitiveCredentials(gecko));
        String template = SharePayload.fromSingleProxy(gecko, false).profiles.get(0).outboundConfig.toString();
        assertFalse(template.contains("sample:pass"));
        assertFalse(template.contains("mask/"));
    }

    @Test public void quicRuntimeOnlyOptsOutWhenTheImportedLinkRequestsIt() throws Exception {
        for (boolean insecure : new boolean[]{false, true}) {
            Proxy proxy = preview("hy2://test@relay.example?sni=tls.example" + (insecure ? "&insecure=1" : ""));
            Outbound<?> outbound = new Gson().fromJson(proxy.config, Outbound.class);
            VortexVpnService.preserveHostAndSniBeforeResolve(outbound, "relay.example");
            assertEquals(insecure ? "unsafe" : null, outbound.streamSettings.tlsSettings.fingerprint);
            assertEquals("tls.example", outbound.streamSettings.tlsSettings.serverName);
        }
    }

    @Test public void defaultPortAndIpv6SurviveFileImport() throws Exception {
        byte[] bytes = "hy2://auth@[2001:db8::2]/".getBytes(StandardCharsets.UTF_8);
        Proxy proxy = preview(new String(ProfileImportFile.read(new ByteArrayInputStream(bytes)), StandardCharsets.UTF_8));
        JsonObject settings = config(proxy).getAsJsonObject("settings");
        assertEquals("2001:db8::2", settings.get("address").getAsString());
        assertEquals(443, settings.get("port").getAsInt());
    }

    private static String key(int value) {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) value);
        return Base64.getEncoder().encodeToString(key);
    }

    @Test public void nativeWireguardFileKeepsAllPeersAndAddresses() throws Exception {
        String raw = "\uFEFF# mobile profile\r\n[Interface] # local\r\nPrivateKey = " + key(1)
                + "\r\nAddress = 10.2.0.1/24, fd00::1/64, 10.3.0.1/32\r\nMTU = 1380\r\nDNS = 10.2.0.53\r\n"
                + "[Peer]\r\nPublicKey = " + key(2) + "\r\nEndpoint = peer.example:51820\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\n"
                + "PersistentKeepalive = 17\r\nPresharedKey = " + key(4) + "\r\n[Peer]\r\nPublicKey = " + key(3)
                + "\r\nEndpoint = [2001:db8::2]:5000\r\nAllowedIPs = 10.3.0.0/24";
        assertEquals(ShareFormatDetector.FormatType.WIREGUARD_CONFIG, ShareFormatDetector.detectTextFormat(raw));
        Proxy proxy = preview(raw);
        JsonObject settings = config(proxy).getAsJsonObject("settings");
        assertEquals(key(1), settings.get("secretKey").getAsString());
        assertEquals(1380, settings.get("mtu").getAsInt());
        assertEquals(3, settings.getAsJsonArray("address").size());
        assertEquals(2, settings.getAsJsonArray("peers").size());
        JsonObject first = settings.getAsJsonArray("peers").get(0).getAsJsonObject();
        assertEquals(2, first.getAsJsonArray("allowedIPs").size());
        assertEquals(17, first.get("keepAlive").getAsInt());
        assertEquals("peer.example:51820", first.get("endpoint").getAsString());
        assertEquals(key(4), first.get("preSharedKey").getAsString());
        JsonObject second = settings.getAsJsonArray("peers").get(1).getAsJsonObject();
        assertEquals("[2001:db8::2]:5000", second.get("endpoint").getAsString());
        assertEquals(0, second.get("keepAlive").getAsInt());
        assertEquals(config(proxy), config(preview(ShareEngine.marshalBestLink(proxy, true))));
        String template = SharePayload.fromSingleProxy(proxy, false).profiles.get(0).outboundConfig.toString();
        assertFalse(template.contains(key(1)));
        assertFalse(template.contains(key(4)));
    }

    @Test public void wireguardUrlAcceptsStandardAndEscapedBase64Keys() throws Exception {
        for (String scheme : new String[]{"wg", "wireguard"}) {
            String uri = scheme + "://" + key(255) + "@[2001:db8::3]:51821?publickey=" + key(251)
                    + "&address=fd00%3A%3A2%2F128&allowedips=fd00%3A%3A%2F64&keepalive=31";
            Proxy proxy = preview(uri);
            JsonObject settings = config(proxy).getAsJsonObject("settings");
            assertEquals(key(255), settings.get("secretKey").getAsString());
            assertEquals(key(251), settings.getAsJsonArray("peers").get(0).getAsJsonObject().get("publicKey").getAsString());
            assertEquals(config(proxy), config(preview(ShareEngine.marshalBestLink(proxy, true))));
        }
    }

    @Test public void importErrorsDoNotContainCredentials() throws Exception {
        for (String bad : new String[]{
                "hysteria2://private-marker@relay.example:99999",
                "hysteria2://private-marker@relay.example/?obfs=gecko",
                "hysteria2://private-marker@relay.example/?obfs=unknown",
                "hy2://private-marker%0a@relay.example",
                "hy2://private-marker@relay.example/?obfs=gecko&obfs-password=abc",
                "wg://private-marker@relay.example?publickey=invalid",
                "wg://" + key(1) + "@relay.example?publickey=" + key(2) + "&reserved=256,0,0",
                "wg://" + key(1) + "@relay.example?publickey=" + key(2) + "&mtu=-1",
                "[Interface]\nAddress=10.0.0.1/32\nPrivateKey=" + key(1)
                        + "\n[Peer]\nPublicKey=" + key(2) + "\nEndpoint=private-marker_bad:5000",
                "[Interface]\nPrivateKey = private-marker\n[Peer]\nPublicKey = bad"}) {
            try {
                preview(bad);
                fail("Invalid profile was accepted");
            } catch (ShareException e) {
                assertFalse(e.getMessage().contains("private-marker"));
            }
        }
    }

    @Test public void onlyStandaloneHttpsLinksAreDownloadCandidates() {
        assertNotNull(ProfileImportFile.httpsUrl("https://relay.example/config?token=test"));
        assertNull(ProfileImportFile.httpsUrl("http://relay.example/config"));
        assertNull(ProfileImportFile.httpsUrl("https://relay.example/config\n" + PLAIN));
        assertNull(ProfileImportFile.httpsUrl(PLAIN));
    }
}
