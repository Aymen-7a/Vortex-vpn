package com.github.vortexvpn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.graphics.Bitmap;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.service.sharelink.ShareLinkRegistry;
import com.github.vortexvpn.service.sharing.ImportManager;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareFormatDetector;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.ShareValidator;
import com.github.vortexvpn.service.sharing.VortexFileCodec;
import com.github.vortexvpn.service.sharing.VortexLinkCodec;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.xrayconfig.MuxSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.ShadowsocksServerSettings;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.SshSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.TrojanServerSettings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;
import com.github.vortexvpn.xrayconfig.VlessServerSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VlessUser;
import com.github.vortexvpn.xrayconfig.VmessServerSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.VmessUser;
import com.github.vortexvpn.xrayconfig.WsSettings;

/**
 * Comprehensive Acceptance & Security Test Suite for Vortex VPN Universal Share & Backup System V1.
 * Covers all 20 required engineering scenarios from Section 13.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class UniversalShareBackupTest {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private Proxy createStandardVlessProxy(String label) {
        Outbound<VlessSettings> ob = new Outbound<>();
        ob.protocol = "vless";
        ob.settings = new VlessSettings();
        VlessServerSettings srv = new VlessServerSettings();
        srv.address = "de1.vortex-test.example.com";
        srv.port = 443;
        VlessUser user = new VlessUser();
        user.id = "b831381d-6324-4d53-ad4f-8cda48b30811";
        user.encryption = "none";
        user.flow = "xtls-rprx-vision";
        srv.users.add(user);
        ob.settings.vnext.add(srv);

        ob.streamSettings = new StreamSettings();
        ob.streamSettings.network = "ws";
        ob.streamSettings.wsSettings = new WsSettings();
        ob.streamSettings.wsSettings.path = "/vless-ws?ed=2048";
        ob.streamSettings.wsSettings.host = "cdn.vortex-test.example.com";
        ob.streamSettings.security = "tls";
        ob.streamSettings.tlsSettings = new TLSSettings();
        ob.streamSettings.tlsSettings.serverName = "sni.vortex-test.example.com";
        ob.streamSettings.tlsSettings.allowInsecure = false;
        ob.streamSettings.tlsSettings.fingerprint = "chrome";
        ob.streamSettings.tlsSettings.alpn = new String[]{"h2", "http/1.1"};

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "vless";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    private Proxy createStandardVmessProxy(String label) {
        Outbound<VmessSettings> ob = new Outbound<>();
        ob.protocol = "vmess";
        ob.settings = new VmessSettings();
        VmessServerSettings srv = new VmessServerSettings();
        srv.address = "nl2.vortex-test.example.com";
        srv.port = 8443;
        VmessUser user = new VmessUser();
        user.id = "a1234567-89ab-cdef-0123-456789abcdef";
        user.security = "chacha20-poly1305";
        srv.users.add(user);
        ob.settings.vnext.add(srv);

        ob.streamSettings = new StreamSettings();
        ob.streamSettings.network = "ws";
        ob.streamSettings.wsSettings = new WsSettings();
        ob.streamSettings.wsSettings.path = "/vmess+plus/path";
        ob.streamSettings.wsSettings.host = "vmess.vortex-test.example.com";
        ob.streamSettings.security = "tls";
        ob.streamSettings.tlsSettings = new TLSSettings();
        ob.streamSettings.tlsSettings.serverName = "vmess.vortex-test.example.com";
        ob.streamSettings.tlsSettings.allowInsecure = true;
        ob.streamSettings.tlsSettings.fingerprint = "firefox";
        ob.streamSettings.tlsSettings.alpn = new String[]{"http/1.1"};

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "vmess";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    private Proxy createStandardTrojanProxy(String label, String password) {
        Outbound<TrojanSettings> ob = new Outbound<>();
        ob.protocol = "trojan";
        ob.settings = new TrojanSettings();
        TrojanServerSettings srv = new TrojanServerSettings();
        srv.address = "uk1.vortex-test.example.com";
        srv.port = 443;
        srv.password = password;
        ob.settings.servers.add(srv);

        ob.streamSettings = new StreamSettings();
        ob.streamSettings.network = "ws";
        ob.streamSettings.wsSettings = new WsSettings();
        ob.streamSettings.wsSettings.path = "/trojan-ws";
        ob.streamSettings.wsSettings.host = "uk1.vortex-test.example.com";
        ob.streamSettings.security = "tls";
        ob.streamSettings.tlsSettings = new TLSSettings();
        ob.streamSettings.tlsSettings.serverName = "uk1.vortex-test.example.com";
        ob.streamSettings.tlsSettings.allowInsecure = false;
        ob.streamSettings.tlsSettings.fingerprint = "chrome";
        ob.streamSettings.tlsSettings.alpn = new String[]{"h2", "http/1.1"};

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "trojan";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    private Proxy createStandardShadowsocksProxy(String label, String password) {
        Outbound<ShadowsocksSettings> ob = new Outbound<>();
        ob.protocol = "shadowsocks";
        ob.settings = new ShadowsocksSettings();
        ShadowsocksServerSettings srv = new ShadowsocksServerSettings();
        srv.address = "sg1.vortex-test.example.com";
        srv.port = 8388;
        srv.method = "2022-blake3-aes-256-gcm";
        srv.password = password;
        srv.out = false;
        ob.settings.servers.add(srv);

        ob.streamSettings = new StreamSettings();
        ob.streamSettings.network = "tcp";
        ob.streamSettings.security = "none";

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "shadowsocks";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    private Proxy createSshFullTunnelProxy(String label) {
        Outbound<SshSettings> ob = new Outbound<>();
        ob.protocol = "ssh";
        ob.settings = new SshSettings();
        ob.settings.hostPort = "ssh.vortex-test.example.com:2222";
        ob.settings.username = "vortex_user";
        ob.settings.password = "P@ss+w0rd#2026!%";

        VortexTunnelSettings vt = new VortexTunnelSettings();
        vt.usePayload = true;
        vt.customPayload = "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
        vt.useProxy = true;
        vt.proxyEnabled = true;
        vt.remoteProxy = "proxy.isp-gateway.example.com:8080";
        vt.useTls = true;
        vt.sni = "cdn.bug-host.example.com";
        vt.tlsVersion = "TLSv1.3";
        vt.allowInsecure = false;
        vt.fragmentEnabled = true;
        vt.fragmentPackets = "1-3";
        vt.fragmentLength = "40-80";
        vt.fragmentInterval = "5-15";
        vt.payloadFragmentation = true;
        ob.vortexTunnel = vt;

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "ssh";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    private Proxy createOpenVpnProxy(String label, String proto, boolean withTunnelAndCerts) {
        Outbound<OpenVpnSettings> ob = new Outbound<>();
        ob.protocol = "openvpn";
        ob.settings = new OpenVpnSettings();
        ob.settings.remoteHostPort = "ovpn.vortex-test.example.com:1194";
        ob.settings.proto = proto;
        ob.settings.username = "ovpn_user";
        ob.settings.password = "Ovpn#Secret+99";
        ob.settings.customOptionsEnabled = withTunnelAndCerts;
        ob.settings.customOptions = withTunnelAndCerts ? "sndbuf 393216\nrcvbuf 393216" : "";
        ob.settings.ovpnConfig = "client\n"
                + "dev tun\n"
                + "proto " + proto + "\n"
                + "remote ovpn.vortex-test.example.com 1194\n"
                + "resolv-retry infinite\n"
                + "nobind\n"
                + "<ca>\n"
                + "-----BEGIN CERTIFICATE-----\n"
                + "MIIDCTCCAfGgAwIBAgIJALtestCaCertData1234567890==\n"
                + "-----END CERTIFICATE-----\n"
                + "</ca>\n"
                + "<cert>\n"
                + "-----BEGIN CERTIFICATE-----\n"
                + "MIIDCTCCAfGgAwIBAgIJALtestClientCert1234567890==\n"
                + "-----END CERTIFICATE-----\n"
                + "</cert>\n"
                + "<key>\n"
                + "-----BEGIN PRIVATE KEY-----\n"
                + "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestKey==\n"
                + "-----END PRIVATE KEY-----\n"
                + "</key>\n";

        if ("tcp".equalsIgnoreCase(proto) && withTunnelAndCerts) {
            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = true;
            vt.customPayload = "CONNECT [host_port] HTTP/1.1[crlf]Host: sni.ovpn.example.com[crlf][crlf]";
            vt.useProxy = true;
            vt.proxyEnabled = true;
            vt.remoteProxy = "10.20.30.40:8080";
            vt.useTls = true;
            vt.sni = "sni.ovpn.example.com";
            vt.tlsVersion = "TLSv1.2";
            vt.allowInsecure = true;
            ob.vortexTunnel = vt;
        }

        Proxy p = new Proxy();
        p.label = label;
        p.protocol = "openvpn";
        p.subscription = "none";
        p.config = GSON.toJson(ob);
        return p;
    }

    // =========================================================================
    // 1-4. Standard Protocol Links Round-Trip (VLESS, VMess, Trojan, Shadowsocks)
    // =========================================================================

    @Test
    public void test01_04_StandardLinksRoundTripAllFourProtocols() throws Exception {
        Proxy vless = createStandardVlessProxy("VLESS-Standard-Server");
        Proxy vmess = createStandardVmessProxy("VMess-Standard-Server");
        Proxy trojan = createStandardTrojanProxy("Trojan-Standard-Server", "Tr0j@n+P@ss:2026");
        Proxy ss = createStandardShadowsocksProxy("SS-Standard-Server", "SS+Base64/Key=2026");

        for (Proxy original : Arrays.asList(vless, vmess, trojan, ss)) {
            assertTrue("Expected standard URI compatibility for " + original.protocol,
                    ShareFormatDetector.canExportAsStandardUri(original));

            ShareEngine.SmartShareLinkResult smart = ShareEngine.exportSmartLink(original, true);
            assertTrue("Must export as standard URI for " + original.protocol, smart.isStandardProtocolUri);

            SharePayload parsedPayload = ShareEngine.parseAnyText(smart.link);
            assertEquals(1, parsedPayload.profiles.size());
            Proxy restored = parsedPayload.toProxies().get(0);

            assertTrue("Round-trip must be 100% semantically equivalent for " + original.protocol,
                    ShareValidator.areProxiesEquivalent(original, restored));
            System.out.println("[RoundTrip-Standard] " + original.protocol + " -> " + smart.link);
        }
    }

    // =========================================================================
    // 5-9. Vortex Link Round-Trip (VLESS/VMess/Trojan/SS with Payload/Proxy/TLS/Mux/Frag,
    //      SSH Full, OpenVPN TCP/UDP with Certs, Disabled Draft Fields)
    // =========================================================================

    @Test
    public void test05_09_VortexLinkRoundTripAllAdvancedProtocolsAndDraftFields() throws Exception {
        // 5. Trojan + Payload + Proxy + TLS + Fragmentation + Mux
        Proxy trojanInjected = createStandardTrojanProxy("سيرفر تروجان الذهبي", "My+Trojan#Pass!2026");
        Outbound<?> trojanOb = VortexVpnService.parseTypedOutbound(GSON, trojanInjected.protocol, trojanInjected.config);
        trojanOb.vortexTunnel = new VortexTunnelSettings();
        trojanOb.vortexTunnel.usePayload = true;
        trojanOb.vortexTunnel.customPayload = "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]";
        trojanOb.vortexTunnel.useProxy = true;
        trojanOb.vortexTunnel.proxyEnabled = true;
        trojanOb.vortexTunnel.remoteProxy = "api.braintreegateway.com:80";
        trojanOb.vortexTunnel.useTls = true;
        trojanOb.vortexTunnel.sni = "cloudflare.com";
        trojanOb.vortexTunnel.tlsVersion = "TLSv1.3";
        trojanOb.vortexTunnel.allowInsecure = true;
        trojanOb.vortexTunnel.mux = true;
        trojanOb.vortexTunnel.fragmentEnabled = true;
        trojanOb.vortexTunnel.fragmentPackets = "tlshello";
        trojanOb.vortexTunnel.fragmentLength = "50-120";
        trojanOb.vortexTunnel.fragmentInterval = "10-25";
        trojanOb.vortexTunnel.payloadFragmentation = true;
        trojanOb.mux = new MuxSettings();
        trojanOb.mux.enabled = true;
        trojanOb.mux.concurrency = 8;
        trojanOb.mux.xudpConcurrency = 16;
        trojanOb.mux.xudpProxyUDP443 = "reject";
        trojanInjected.config = GSON.toJson(trojanOb);

        // 6. SSH with Payload + Remote Proxy + TLS + Fragmentation
        Proxy sshFull = createSshFullTunnelProxy("SSH-أوروبا-سريع");

        // 7 & 8. OpenVPN TCP (with Payload/Proxy/TLS + certs) & OpenVPN UDP (with certs)
        Proxy ovpnTcp = createOpenVpnProxy("OpenVPN-TCP-Injected", "tcp", true);
        Proxy ovpnUdp = createOpenVpnProxy("OpenVPN-UDP-Direct", "udp", false);

        // 9. VLESS with DISABLED draft fields (usePayload=false, useProxy=false, but customPayload & remoteProxy saved!)
        Proxy vlessWithDisabledDrafts = createStandardVlessProxy("VLESS-With-Saved-Drafts");
        Outbound<?> vlessOb = VortexVpnService.parseTypedOutbound(GSON, vlessWithDisabledDrafts.protocol, vlessWithDisabledDrafts.config);
        vlessOb.vortexTunnel = new VortexTunnelSettings();
        vlessOb.vortexTunnel.usePayload = false; // Disabled!
        vlessOb.vortexTunnel.customPayload = "PATCH /draft HTTP/1.1[crlf]Host: draft.example.com[crlf][crlf]";
        vlessOb.vortexTunnel.useProxy = false;   // Disabled!
        vlessOb.vortexTunnel.remoteProxy = "draft-proxy.example.com:8888";
        vlessOb.vortexTunnel.fragmentEnabled = false; // Disabled!
        vlessOb.vortexTunnel.fragmentLength = "33-77";
        vlessWithDisabledDrafts.config = GSON.toJson(vlessOb);

        assertFalse("VLESS with disabled draft fields must NOT use lossy standard URI",
                ShareFormatDetector.canExportAsStandardUri(vlessWithDisabledDrafts));

        for (Proxy original : Arrays.asList(trojanInjected, sshFull, ovpnTcp, ovpnUdp, vlessWithDisabledDrafts)) {
            ShareEngine.SmartShareLinkResult smart = ShareEngine.exportSmartLink(original, true);
            assertFalse("Expected Vortex URL (not standard URI) for " + original.label, smart.isStandardProtocolUri);
            assertTrue("Must start with vortexvpn://import/v1/", smart.link.startsWith("vortexvpn://import/v1/"));

            SharePayload decodedPayload = ShareEngine.parseAnyText(smart.link);
            Proxy restored = decodedPayload.toProxies().get(0);

            assertTrue("Round-trip via vortexvpn:// must preserve 100% of active and disabled fields for " + original.label,
                    ShareValidator.areProxiesEquivalent(original, restored));

            System.out.println("[RoundTrip-VortexURL] " + original.label
                    + " | RawJSON=" + smart.rawBytes + "B"
                    + " | URL=" + smart.encodedLength + " chars"
                    + " | FitsQR=" + smart.fitsInQrCode
                    + " | Sample=" + smart.link.substring(0, Math.min(90, smart.link.length())) + "...");
        }
    }

    // =========================================================================
    // 10. Multi-Profile .vtx Export & Import (with Subscriptions, Rules, DNS, Attachments)
    // =========================================================================

    @Test
    public void test10_VtxMultiProfileBackupAndRestoreWithAttachments() throws Exception {
        List<Proxy> profiles = Arrays.asList(
                createStandardVlessProxy("VLESS-DE"),
                createStandardVmessProxy("VMess-NL"),
                createStandardTrojanProxy("Trojan-UK", "Pass123"),
                createStandardShadowsocksProxy("SS-SG", "SsPass456"),
                createSshFullTunnelProxy("SSH-FR"),
                createOpenVpnProxy("OVPN-TCP-US", "tcp", true),
                createOpenVpnProxy("OVPN-UDP-CA", "udp", false)
        );

        SharePayload payload = SharePayload.fromProxies(profiles, true, SharePayload.KIND_BACKUP);
        Subscription sub = new Subscription();
        sub.label = "Sub-Premium";
        sub.url = "https://sub.vortex-test.example.com/api/v1/sub";
        sub.autoUpdate = 1;
        sub.type = "v2rayng";
        payload.subscriptions.add(SharePayload.SubscriptionEntry.fromSubscription(sub));
        payload.rulesJson = "[{\"label\":\"Direct Local\",\"outboundLabel\":\"No Proxy (Bypass Mode)\",\"outboundSubscription\":\"none\"}]";
        payload.dnsJson = "{\"servers\":[\"https://1.1.1.1/dns-query\",\"8.8.8.8\"]}";

        byte[] vtxBytes = VortexFileCodec.encodeToBytes(payload);
        assertTrue("Generated .vtx must be non-empty", vtxBytes.length > 0);

        // Verify internal ZIP entries include manifest.json, profiles.json, subscriptions.json, rules.json, dns.json, and attachments/
        List<String> entryNames = new ArrayList<>();
        String manifestContent = null;
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(vtxBytes))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                entryNames.add(ze.getName());
                if ("manifest.json".equals(ze.getName())) {
                    manifestContent = new String(zis.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
        }
        assertTrue(entryNames.contains("manifest.json"));
        assertTrue(entryNames.contains("profiles.json"));
        assertTrue(entryNames.contains("subscriptions.json"));
        assertTrue(entryNames.contains("rules.json"));
        assertTrue(entryNames.contains("dns.json"));
        assertTrue(entryNames.contains("attachments/profile_5.ovpn"));
        assertTrue(entryNames.contains("attachments/profile_6.ovpn"));
        assertNotNull(manifestContent);
        System.out.println("[VTX-Manifest] ArchiveBytes=" + vtxBytes.length + "\n" + manifestContent);

        SharePayload decoded = VortexFileCodec.decodeFromBytes(vtxBytes);
        assertEquals(profiles.size(), decoded.profiles.size());
        assertEquals(1, decoded.subscriptions.size());
        assertEquals("Sub-Premium", decoded.subscriptions.get(0).label);
        assertEquals(payload.rulesJson, decoded.rulesJson);
        assertEquals(payload.dnsJson, decoded.dnsJson);

        List<Proxy> restoredProxies = decoded.toProxies();
        for (int i = 0; i < profiles.size(); i++) {
            assertTrue("Profile #" + i + " (" + profiles.get(i).label + ") must match 100% after .vtx restore",
                    ShareValidator.areProxiesEquivalent(profiles.get(i), restoredProxies.get(i)));
        }
    }

    // =========================================================================
    // 11-12. QR Code Generation, Scanning, and Oversize Rejection (> 2400 chars)
    // =========================================================================

    @Test
    public void test11_12_QrCodeRoundTripAndOversizeProtection() throws Exception {
        // 11. Normal Vortex link QR encode -> decode -> parse round-trip
        Proxy ssh = createSshFullTunnelProxy("SSH-QR-Test");
        ShareEngine.SmartShareLinkResult smart = ShareEngine.exportSmartLink(ssh, true);
        assertTrue("SSH profile link must fit in QR code (<2400 chars)", smart.fitsInQrCode);

        Bitmap qrBitmap = ShareEngine.generateQrCodeBitmap(smart.link, 400);
        assertNotNull(qrBitmap);
        String scannedText = ShareEngine.decodeQrCodeBitmap(qrBitmap);
        assertEquals(smart.link, scannedText);

        Proxy restored = ShareEngine.parseAnyText(scannedText).toProxies().get(0);
        assertTrue(ShareValidator.areProxiesEquivalent(ssh, restored));

        // 12. Oversize payload (> 2400 chars) must be rejected for QR generation with QR_PAYLOAD_TOO_LARGE
        java.util.Random rng = new java.util.Random(42L);
        byte[] highEntropyBytes = new byte[3000];
        rng.nextBytes(highEntropyBytes);
        String hugeCert = android.util.Base64.encodeToString(highEntropyBytes, android.util.Base64.DEFAULT);
        Proxy hugeOvpn = createOpenVpnProxy("Huge-OVPN", "tcp", true);
        JsonObject root = JsonParser.parseString(hugeOvpn.config).getAsJsonObject();
        root.getAsJsonObject("settings").addProperty("ovpnConfig", hugeCert);
        hugeOvpn.config = GSON.toJson(root);

        ShareEngine.SmartShareLinkResult hugeLink = ShareEngine.exportSmartLink(hugeOvpn, true);
        assertFalse("Huge OpenVPN config (>2400 chars) must be flagged as fitsInQrCode=false", hugeLink.fitsInQrCode);
        try {
            ShareEngine.generateQrCodeBitmap(hugeLink.link, 400);
            fail("Expected ShareException(QR_PAYLOAD_TOO_LARGE)");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.QR_PAYLOAD_TOO_LARGE, e.getCode());
        }
    }

    // =========================================================================
    // 13. Arabic Labels, Emojis, Spaces, Plus Signs, and Special Characters
    // =========================================================================

    @Test
    public void test13_ArabicUnicodeEmojisAndSpecialCharactersInLabelsAndPasswords() throws Exception {
        String complexLabel = "سيرفر ألمانيا 🚀 VIP #1 (أوروبا + الخليج) [اختبار]";
        String complexPass = "P@ss+w0rd/With:Special?Chars&Equals=100%#End";

        Proxy trojan = createStandardTrojanProxy(complexLabel, complexPass);
        String stdLink = ShareEngine.exportSmartLink(trojan, true).link;
        Proxy fromStd = ShareEngine.parseAnyText(stdLink).toProxies().get(0);
        assertEquals(complexLabel, fromStd.label);
        assertTrue(ShareValidator.areProxiesEquivalent(trojan, fromStd));

        String vortexLink = ShareEngine.exportVortexLink(trojan, true).url;
        Proxy fromVortex = ShareEngine.parseAnyText(vortexLink).toProxies().get(0);
        assertEquals(complexLabel, fromVortex.label);
        assertTrue(ShareValidator.areProxiesEquivalent(trojan, fromVortex));
    }

    // =========================================================================
    // 14-18. Security Hardening Tests (Corrupt Link, Corrupt ZIP, Path Traversal,
    //        Zip Bomb, SHA-256 Mismatch, Unknown Version)
    // =========================================================================

    @Test
    public void test14_18_SecurityHardeningAgainstCorruptAndMaliciousInputs() throws Exception {
        // 14a. Corrupted Vortex link
        try {
            VortexLinkCodec.decode("vortexvpn://import/v1/!!!not_valid_base64_or_deflate!!!");
            fail("Expected CORRUPT_PAYLOAD on invalid link");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.CORRUPT_PAYLOAD, e.getCode());
        }

        // 14b. Unknown future version in Vortex link
        try {
            VortexLinkCodec.decode("vortexvpn://import/v99/eJwLycgsVgCiRIWS1OISAC87BNA");
            fail("Expected UNSUPPORTED_VERSION on v99 link");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.UNSUPPORTED_VERSION, e.getCode());
        }

        // 15. Corrupted .vtx archive bytes
        try {
            VortexFileCodec.decodeFromBytes("PK\003\004corrupted_zip_stream_data".getBytes(StandardCharsets.UTF_8));
            fail("Expected CORRUPT_PAYLOAD on corrupted zip bytes");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.CORRUPT_PAYLOAD, e.getCode());
        }

        // 16. Zip Slip / Path Traversal ("../evil.json")
        ByteArrayOutputStream traversalZip = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(traversalZip)) {
            zos.putNextEntry(new ZipEntry("../evil.json"));
            zos.write("{}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        try {
            VortexFileCodec.decodeFromBytes(traversalZip.toByteArray());
            fail("Expected PATH_TRAVERSAL_DETECTED");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.PATH_TRAVERSAL_DETECTED, e.getCode());
        }

        // 17. Zip Bomb (high compression ratio / excessive decompressed size)
        ByteArrayOutputStream bombZip = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bombZip)) {
            zos.setLevel(Deflater.BEST_COMPRESSION);
            zos.putNextEntry(new ZipEntry("profiles.json"));
            byte[] zeros = new byte[64 * 1024]; // Highly compressible zeroes
            for (int i = 0; i < 140; i++) {     // ~9 MB (> 8 MB single entry cap & > 100x compression ratio)
                zos.write(zeros);
            }
            zos.closeEntry();
        }
        try {
            VortexFileCodec.decodeFromBytes(bombZip.toByteArray());
            fail("Expected ZIP_BOMB_DETECTED");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.ZIP_BOMB_DETECTED, e.getCode());
        }

        // 18. Tampered file inside .vtx (SHA-256 mismatch)
        Proxy p = createStandardVlessProxy("Integrity-Test");
        byte[] validVtx = ShareEngine.exportVtxBytes(Collections.singletonList(p), true);
        ByteArrayOutputStream tamperedVtx = new ByteArrayOutputStream();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(validVtx));
             ZipOutputStream zos = new ZipOutputStream(tamperedVtx)) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                byte[] data = zis.readAllBytes();
                zos.putNextEntry(new ZipEntry(ze.getName()));
                if ("profiles.json".equals(ze.getName())) {
                    String modified = new String(data, StandardCharsets.UTF_8)
                            .replace("Integrity-Test", "Tampered-Name!");
                    zos.write(modified.getBytes(StandardCharsets.UTF_8));
                } else {
                    zos.write(data);
                }
                zos.closeEntry();
            }
        }
        try {
            VortexFileCodec.decodeFromBytes(tamperedVtx.toByteArray());
            fail("Expected CHECKSUM_MISMATCH on tampered profiles.json");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.CHECKSUM_MISMATCH, e.getCode());
        }
    }

    // =========================================================================
    // 19. Duplicate Detection & Conflict Resolution Policies + Credential Stripping
    // =========================================================================

    @Test
    public void test19_DuplicateDetectionConflictPoliciesAndCredentialStripping() throws Exception {
        Proxy existing1 = createStandardVlessProxy("Server-Alpha");
        Proxy existing2 = createSshFullTunnelProxy("Server-Beta");
        List<Proxy> currentDb = Arrays.asList(existing1, existing2);

        // Incoming batch:
        // - "Server-Alpha" (identical duplicate)
        // - "Server-Beta" (modified port -> conflict)
        // - "Server-Gamma" (brand new)
        Proxy incomingIdentical = createStandardVlessProxy("Server-Alpha");
        Proxy incomingModified = createSshFullTunnelProxy("Server-Beta");
        incomingModified.config = incomingModified.config.replace("2222", "9922");
        Proxy incomingNew = createStandardTrojanProxy("Server-Gamma", "PassGamma");

        SharePayload batch = SharePayload.fromProxies(
                Arrays.asList(incomingIdentical, incomingModified, incomingNew),
                true,
                SharePayload.KIND_COLLECTION
        );

        ImportPreview preview = ImportManager.buildPreview(
                batch,
                ShareFormatDetector.FormatType.VORTEX_FILE_VTX,
                currentDb
        );
        assertEquals(1, preview.newCount);
        assertEquals(1, preview.identicalDuplicateCount);
        assertEquals(1, preview.modifiedConflictCount);

        // Policy 1: ADD_AND_RENAME_CONFLICTS
        ImportManager.ImportCommitResult resRename = ImportManager.applyToMemoryList(
                preview,
                ImportPreview.ConflictResolutionPolicy.ADD_AND_RENAME_CONFLICTS,
                currentDb
        );
        assertEquals(3, resRename.addedCount);
        assertEquals(5, resRename.finalProxies.size());

        // Policy 2: SKIP_DUPLICATES
        ImportManager.ImportCommitResult resSkip = ImportManager.applyToMemoryList(
                preview,
                ImportPreview.ConflictResolutionPolicy.SKIP_DUPLICATES,
                currentDb
        );
        assertEquals(1, resSkip.addedCount);
        assertEquals(2, resSkip.skippedCount);
        assertEquals(3, resSkip.finalProxies.size());

        // Policy 3: REPLACE_DUPLICATES
        ImportManager.ImportCommitResult resReplace = ImportManager.applyToMemoryList(
                preview,
                ImportPreview.ConflictResolutionPolicy.REPLACE_DUPLICATES,
                currentDb
        );
        assertEquals(1, resReplace.addedCount);
        assertEquals(2, resReplace.replacedCount);
        assertEquals(3, resReplace.finalProxies.size());

        // Also test Credential Stripping (includeCredentials = false)
        assertTrue(SharePayload.hasSensitiveCredentials(existing2));
        ShareEngine.SmartShareLinkResult templateLink = ShareEngine.exportSmartLink(existing2, false);
        SharePayload decodedTemplate = ShareEngine.parseAnyText(templateLink.link);
        assertFalse(decodedTemplate.includesCredentials);
        Proxy templateProxy = decodedTemplate.toProxies().get(0);
        assertFalse("Stripped template must not contain SSH password",
                templateProxy.config.contains("P@ss+w0rd#2026!%"));
        assertTrue("Stripped template must still preserve SSH hostPort and customPayload",
                templateProxy.config.contains("ssh.vortex-test.example.com:2222"));
    }

    // =========================================================================
    // 20. Legacy .zip Backup Import (including Streaming DEFLATED entries with size=-1)
    //     and Zero State Mutation on Failed Import
    // =========================================================================

    @Test
    public void test20_LegacyZipBackupCompatibilityAndZeroStateMutationOnFailure() throws Exception {
        Proxy p1 = createStandardVlessProxy("Legacy-VLESS");
        Proxy p2 = createSshFullTunnelProxy("Legacy-SSH");
        List<Proxy> legacyProxies = Arrays.asList(p1, p2);

        // Create a legacy .zip backup using streaming DEFLATED entries (where ZipEntry.getSize() is -1 on read!)
        // This previously crashed BackupActivity with NegativeArraySizeException.
        ByteArrayOutputStream legacyZipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(legacyZipOut)) {
            zos.setMethod(ZipOutputStream.DEFLATED);

            zos.putNextEntry(new ZipEntry("version.txt"));
            zos.write("403".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("proxies.json"));
            zos.write(GSON.toJson(legacyProxies).getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("rules.json"));
            zos.write("[]".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            zos.putNextEntry(new ZipEntry("dns.json"));
            zos.write("{\"servers\":[\"1.1.1.1\"]}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }

        SharePayload restoredLegacy = VortexFileCodec.decodeFromBytes(legacyZipOut.toByteArray());
        assertEquals(2, restoredLegacy.profiles.size());
        List<Proxy> restoredProxies = restoredLegacy.toProxies();
        assertTrue(ShareValidator.areProxiesEquivalent(p1, restoredProxies.get(0)));
        assertTrue(ShareValidator.areProxiesEquivalent(p2, restoredProxies.get(1)));

        // Verify zero state mutation when a corrupted import fails
        List<Proxy> existingBeforeFailure = new ArrayList<>(legacyProxies);
        try {
            ShareEngine.inspectArchiveStream(
                    new ByteArrayInputStream("NOT_A_VALID_ARCHIVE".getBytes(StandardCharsets.UTF_8)),
                    existingBeforeFailure
            );
            fail("Expected ShareException on invalid archive");
        } catch (ShareException expected) {
            // Ensure existing list was completely untouched
            assertEquals(2, existingBeforeFailure.size());
            assertTrue(ShareValidator.areProxiesEquivalent(p1, existingBeforeFailure.get(0)));
            assertTrue(ShareValidator.areProxiesEquivalent(p2, existingBeforeFailure.get(1)));
        }
    }
}
