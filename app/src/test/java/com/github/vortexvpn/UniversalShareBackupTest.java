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
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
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
        user.id = "00000000-0000-4000-8000-000000000085";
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
        user.id = "00000000-0000-4000-8000-000000000119";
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
    public void lockedLinksStaySealedInSubscriptionImportAndPreview() throws Exception {
        String password = "fixture-only-password";
        Proxy original = createStandardTrojanProxy("Shared profile", password);
        VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
        policy.lockConfigReadOnly = true;
        String link = ShareEngine.exportSmartLink(null, original, true, policy).link;

        Proxy subscriptionProxy = ShareLinkRegistry.parse(link);
        ImportPreview preview = ShareEngine.inspectText(link, Collections.emptyList());
        for (Proxy proxy : Arrays.asList(subscriptionProxy, preview.items.get(0).incomingProxy)) {
            assertTrue(LockedProfileVault.isLockedConfig(proxy.config));
            assertFalse(proxy.config.contains(password));
            Outbound<?> outbound = VortexVpnService.parseTypedOutbound(GSON, proxy.protocol, proxy.config);
            assertTrue(GSON.toJson(outbound).contains(password));

            JsonObject damaged = JsonParser.parseString(proxy.config).getAsJsonObject();
            damaged.addProperty("vortexLocked", false);
            proxy.config = damaged.toString();
            assertTrue(LockedProfileVault.isLockedConfig(proxy.config));
            org.junit.Assert.assertThrows(IllegalStateException.class,
                    () -> VortexVpnService.parseTypedOutbound(GSON, proxy.protocol, proxy.config));
            ShareException rejected = org.junit.Assert.assertThrows(ShareException.class,
                    () -> ShareEngine.exportSmartLink(proxy, true));
            assertEquals(ShareException.Code.PROFILE_LOCKED, rejected.getCode());
        }
        org.junit.Assert.assertThrows(IllegalStateException.class, () -> ImportManager.applyToMemoryList(
                preview, ImportPreview.ConflictResolutionPolicy.ADD_AND_RENAME_CONFLICTS, Collections.emptyList()));
    }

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
        trojanOb.vortexTunnel.remoteProxy = "www.proxy.example:80";
        trojanOb.vortexTunnel.useTls = true;
        trojanOb.vortexTunnel.sni = "secure.example";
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

        // 11b. Stress-test across 50 distinct createdAt timestamps and varying sizes (260px, 400px)
        // so that timestamp-dependent DEFLATE/Base64URL bit patterns never cause flaky QR decoding
        for (int i = 0; i < 50; i++) {
            SharePayload variedPayload = SharePayload.fromSingleProxy(ssh, true);
            variedPayload.createdAt = 1762683500000L + (i * 1337L);
            String variedLink = VortexLinkCodec.encode(variedPayload);
            int targetPx = (i % 2 == 0) ? 400 : 260;
            Bitmap variedBitmap = ShareEngine.generateQrCodeBitmap(variedLink, targetPx);
            assertEquals("QR round-trip must succeed deterministically for iteration " + i,
                    variedLink, ShareEngine.decodeQrCodeBitmap(variedBitmap));
        }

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

    // =========================================================================
    // 8. Vortex Shield V2 Cryptographic & Policy Protection Suite
    // =========================================================================

    @Test
    public void testSuite8_VortexShieldV2EncryptedLinksFilesTamperAndAtRestVault() throws Exception {
        Proxy original = createSshFullTunnelProxy("SSH Shield Test");
        String localHwid = com.github.vortexvpn.service.sharing.VortexCryptoEngine.getDeviceHwid(null);
        assertTrue(localHwid.startsWith("VTX-"));

        // 1. Encrypted v1e Link Round-Trip with Password + Locked Read-Only + HWID + Expiration
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        policy.encrypt = true;
        policy.password = "Vortex#SuperSecret2026";
        policy.lockConfigReadOnly = true;
        policy.targetHwid = localHwid;
        policy.expiresAtMillis = System.currentTimeMillis() + 3600_000L; // +1 hour

        ShareEngine.SmartShareLinkResult encLinkRes = ShareEngine.exportSmartLink(null, original, true, policy);
        assertFalse(encLinkRes.isStandardProtocolUri);
        assertTrue(encLinkRes.link.startsWith(VortexLinkCodec.V1_ENCRYPTED_PREFIX));

        // Missing password must fail with PASSWORD_REQUIRED
        try {
            ShareEngine.parseAnyText(null, encLinkRes.link, null);
            fail("Expected PASSWORD_REQUIRED when password is omitted");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.PASSWORD_REQUIRED, e.getCode());
        }

        // Wrong password must fail with INVALID_PASSWORD (AEAD tag mismatch)
        try {
            ShareEngine.parseAnyText(null, encLinkRes.link, "WrongPassword123");
            fail("Expected INVALID_PASSWORD when wrong password is supplied");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.INVALID_PASSWORD, e.getCode());
        }

        // Correct password must succeed and preserve lockedReadOnly + expiresAtMillis + 100% of fields
        SharePayload decodedFromLink = ShareEngine.parseAnyText(null, encLinkRes.link, "Vortex#SuperSecret2026");
        assertTrue(decodedFromLink.lockedReadOnly);
        assertEquals(policy.expiresAtMillis, decodedFromLink.expiresAtMillis);
        assertEquals(1, decodedFromLink.profiles.size());
        assertTrue(ShareValidator.areProxiesEquivalent(original, decodedFromLink.toProxies().get(0)));

        // 2. Encrypted .vtx Archive Round-Trip
        byte[] encryptedVtxBytes = ShareEngine.exportVtxBytes(
                null,
                Collections.singletonList(original),
                true,
                policy
        );
        try {
            VortexFileCodec.decodeFromBytes(null, encryptedVtxBytes, "");
            fail("Expected PASSWORD_REQUIRED for encrypted .vtx without password");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.PASSWORD_REQUIRED, e.getCode());
        }

        SharePayload decodedFromVtx = VortexFileCodec.decodeFromBytes(null, encryptedVtxBytes, "Vortex#SuperSecret2026");
        assertTrue(decodedFromVtx.lockedReadOnly);
        assertEquals(policy.expiresAtMillis, decodedFromVtx.expiresAtMillis);
        assertTrue(ShareValidator.areProxiesEquivalent(original, decodedFromVtx.toProxies().get(0)));

        // 3. AEAD Additional Authenticated Data (AAD) Policy Tampering Detection
        byte[] plainBytes = "SensitiveVortexConfigPayload".getBytes(StandardCharsets.UTF_8);
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope env =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, plainBytes, policy);

        // Attempt to bypass Read-Only lock by flipping env.lockedReadOnly = false
        String validEnvJson = com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeToJson(env);
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope tamperedLockEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeFromJson(validEnvJson);
        tamperedLockEnv.lockedReadOnly = false;
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, tamperedLockEnv, "Vortex#SuperSecret2026");
            fail("Expected AEAD authentication failure when lockedReadOnly flag is tampered");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.INVALID_PASSWORD, e.getCode());
        }

        // Attempt to extend expiration timestamp by modifying env.expiresAtMillis
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope tamperedExpEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeFromJson(validEnvJson);
        tamperedExpEnv.expiresAtMillis += 999999999L;
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, tamperedExpEnv, "Vortex#SuperSecret2026");
            fail("Expected AEAD authentication failure when expiresAtMillis is tampered");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.INVALID_PASSWORD, e.getCode());
        }

        // 4. Expired Profile Rejection & Wrong HWID Rejection
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy expiredPolicy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        expiredPolicy.encrypt = true;
        expiredPolicy.expiresAtMillis = System.currentTimeMillis() - 10_000L; // already expired
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope expiredEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, plainBytes, expiredPolicy);
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, expiredEnv, null);
            fail("Expected PROFILE_EXPIRED");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.PROFILE_EXPIRED, e.getCode());
        }

        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy wrongHwidPolicy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        wrongHwidPolicy.encrypt = true;
        wrongHwidPolicy.targetHwid = "VTX-FFFF-FFFF-FFFF";
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope wrongHwidEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, plainBytes, wrongHwidPolicy);
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, wrongHwidEnv, null);
            fail("Expected HWID_MISMATCH");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.HWID_MISMATCH, e.getCode());
        }

        // 5. LockedProfileVault At-Rest SQLite Sealing, Runtime Unsealing, and Re-Export Blocking
        ImportPreview preview = ShareEngine.inspectText(null, encLinkRes.link, "Vortex#SuperSecret2026", Collections.emptyList());
        assertTrue(preview.lockedReadOnly);
        ImportManager.ImportCommitResult commitRes = ImportManager.applyToMemoryList(
                preview,
                ImportPreview.ConflictResolutionPolicy.ADD_AND_RENAME_CONFLICTS,
                Collections.emptyList()
        );
        assertEquals(1, commitRes.finalProxies.size());
        Proxy storedInDb = commitRes.finalProxies.get(0);

        // Verify the config stored in SQLite is sealed and does NOT contain plaintext server/password/payload
        assertTrue(com.github.vortexvpn.service.sharing.LockedProfileVault.isLockedConfig(storedInDb.config));
        assertFalse(storedInDb.config.contains("ssh.vortex-test.example.com"));
        assertFalse(storedInDb.config.contains("P@ss+w0rd#2026!%"));

        // Verify re-exporting a locked profile is strictly blocked with PROFILE_LOCKED
        try {
            ShareEngine.exportSmartLink(storedInDb, true);
            fail("Expected PROFILE_LOCKED when attempting to re-share a locked profile");
        } catch (ShareException e) {
            assertEquals(ShareException.Code.PROFILE_LOCKED, e.getCode());
        }

        // Verify VortexVpnService.parseTypedOutbound unseals the locked config in volatile memory at connection time
        Outbound<?> runtimeOutbound = com.github.vortexvpn.service.VortexVpnService.parseTypedOutbound(
                GSON,
                storedInDb.protocol,
                storedInDb.config
        );
        assertNotNull(runtimeOutbound);
        assertNotNull(runtimeOutbound.vortexTunnel);
        assertEquals("cdn.bug-host.example.com", runtimeOutbound.vortexTunnel.sni);
        assertEquals("proxy.isp-gateway.example.com:8080", runtimeOutbound.vortexTunnel.remoteProxy);
    }

    // =========================================================================
    // 9. Vortex Shield V3 Hardened Architecture Suite
    //    - Binary APK Signing Block V2 (0x7109871a) & V3 (0xf05368c0) Extraction
    //    - Anti-Hook Dual-Path HKDF Binding (No conditional if-isTampered branch)
    //    - Anti-Rollback Monotonic Time Guard (High-Water Mark + SystemClock delta)
    //    - Zero-String Exposure & WipeableUtf8Reader + DirectByteBuffer Zeroization
    // =========================================================================

    @Test
    public void testSuite9_VortexShieldV3HardenedAntiHookZeroStringAndAntiRollback() throws Exception {
        // 1. Binary ZIP EOCD & APK Signing Block V2 (0x7109871a) / V3 (0xf05368c0) Byte-Level Extraction
        byte[] fakeX509CertV2 = "VORTEX-OFFICIAL-RELEASE-CERT-V2-BYTES-2026-X509-DER".getBytes(StandardCharsets.UTF_8);
        byte[] syntheticApkV2 = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.buildSyntheticSignedApkBytes(
                fakeX509CertV2,
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.APK_SIG_SCHEME_V2_ID
        );
        byte[] extractedCertV2 = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.extractSignerCertFromApkBytes(syntheticApkV2);
        assertNotNull("Must extract X.509 certificate from raw V2 APK Signing Block", extractedCertV2);
        org.junit.Assert.assertArrayEquals(fakeX509CertV2, extractedCertV2);

        byte[] fakeX509CertV3 = "VORTEX-OFFICIAL-RELEASE-CERT-V3-BYTES-2026-X509-DER".getBytes(StandardCharsets.UTF_8);
        byte[] syntheticApkV3 = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.buildSyntheticSignedApkBytes(
                fakeX509CertV3,
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.APK_SIG_SCHEME_V3_ID
        );
        byte[] extractedCertV3 = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.extractSignerCertFromApkBytes(syntheticApkV3);
        assertNotNull("Must extract X.509 certificate from raw V3 APK Signing Block", extractedCertV3);
        org.junit.Assert.assertArrayEquals(fakeX509CertV3, extractedCertV3);

        // 2. Anti-Hook Dual-Path Signature Mixing into HKDF (Defeating Frida/Xposed PackageManager Spoofing)
        byte[] genuineDigest = java.security.MessageDigest.getInstance("SHA-256").digest(fakeX509CertV3);
        byte[] repackagedDigest = java.security.MessageDigest.getInstance("SHA-256")
                .digest("ATTACKER-REPACKAGED-DEBUG-KEYSTORE-CERT".getBytes(StandardCharsets.UTF_8));

        try {
            // Simulate genuine environment where raw APK Signing Block and PackageManager both match genuineDigest
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDualPathDigestsForTest(
                    genuineDigest, genuineDigest
            );

            Proxy sshProxy = createSshFullTunnelProxy("V3-AntiHook-SSH");
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy v3Policy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            v3Policy.encrypt = true;
            v3Policy.password = "V3#HardenedKey2026";
            v3Policy.lockConfigReadOnly = true;

            byte[] secretPayload = sshProxy.config.getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope v3Env =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, secretPayload, v3Policy);
            assertEquals(3, v3Env.version);

            String sealedVaultConfig = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                    null, sshProxy.protocol, sshProxy.config, 0L
            );

            // Now simulate an attacker who repackaged the APK (so raw /proc/self/maps APK Signing Block has repackagedDigest)
            // AND hooked PackageManager.GET_SIGNING_CERTIFICATES via Frida/Xposed to return genuineDigest!
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDualPathDigestsForTest(
                    repackagedDigest, genuineDigest
            );

            // Because Dual-Path mixing feeds directly into HKDF (K_inner, K_outer, and LocalSealKey),
            // decryption fails cryptographically inside AES-256-GCM without any patchable `if (isTampered)` branch!
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, v3Env, "V3#HardenedKey2026");
                fail("Expected AES-256-GCM tag failure when APK is repackaged even if PackageManager is hooked");
            } catch (ShareException expectedHookDefeat) {
                assertEquals(ShareException.Code.INVALID_PASSWORD, expectedHookDefeat.getCode());
            }

            try {
                com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, sealedVaultConfig);
                fail("Expected LockedProfileVault unseal failure when APK is repackaged even if PackageManager is hooked");
            } catch (LockedProfileVault.ProtectedProfileUnavailable expectedVaultHookDefeat) {
                assertFalse(expectedVaultHookDefeat.expired);
            }

            // Restore genuine unhooked state and verify decryption succeeds
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDualPathDigestsForTest(
                    genuineDigest, genuineDigest
            );
            byte[] decryptedGenuine = com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(
                    null, v3Env, "V3#HardenedKey2026"
            );
            org.junit.Assert.assertArrayEquals(secretPayload, decryptedGenuine);
        } finally {
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
        }

        // 3. Anti-Rollback Monotonic Time Guard (Defeating System Clock Rollback)
        try {
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(null);
            long realNow = System.currentTimeMillis();

            // Create a profile that expires at realNow + 60 seconds (so wall-clock System.currentTimeMillis() says NOT expired!)
            long expiresAt = realNow + 60_000L;
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy timePolicy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            timePolicy.encrypt = true;
            timePolicy.password = "TimeGuardPass";
            timePolicy.expiresAtMillis = expiresAt;

            byte[] rawConfigBytes = createSshFullTunnelProxy("TimeBound-SSH").config.getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope timeEnv =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, rawConfigBytes, timePolicy);

            String timeSealedVault = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                    null, "ssh", new String(rawConfigBytes, StandardCharsets.UTF_8), expiresAt
            );

            // Simulate that the device previously reached realNow + 300 seconds (5 minutes after realNow),
            // and the user rolled the phone's system clock back to `realNow` to revive the expired profile!
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.simulateFutureHighWaterMarkForTest(
                    null, realNow + 300_000L
            );
            assertTrue("SecureTimeKeeper must detect system clock rollback",
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.isClockRolledBack(null));

            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, timeEnv, "TimeGuardPass");
                fail("Expected PROFILE_EXPIRED when system clock was rolled back behind High-Water Mark");
            } catch (ShareException expectedExpired) {
                assertEquals(ShareException.Code.PROFILE_EXPIRED, expectedExpired.getCode());
            }

            try {
                com.github.vortexvpn.service.sharing.LockedProfileVault.unsealAndParseWithGson(
                        null, GSON, timeSealedVault, com.google.gson.JsonObject.class
                );
                fail("Expected LockedProfileVault expiration rejection when system clock was rolled back");
            } catch (IllegalStateException expectedVaultExpired) {
                assertTrue(expectedVaultExpired.getMessage().contains("Expired"));
            }
        } finally {
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(null);
        }

        // 4. Zero-String Exposure & WipeableUtf8Reader + DirectByteBuffer Deterministic Zeroization
        Proxy zeroStringProxy = createSshFullTunnelProxy("Zero-String-SSH");
        String sealedZeroString = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                null, zeroStringProxy.protocol, zeroStringProxy.config, 0L
        );
        byte[] wipeableBytes = com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(
                null, sealedZeroString
        );
        assertTrue("Unsealed wipeable bytes must contain config before reader closes", wipeableBytes.length > 32);

        com.google.gson.JsonObject parsedObj;
        try (com.github.vortexvpn.service.sharing.VortexNativeBridge.WipeableUtf8Reader reader =
                     new com.github.vortexvpn.service.sharing.VortexNativeBridge.WipeableUtf8Reader(wipeableBytes)) {
            parsedObj = GSON.fromJson(reader, com.google.gson.JsonObject.class);
        }
        assertNotNull(parsedObj);
        assertEquals("cdn.bug-host.example.com",
                parsedObj.getAsJsonObject("vortexTunnel").get("sni").getAsString());

        // Verify that closing WipeableUtf8Reader deterministically wiped every single byte in wipeableBytes to 0!
        for (int i = 0; i < wipeableBytes.length; i++) {
            assertEquals("Byte at index " + i + " must be zeroized after WipeableUtf8Reader.close()",
                    (byte) 0, wipeableBytes[i]);
        }
    }

    // =========================================================================
    // 10. Vortex Shield V4 (Zero-Source-Trust & Anti-Frida Native Hardening)
    //     - Polymorphic Build-Time Header Generation (`vortex_generated_polymorphic.h`)
    //     - Native-Only C++ AEAD Engine (`libvortex_shield.so` / Zero javax.crypto.Cipher)
    //     - Silent Key Poisoning on Build-Secret Mismatch, TracerPid != 0, or Frida Maps
    //     - Zero-String Field Sanitization (`ZeroStringFieldSanitizer`)
    //     - Anti-Clear-Data + Clock Rollback Guard (`SecureTimeKeeper` Build/Envelope Floor)
    // =========================================================================

    @Test
    public void testSuite10_VortexShieldV4PolymorphicNativeAeadAntiFridaAndClearDataGuard() throws Exception {
        // 1. Verify Polymorphic Build-Time Header (`vortex_generated_polymorphic.h`) & Native C++ Library
        java.io.File generatedHeader = new java.io.File("src/main/cpp/vortex_generated_polymorphic.h");
        if (!generatedHeader.exists()) {
            generatedHeader = new java.io.File("app/src/main/cpp/vortex_generated_polymorphic.h");
        }
        assertTrue("vortex_generated_polymorphic.h must be auto-generated by preBuild task", generatedHeader.exists());
        String headerText = new String(java.nio.file.Files.readAllBytes(generatedHeader.toPath()), StandardCharsets.UTF_8);
        assertTrue(headerText.contains("VORTEX_POLYMORPHIC_SBOX"));
        assertTrue(headerText.contains("VORTEX_POLYMORPHIC_ARX_A"));
        assertTrue(headerText.contains("vortex_mba_combine"));

        // Verify Native-Only AEAD Seal & Open (AES-256-GCM)
        byte[] testKey = new byte[32];
        byte[] testIv = new byte[12];
        for (int i = 0; i < 32; i++) testKey[i] = (byte) (i * 7 + 3);
        for (int i = 0; i < 12; i++) testIv[i] = (byte) (i * 11 + 5);
        byte[] testAad = "VORTEX-V4-NATIVE-AEAD-AAD".getBytes(StandardCharsets.UTF_8);
        byte[] testPlain = "SecretVortexV4NativePayloadWithPolymorphicSBox".getBytes(StandardCharsets.UTF_8);

        byte[] sealedAead = com.github.vortexvpn.service.sharing.VortexNativeBridge.aeadSealAes256Gcm(
                testKey, testIv, testAad, testPlain
        );
        assertNotNull(sealedAead);
        assertEquals(testPlain.length + 16, sealedAead.length);

        byte[] openedAead = com.github.vortexvpn.service.sharing.VortexNativeBridge.aeadOpenAes256Gcm(
                testKey, testIv, testAad, sealedAead
        );
        assertNotNull(openedAead);
        org.junit.Assert.assertArrayEquals(testPlain, openedAead);

        // Tamper 1 bit in AAD -> must return null (AEAD tag mismatch)
        byte[] tamperedAad = "VORTEX-V4-NATIVE-AEAD-AAX".getBytes(StandardCharsets.UTF_8);
        org.junit.Assert.assertNull("Native AEAD Open must reject tampered AAD",
                com.github.vortexvpn.service.sharing.VortexNativeBridge.aeadOpenAes256Gcm(
                        testKey, testIv, tamperedAad, sealedAead
                ));

        // 2. Silent Key Poisoning on Wrong Build Secret, TracerPid != 0, or Frida Memory Injection
        Proxy v4Proxy = createSshFullTunnelProxy("V4-Native-SSH");
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy v4Policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        v4Policy.encrypt = true;
        v4Policy.password = "V4#ZeroSourceTrust2026";
        v4Policy.lockConfigReadOnly = true;

        try {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
            byte[] plainBytes = v4Proxy.config.getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope v4Env =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, plainBytes, v4Policy);
            String v4SealedVault = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                    null, v4Proxy.protocol, v4Proxy.config, 0L
            );

            // 2a. Simulate offline decryption script using public repo fallback seed instead of CI VORTEX_BUILD_SECRET_HEX
            byte[] wrongBuildSeed = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256(
                    "Attacker-Offline-Script-Public-Repo-Seed".getBytes(StandardCharsets.UTF_8)
            );
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(
                    0, 0, wrongBuildSeed
            );
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, v4Env, "V4#ZeroSourceTrust2026");
                fail("Expected AEAD tag failure when build secret differs from the official binary's VORTEX_BUILD_SECRET_HEX");
            } catch (ShareException expectedBuildSecretMismatch) {
                assertEquals(ShareException.Code.INVALID_PASSWORD, expectedBuildSecretMismatch.getCode());
            }

            // 2b. Simulate active debugger attached (`TracerPid: 4321` in `/proc/self/status`)
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(
                    4321, 0, null
            );
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, v4Env, "V4#ZeroSourceTrust2026");
                fail("Expected silent AEAD key poisoning when TracerPid != 0");
            } catch (ShareException expectedTracerPoison) {
                assertEquals(ShareException.Code.INVALID_PASSWORD, expectedTracerPoison.getCode());
            }

            // 2c. Simulate Frida agent injected into `/proc/self/maps` (`intrusionMask = 0x01`)
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(
                    0, 0x01, null
            );
            try {
                com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, v4SealedVault);
                fail("Expected silent AEAD key poisoning in LockedProfileVault when Frida is mapped in /proc/self/maps");
            } catch (LockedProfileVault.ProtectedProfileUnavailable expectedFridaPoison) {
                assertFalse(expectedFridaPoison.expired);
            }

            // Restore clean unhooked state and verify decryption succeeds
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
            byte[] decryptedClean = com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(
                    null, v4Env, "V4#ZeroSourceTrust2026"
            );
            org.junit.Assert.assertArrayEquals(plainBytes, decryptedClean);
        } finally {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        }

        // 3. Zero-String Field Sanitization after `VortexVpnService.parseAndSanitizeTypedOutbound`
        String sealedForSanitize = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                null, v4Proxy.protocol, v4Proxy.config, 0L
        );
        final Outbound<?>[] capturedRef = new Outbound<?>[1];
        com.github.vortexvpn.service.VortexVpnService.parseAndSanitizeTypedOutbound(
                GSON,
                v4Proxy.protocol,
                sealedForSanitize,
                outbound -> {
                    capturedRef[0] = outbound;
                    // Inside consumer (during tunnel startup), fields are populated:
                    assertEquals("cdn.bug-host.example.com", outbound.vortexTunnel.sni);
                    assertEquals("proxy.isp-gateway.example.com:8080", outbound.vortexTunnel.remoteProxy);
                }
        );
        assertNotNull(capturedRef[0]);
        @SuppressWarnings("unchecked")
        Outbound<SshSettings> sanitizedSsh = (Outbound<SshSettings>) capturedRef[0];
        assertEquals("Sensitive SSH password must be scrubbed after parseAndSanitizeTypedOutbound",
                "", sanitizedSsh.settings.password);
        assertEquals("Sensitive SSH hostPort must be scrubbed after parseAndSanitizeTypedOutbound",
                "", sanitizedSsh.settings.hostPort);
        assertEquals("Sensitive customPayload must be scrubbed after parseAndSanitizeTypedOutbound",
                "", sanitizedSsh.vortexTunnel.customPayload);
        assertEquals("Sensitive SNI must be scrubbed after parseAndSanitizeTypedOutbound",
                "", sanitizedSsh.vortexTunnel.sni);
        assertEquals("Sensitive remoteProxy must be scrubbed after parseAndSanitizeTypedOutbound",
                "", sanitizedSsh.vortexTunnel.remoteProxy);

        // 4. Anti-Clear-Data + Clock Rollback Guard (`SecureTimeKeeper` Build-Time & Envelope Floor)
        try {
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(null);
            long realNow = System.currentTimeMillis();
            long expiresAt = realNow + 60_000L;

            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy clearDataPolicy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            clearDataPolicy.encrypt = true;
            clearDataPolicy.password = "ClearDataGuardPass";
            clearDataPolicy.expiresAtMillis = expiresAt;

            byte[] rawBytes = v4Proxy.config.getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope clearDataEnv =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, rawBytes, clearDataPolicy);
            assertTrue("V4 envelope must record authenticated createdAtMillis", clearDataEnv.createdAtMillis > 0L);

            // Simulate user executing `pm clear` (wiping SharedPreferences High-Water Mark) AND rolling the
            // phone's system clock back 1 hour behind the binary build timestamp / envelope createdAtMillis!
            long rolledBackWallClock = com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledBuildTimestampMillis() - 3600_000L;
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.simulateClearDataAndWallClockRollbackForTest(
                    null, rolledBackWallClock
            );

            assertTrue("SecureTimeKeeper must detect rollback even after Clear Data via Build-Time Floor",
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.isClockRolledBack(null));

            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, clearDataEnv, "ClearDataGuardPass");
                fail("Expected PROFILE_EXPIRED when user cleared app data and rolled system clock behind build/envelope floor");
            } catch (ShareException expectedClearDataDefeat) {
                assertEquals(ShareException.Code.PROFILE_EXPIRED, expectedClearDataDefeat.getCode());
            }
        } finally {
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(null);
        }
    }

    // =========================================================================
    // 11. UI/UX Overhaul, Dedicated 5-Mode DNS Engine & Live Notification Chronometer
    // =========================================================================

    @Test
    public void testSuite11_UiOverhaulDnsManagerLiveChronometerAndExpiredProfileDetection() throws Exception {
        android.content.Context ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext();

        // 1. Verify DnsSettingsManager 5 modes & 4-octet validation
        assertTrue(com.github.vortexvpn.database.DnsSettingsManager.isValidIpv4("8.8.8.8"));
        assertTrue(com.github.vortexvpn.database.DnsSettingsManager.isValidIpv4("223.5.5.5"));
        assertFalse(com.github.vortexvpn.database.DnsSettingsManager.isValidIpv4("256.1.1.1"));
        assertFalse(com.github.vortexvpn.database.DnsSettingsManager.isValidIpv4("1.1.1"));
        org.junit.Assert.assertArrayEquals(
                new String[]{"9", "9", "9", "9"},
                com.github.vortexvpn.database.DnsSettingsManager.splitIpv4ToOctets("9.9.9.9")
        );

        // Mode 1: DEFAULT
        com.github.vortexvpn.database.DnsSettingsManager.saveDnsConfiguration(
                ctx, com.github.vortexvpn.database.DnsSettingsManager.DnsMode.DEFAULT, "", ""
        );
        assertFalse(com.github.vortexvpn.database.DnsSettingsManager.isQuickDnsEnabled(ctx));
        assertTrue(com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx).isEmpty());

        // Mode 2: GOOGLE
        com.github.vortexvpn.database.DnsSettingsManager.saveDnsConfiguration(
                ctx, com.github.vortexvpn.database.DnsSettingsManager.DnsMode.GOOGLE, "", ""
        );
        assertTrue(com.github.vortexvpn.database.DnsSettingsManager.isQuickDnsEnabled(ctx));
        assertEquals(Arrays.asList("8.8.8.8", "8.8.4.4"),
                com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx));

        // Mode 3: CLOUDFLARE
        com.github.vortexvpn.database.DnsSettingsManager.saveDnsConfiguration(
                ctx, com.github.vortexvpn.database.DnsSettingsManager.DnsMode.CLOUDFLARE, "", ""
        );
        assertEquals(Arrays.asList("1.1.1.1", "1.0.0.1"),
                com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx));

        // Mode 4: ALIBABA
        com.github.vortexvpn.database.DnsSettingsManager.saveDnsConfiguration(
                ctx, com.github.vortexvpn.database.DnsSettingsManager.DnsMode.ALIBABA, "", ""
        );
        assertEquals(Arrays.asList("223.5.5.5", "223.6.6.6"),
                com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx));

        // Mode 5: CUSTOM (4-octet IPv4 primary & secondary)
        com.github.vortexvpn.database.DnsSettingsManager.saveDnsConfiguration(
                ctx, com.github.vortexvpn.database.DnsSettingsManager.DnsMode.CUSTOM, "9.9.9.9", "149.112.112.112"
        );
        assertEquals(Arrays.asList("9.9.9.9", "149.112.112.112"),
                com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx));

        // Quick DNS toggle off -> reverts effective servers to default without losing saved custom IP
        com.github.vortexvpn.database.DnsSettingsManager.setQuickDnsEnabled(ctx, false);
        assertFalse(com.github.vortexvpn.database.DnsSettingsManager.isQuickDnsEnabled(ctx));
        assertTrue(com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(ctx).isEmpty());

        // 2. Verify Live Notification Chronometer & Side-by-Side Action Buttons (Reconnect + Stop)
        long startMillis = System.currentTimeMillis() - 125_000L; // 2 minutes 5 seconds ago
        android.app.Notification notification = VortexVpnService.buildSessionNotification(
                ctx,
                "Test-Server-VIP",
                ctx.getString(R.string.vpn_connected_status),
                startMillis
        );
        assertNotNull(notification);
        assertEquals(startMillis, notification.when);
        assertTrue("Notification must enable chronometer so elapsed time counts up instead of showing 'Now'",
                notification.extras.getBoolean(android.app.Notification.EXTRA_SHOW_CHRONOMETER, false));
        assertTrue("Notification must show when timestamp",
                notification.extras.getBoolean(android.app.Notification.EXTRA_SHOW_WHEN, false));
        assertNotNull(notification.actions);
        assertEquals("Notification must have 2 action buttons (Reconnect and Stop)", 2, notification.actions.length);
        assertEquals(ctx.getString(R.string.reconnect_action), notification.actions[0].title.toString());
        assertEquals(ctx.getString(R.string.stop_action), notification.actions[1].title.toString());

        // 3. Verify Expired Locked Profile Detection for Red Card Rendering
        Proxy p = createSshFullTunnelProxy("Expired-Card-Test");
        String expiredSealed = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                ctx, p.protocol, p.config, System.currentTimeMillis() - 60_000L
        );
        assertTrue(com.github.vortexvpn.service.sharing.LockedProfileVault.isLockedConfig(expiredSealed));
        assertTrue(com.github.vortexvpn.service.sharing.LockedProfileVault.isExpired(ctx, expiredSealed));

        // 4. Verify Local Bilingual HTML Privacy Policy & Terms of Use (Zero External URLs / Zero exclude0122)
        assertEquals(
                com.github.vortexvpn.ui.PrivacyPolicyActivity.ASSET_URL_AR,
                com.github.vortexvpn.ui.PrivacyPolicyActivity.resolveAssetUrlForLanguage("ar")
        );
        assertEquals(
                com.github.vortexvpn.ui.PrivacyPolicyActivity.ASSET_URL_AR,
                com.github.vortexvpn.ui.PrivacyPolicyActivity.resolveAssetUrlForLanguage("ar-SA")
        );
        assertEquals(
                com.github.vortexvpn.ui.PrivacyPolicyActivity.ASSET_URL_EN,
                com.github.vortexvpn.ui.PrivacyPolicyActivity.resolveAssetUrlForLanguage("en")
        );

        java.io.File arHtml = new java.io.File("src/main/assets/privacy_policy_ar.html");
        if (!arHtml.exists()) {
            arHtml = new java.io.File("app/src/main/assets/privacy_policy_ar.html");
        }
        assertTrue("Arabic privacy_policy_ar.html must exist in assets", arHtml.exists());
        String arHtmlText = new String(java.nio.file.Files.readAllBytes(arHtml.toPath()), StandardCharsets.UTF_8);
        assertTrue(arHtmlText.contains("Vortex VPN"));
        assertTrue(arHtmlText.contains("سياسة الخصوصية"));
        assertFalse(arHtmlText.toLowerCase().contains("exclude0122"));

        java.io.File enHtml = new java.io.File("src/main/assets/privacy_policy_en.html");
        if (!enHtml.exists()) {
            enHtml = new java.io.File("app/src/main/assets/privacy_policy_en.html");
        }
        assertTrue("English privacy_policy_en.html must exist in assets", enHtml.exists());
        String enHtmlText = new String(java.nio.file.Files.readAllBytes(enHtml.toPath()), StandardCharsets.UTF_8);
        assertTrue(enHtmlText.contains("Vortex VPN"));
        assertTrue(enHtmlText.contains("Privacy Policy"));
        assertFalse(enHtmlText.toLowerCase().contains("exclude0122"));
    }

    // =========================================================================
    // 12. VortexCore (`libvortexcore.so`) Sanitization, 4-Way Split-Key White-Box
    //     Masking, Native Stealth Envelope Cloaking ("VX5E") & Zero-Trace Config Wipe
    // =========================================================================

    @Test
    public void testSuite12_VortexCoreSanitizationSplitKeyWhiteBoxStealthCloakingAndZeroTraceConfigWipe() throws Exception {
        // 1. Verify VortexCore (`libvortexcore.so`) binary resolution & complete sanitization
        assertEquals("libvortexcore.so", VortexVpnService.VORTEX_CORE_BINARY_NAME);
        String resolvedPath = VortexVpnService.resolveVortexCoreBinaryPath("/data/app/com.github.vortexvpn/lib/arm64");
        assertTrue(resolvedPath.endsWith("/libvortexcore.so"));
        assertFalse(resolvedPath.contains("libxivpn"));

        java.io.File arm64Core = new java.io.File("build/generated/jniLibs/arm64-v8a/libvortexcore.so");
        if (!arm64Core.exists()) {
            arm64Core = new java.io.File("app/build/generated/jniLibs/arm64-v8a/libvortexcore.so");
        }
        assertTrue("Source-built arm64-v8a/libvortexcore.so must exist", arm64Core.exists());

        // 2. Verify 4-Way Non-Linear Split-Key White-Box Masking & Immediate Caller Key Wiping
        byte[] rawKey32 = new byte[32];
        byte[] expectedKeyCopy = new byte[32];
        byte[] maskNonce12 = new byte[12];
        for (int i = 0; i < 32; i++) {
            rawKey32[i] = (byte) (0xA5 ^ (i * 13 + 7));
            expectedKeyCopy[i] = rawKey32[i];
        }
        for (int i = 0; i < 12; i++) {
            maskNonce12[i] = (byte) (0x3C ^ (i * 17 + 3));
        }

        byte[] shares128 = com.github.vortexvpn.service.sharing.VortexNativeBridge.splitKey4WayAndWipe(rawKey32, maskNonce12);
        assertNotNull(shares128);
        assertEquals(128, shares128.length);

        // Verify caller's contiguous 32-byte key was immediately zeroized in-place!
        for (int i = 0; i < 32; i++) {
            assertEquals("Caller key byte " + i + " must be wiped to 0 by splitKey4WayAndWipe", (byte) 0, rawKey32[i]);
        }

        // Verify reconstructing from the 4 shares yields the exact 32-byte key
        byte[] reconstructed32 = com.github.vortexvpn.service.sharing.VortexNativeBridge.reconstructKey4Way(shares128, maskNonce12);
        org.junit.Assert.assertArrayEquals(expectedKeyCopy, reconstructed32);

        // Verify SplitKeySession seals/opens via Triple-Cascade AEAD and wipes shares on close()
        byte[] sessionKey = Arrays.copyOf(expectedKeyCopy, 32);
        byte[] iv12 = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        byte[] aad = "VORTEX-SPLIT-KEY-CASCADE-AAD".getBytes(StandardCharsets.UTF_8);
        byte[] secretMsg = "TopSecretVortexCorePayloadWithHiddenKeysAndCascadeAead".getBytes(StandardCharsets.UTF_8);
        byte[] sealed;
        byte[] opened;
        try (com.github.vortexvpn.service.sharing.VortexNativeBridge.SplitKeySession session =
                     new com.github.vortexvpn.service.sharing.VortexNativeBridge.SplitKeySession(sessionKey)) {
            for (byte b : sessionKey) {
                assertEquals((byte) 0, b);
            }
            sealed = session.seal(iv12, aad, secretMsg);
            opened = session.open(iv12, aad, sealed);
        }
        org.junit.Assert.assertArrayEquals(secretMsg, opened);

        // 3. Verify Native Stealth Envelope Cloaking ("VX5E") hides JSON metadata in v1e links and .vtx files
        Proxy sshProxy = createSshFullTunnelProxy("Stealth-Cloaked-SSH");
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        policy.encrypt = true;
        policy.password = "Vortex#StealthV5";
        policy.lockConfigReadOnly = true;

        ShareEngine.SmartShareLinkResult encLink = ShareEngine.exportSmartLink(null, sshProxy, true, policy);
        String b64Part = encLink.link.substring(VortexLinkCodec.V1_ENCRYPTED_PREFIX.length());
        byte[] rawWireBytes = android.util.Base64.decode(
                b64Part,
                android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING
        );
        // Must start with "VX5E" stealth header (0x56, 0x58, 0x35, 0x45) and contain zero plaintext JSON keys
        assertEquals((byte) 'V', rawWireBytes[0]);
        assertEquals((byte) 'X', rawWireBytes[1]);
        assertEquals((byte) '5', rawWireBytes[2]);
        assertEquals((byte) 'E', rawWireBytes[3]);
        String wireAscii = new String(rawWireBytes, StandardCharsets.ISO_8859_1);
        assertFalse("Wire format must hide cipherSuite key", wireAscii.contains("cipherSuite"));
        assertFalse("Wire format must hide ciphertextB64 key", wireAscii.contains("ciphertextB64"));

        // Verify full round-trip decode of stealth-cloaked v1e link
        SharePayload decodedStealth = ShareEngine.parseAnyText(null, encLink.link, "Vortex#StealthV5");
        assertEquals(1, decodedStealth.profiles.size());
        assertTrue(ShareValidator.areProxiesEquivalent(sshProxy, decodedStealth.toProxies().get(0)));

        // 4. Verify Zero-Trace Ephemeral Config File Wiping (`secureWipeAndDeleteFile`)
        java.io.File tempConfig = java.io.File.createTempFile("vortex_ephemeral_config", ".json");
        java.nio.file.Files.write(
                tempConfig.toPath(),
                "{\"outbounds\":[{\"settings\":{\"password\":\"SuperSecretPass123\"}}]}".getBytes(StandardCharsets.UTF_8)
        );
        assertTrue(tempConfig.exists());
        com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(tempConfig);
        assertFalse("Ephemeral config.json must be securely wiped and deleted from disk", tempConfig.exists());
    }

    // =========================================================================
    // 12. Strict VORTEX_BUILD_SECRET_HEX Validation, 10-Domain HKDF-SHA256
    //     Separation, Avalanche Effect, S-Box Bijection, V2/V3/V4/V5 Compatibility,
    //     and Zero Secret Leakage Verification
    // =========================================================================

    @Test
    public void testSuite12_StrictBuildSecretHexDerivationAvalancheDomainSeparationAndV5Compatibility() throws Exception {
        // 1. Strict Hex Validation: reject null, empty, whitespace, odd length, non-hex, 0x prefix, <64, >256, and trivial patterns
        String[] invalidSecrets = new String[]{
                null,
                "",
                "     \t\n  ",
                "a1b2c3d", // odd length
                "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a", // 0x prefix
                "zzzzd081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // non-hex chars
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a",   // 62 chars (< 64 min)
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".repeat(4) + "ab", // 258 chars (> 256 max)
                "00".repeat(32), // trivial all-zero
                "ff".repeat(32), // trivial all-ff
                "a5".repeat(32), // trivial 1-byte repeat
                "1234".repeat(16) // trivial 2-byte repeat (< 4 distinct bytes)
        };
        for (String invalid : invalidSecrets) {
            try {
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(invalid);
                fail("Expected IllegalArgumentException for invalid VORTEX_BUILD_SECRET_HEX input");
            } catch (IllegalArgumentException expected) {
                if (invalid != null && invalid.trim().length() >= 8) {
                    assertFalse("Error message must never echo the secret value",
                            expected.getMessage().contains(invalid.trim()));
                }
            }
        }

        // 2. Determinism & Avalanche Effect across all 10 separated domains
        String secretA = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        String secretAWithSpaces = "  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \n";
        // Flip 1 bit in the last byte (0x08 -> 0x09)
        String secretB = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e";

        com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.DerivedBuildMaterial matA1 =
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(secretA);
        com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.DerivedBuildMaterial matA2 =
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(secretAWithSpaces);
        com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.DerivedBuildMaterial matB =
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(secretB);

        // Verify Determinism (case-insensitive hex & trimmed whitespace yield identical outputs)
        org.junit.Assert.assertArrayEquals(matA1.buildMarker16, matA2.buildMarker16);
        org.junit.Assert.assertArrayEquals(matA1.polymorphicSbox256, matA2.polymorphicSbox256);
        org.junit.Assert.assertArrayEquals(matA1.polymorphicInvSbox256, matA2.polymorphicInvSbox256);
        org.junit.Assert.assertArrayEquals(matA1.arxTableA8, matA2.arxTableA8);
        org.junit.Assert.assertArrayEquals(matA1.arxTableB8, matA2.arxTableB8);
        org.junit.Assert.assertArrayEquals(matA1.mbaOddConstants8, matA2.mbaOddConstants8);
        org.junit.Assert.assertArrayEquals(matA1.innerStreamDomainKey32, matA2.innerStreamDomainKey32);
        org.junit.Assert.assertArrayEquals(matA1.outerAeadDomainKey32, matA2.outerAeadDomainKey32);
        org.junit.Assert.assertArrayEquals(matA1.apkBindingDomainKey32, matA2.apkBindingDomainKey32);
        org.junit.Assert.assertArrayEquals(matA1.fileContextDomainKey32, matA2.fileContextDomainKey32);
        org.junit.Assert.assertArrayEquals(matA1.configContextDomainKey32, matA2.configContextDomainKey32);

        // 3. Domain Independence: all 10 domains must produce distinct material
        java.util.Map<String, byte[]> domainsA = matA1.getAllDomainRawOutputs();
        assertEquals(10, domainsA.size());
        java.util.List<java.util.Map.Entry<String, byte[]>> domainList = new java.util.ArrayList<>(domainsA.entrySet());
        for (int i = 0; i < domainList.size(); i++) {
            for (int j = i + 1; j < domainList.size(); j++) {
                byte[] d1 = domainList.get(i).getValue();
                byte[] d2 = domainList.get(j).getValue();
                int cmpLen = Math.min(d1.length, d2.length);
                assertFalse("Domains " + domainList.get(i).getKey() + " and " + domainList.get(j).getKey() + " must be independent",
                        Arrays.equals(Arrays.copyOf(d1, cmpLen), Arrays.copyOf(d2, cmpLen)));
            }
        }

        // 4. Avalanche Test: 1-bit input difference must cause strong bit diffusion across every domain
        java.util.Map<String, byte[]> domainsB = matB.getAllDomainRawOutputs();
        for (String domainKey : domainsA.keySet()) {
            byte[] outA = domainsA.get(domainKey);
            byte[] outB = domainsB.get(domainKey);
            assertFalse("Domain " + domainKey + " must change when secret changes by 1 bit", Arrays.equals(outA, outB));
            int totalBits = outA.length * 8;
            int differingBits = 0;
            for (int i = 0; i < outA.length; i++) {
                differingBits += Integer.bitCount((outA[i] ^ outB[i]) & 0xFF);
            }
            double flipRatio = (double) differingBits / (double) totalBits;
            assertTrue("Avalanche bit-flip ratio for " + domainKey + " (" + flipRatio + ") must be between 0.25 and 0.75",
                    flipRatio >= 0.25 && flipRatio <= 0.75);
        }

        // 5. Verify S-Box is a true mathematical bijection (0..255) and Inv-SBox is its exact inverse
        byte[] compiledSbox = com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledPolymorphicSbox();
        byte[] compiledInvSbox = com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledPolymorphicInvSbox();
        boolean[] seenSbox = new boolean[256];
        for (int x = 0; x < 256; x++) {
            int y = compiledSbox[x] & 0xFF;
            assertFalse("S-Box must not have duplicate output values", seenSbox[y]);
            seenSbox[y] = true;
            assertEquals("INV_SBOX[SBOX[x]] must equal x", x, compiledInvSbox[y] & 0xFF);
            int roundTripY = compiledSbox[compiledInvSbox[x] & 0xFF] & 0xFF;
            assertEquals("SBOX[INV_SBOX[x]] must equal x", x, roundTripY);
        }
        assertTrue("S-Box[0] must not be a fixed point at 0", (compiledSbox[0] & 0xFF) != 0);

        // 6. Verify all MBA constants are odd integers ((c & 1) == 1)
        for (int c : com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledMbaOddConstants()) {
            assertEquals("MBA multiplier constant must be odd", 1, c & 1);
        }
        for (int c : matA1.mbaOddConstants8) {
            assertEquals("Derived MBA multiplier constant must be odd", 1, c & 1);
        }

        // 7. Verify Zero Secret Leakage in generated files (neither raw secret hex nor direct SHA-256(secret) appears)
        byte[] rawSecretBytes = com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.validateAndDecodeHexSecret(secretA);
        String directSha256HexLower = ShareValidator.sha256Hex(rawSecretBytes).toLowerCase(java.util.Locale.ROOT);
        String directSha256HexUpper = directSha256HexLower.toUpperCase(java.util.Locale.ROOT);
        Arrays.fill(rawSecretBytes, (byte) 0);

        java.io.File genHeader = new java.io.File("src/main/cpp/vortex_generated_polymorphic.h");
        if (!genHeader.exists()) genHeader = new java.io.File("app/src/main/cpp/vortex_generated_polymorphic.h");
        java.io.File genJava = new java.io.File("src/main/java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java");
        if (!genJava.exists()) genJava = new java.io.File("app/src/main/java/com/github/vortexvpn/service/sharing/VortexPolymorphicGenerated.java");

        for (java.io.File f : new java.io.File[]{genHeader, genJava}) {
            assertTrue(f.exists());
            String content = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
            assertFalse("Generated file must never contain raw VORTEX_BUILD_SECRET_HEX",
                    content.toLowerCase(java.util.Locale.ROOT).contains(secretA.toLowerCase(java.util.Locale.ROOT)));
            assertFalse("Generated file must never contain raw SHA-256 of VORTEX_BUILD_SECRET_HEX",
                    content.contains(directSha256HexLower) || content.contains(directSha256HexUpper));
        }

        // 8. Verify V5 Domain-Separated Encryption/Decryption + Backward Compatibility with V2, V3, V4 + Tamper Rejection
        Proxy complexProxy = createSshFullTunnelProxy("V5-Complex-FullTunnel");
        SharePayload complexPayload = SharePayload.fromSingleProxy(complexProxy, true);

        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy v5Policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        v5Policy.encrypt = true;
        v5Policy.envelopeVersion = 5;
        v5Policy.password = "V5#DomainSeparated2026!";
        v5Policy.lockConfigReadOnly = true;
        v5Policy.targetHwid = com.github.vortexvpn.service.sharing.VortexCryptoEngine.getDeviceHwid(null);
        v5Policy.expiresAtMillis = System.currentTimeMillis() + 3_600_000L;

        // 8a. V5 Encrypted .vtx file round-trip (uses FILE-CONTEXT)
        byte[] v5VtxBytes = VortexFileCodec.encodeToBytes(null, complexPayload, v5Policy);
        SharePayload decodedV5Vtx = VortexFileCodec.decodeFromBytes(null, v5VtxBytes, "V5#DomainSeparated2026!");
        assertEquals(1, decodedV5Vtx.profiles.size());
        assertTrue(decodedV5Vtx.lockedReadOnly);
        assertTrue(ShareValidator.areProxiesEquivalent(complexProxy, decodedV5Vtx.toProxies().get(0)));

        // 8b. V5 Encrypted v1e Link & QR round-trip (uses CONFIG-CONTEXT)
        VortexLinkCodec.EncodedLinkResult v5LinkRes = VortexLinkCodec.encodeEncryptedWithStats(null, complexPayload, v5Policy);
        assertTrue(v5LinkRes.url.startsWith(VortexLinkCodec.V1_ENCRYPTED_PREFIX));
        SharePayload decodedV5Link = VortexLinkCodec.decode(null, v5LinkRes.url, "V5#DomainSeparated2026!");
        assertEquals(1, decodedV5Link.profiles.size());
        assertTrue(ShareValidator.areProxiesEquivalent(complexProxy, decodedV5Link.toProxies().get(0)));

        // 8c. Verify AAD context binding on V5 envelope: swapping FILE-CONTEXT and CONFIG-CONTEXT or buildMarkerB64 must fail AEAD!
        byte[] rawSample = "V5-Domain-Context-Authenticated-Payload".getBytes(StandardCharsets.UTF_8);
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope envV5 =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.encryptV5(
                        null,
                        rawSample,
                        v5Policy,
                        com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_FILE
                );
        assertEquals(5, envV5.version);
        assertEquals(com.github.vortexvpn.service.sharing.VortexCryptoEngine.ENCRYPTION_SHIELD_V5, envV5.cipherSuite);

        // Tamper domainContext in AAD
        String envJsonOriginal = com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeToJson(envV5);
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope tamperedCtxEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeFromJson(envJsonOriginal);
        tamperedCtxEnv.domainContext = com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_CONFIG;
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, tamperedCtxEnv, "V5#DomainSeparated2026!");
            fail("Expected AEAD authentication failure when domainContext is modified");
        } catch (ShareException expected) {
            assertEquals(ShareException.Code.INVALID_PASSWORD, expected.getCode());
        }

        // Tamper buildMarkerB64 in AAD
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope tamperedMarkerEnv =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.envelopeFromJson(envJsonOriginal);
        tamperedMarkerEnv.buildMarkerB64 = "AAAAAAAAAAAAAAAAAAAAAA";
        try {
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, tamperedMarkerEnv, "V5#DomainSeparated2026!");
            fail("Expected AEAD authentication failure when buildMarkerB64 is modified");
        } catch (ShareException expected) {
            assertEquals(ShareException.Code.INVALID_PASSWORD, expected.getCode());
        }

        // 8d. Backward Compatibility: V3 and V4 envelopes decrypt cleanly and can be upgraded to V5 via upgradeEnvelopeToV5IfNeeded
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy legacyV3Policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        legacyV3Policy.encrypt = true;
        legacyV3Policy.envelopeVersion = 3;
        legacyV3Policy.password = "LegacyV3Pass";
        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope legacyV3Env =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.encrypt(null, rawSample, legacyV3Policy);
        assertEquals(3, legacyV3Env.version);
        org.junit.Assert.assertArrayEquals(
                rawSample,
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, legacyV3Env, "LegacyV3Pass")
        );

        com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope upgradedV5Env =
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.upgradeEnvelopeToV5IfNeeded(
                        null,
                        legacyV3Env,
                        "LegacyV3Pass",
                        legacyV3Policy,
                        com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_FILE
                );
        assertEquals(5, upgradedV5Env.version);
        org.junit.Assert.assertArrayEquals(
                rawSample,
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, upgradedV5Env, "LegacyV3Pass")
        );
    }

    // =========================================================================
    // 13. White-Box Masked Domain Keys, Branchless Multi-Surface Tamper Key Poisoning
    //     (App Works Normally While Decryption Fails), & Per-Build Source Isolation
    // =========================================================================

    private static SharePayload ordinaryPlainSshCodecFixture() {
        Proxy proxy = new Proxy();
        proxy.label = "Plain SSH codec fixture";
        proxy.protocol = "ssh";
        proxy.subscription = "none";
        proxy.config = "{\"protocol\":\"ssh\",\"settings\":{\"hostPort\":\"plain.example.invalid:22\"}}";
        return SharePayload.fromSingleProxy(proxy, false);
    }

    private static void assertOrdinaryPlainSshCodecRoundTrip() throws ShareException {
        SharePayload ordinary = ordinaryPlainSshCodecFixture();
        String link = VortexLinkCodec.encode(ordinary);
        SharePayload decoded = VortexLinkCodec.decode(null, link, null);
        assertEquals(1, decoded.profiles.size());
        assertFalse(decoded.lockedReadOnly);
        assertEquals(0L, decoded.expiresAtMillis);
        assertFalse(decoded.includesCredentials);
        SharePayload.ProfileEntry profile = decoded.profiles.get(0);
        assertEquals("Plain SSH codec fixture", profile.label);
        assertEquals("ssh", profile.protocol);
        assertEquals("plain.example.invalid:22",
                profile.outboundConfig.getAsJsonObject("settings").get("hostPort").getAsString());
    }

    private static void assertProtectedPlainLinkRejected(SharePayload protectedPayload) {
        ShareException denied = org.junit.Assert.assertThrows(ShareException.class,
                () -> VortexLinkCodec.decode(null, VortexLinkCodec.encode(protectedPayload), null));
        assertEquals(ShareException.Code.CORRUPT_PAYLOAD, denied.getCode());
    }

    @Test
    public void testSuite13_BranchlessTamperKeyPoisoningWhiteBoxKeyMaskingAndPerBuildIsolation() throws Exception {
        com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
        com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();

        // The generated white-box tables are derived from the secret supplied to this build.
        // Never pin a source-controlled test vector to the official repository secret: doing so
        // makes CI fail whenever the repository secret is rotated, even though generation is correct.
        String officialBuildSecretHex = System.getenv("VORTEX_BUILD_SECRET_HEX");
        if (officialBuildSecretHex == null || officialBuildSecretHex.trim().isEmpty()) {
            fail("VORTEX_BUILD_SECRET_HEX must be available to verify generated white-box tables");
        }
        com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.DerivedBuildMaterial officialMaterial =
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(officialBuildSecretHex);

        // 1. Verify White-Box Domain Key Masking:
        //    - Masked tables in VortexPolymorphicGenerated differ strongly from raw HKDF domain keys
        //    - Unmasking with syndrome == 0 recovers the exact 32-byte HKDF domain keys
        //    - Generated .h and .java files do NOT contain the raw byte sequences of the 5 secret domain keys
        int[] tags = new int[]{
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_BUILD_SECRET_DIGEST,
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_INNER_STREAM_KEY,
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_OUTER_AEAD_KEY,
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_APK_BINDING_KEY,
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_FILE_CONTEXT_KEY,
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.TAG_CONFIG_CONTEXT_KEY
        };
        byte[][] expectedRawKeys = new byte[][]{
                officialMaterial.apkBindingDomainKey32,
                officialMaterial.innerStreamDomainKey32,
                officialMaterial.outerAeadDomainKey32,
                officialMaterial.apkBindingDomainKey32,
                officialMaterial.fileContextDomainKey32,
                officialMaterial.configContextDomainKey32
        };
        byte[][] expectedMaskedKeys = new byte[][]{
                officialMaterial.maskedBuildSecretDigest32,
                officialMaterial.maskedInnerStreamDomainKey32,
                officialMaterial.maskedOuterAeadDomainKey32,
                officialMaterial.maskedApkBindingDomainKey32,
                officialMaterial.maskedFileContextDomainKey32,
                officialMaterial.maskedConfigContextDomainKey32
        };

        for (int idx = 0; idx < tags.length; idx++) {
            int tag = tags[idx];
            byte[] compiledMasked = com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledMaskedDomainKeySnapshot(tag);
            org.junit.Assert.assertArrayEquals("Compiled masked table must match derived White-Box masked table for tag " + tag,
                    expectedMaskedKeys[idx], compiledMasked);
            assertFalse("Masked table must never equal raw domain key for tag " + tag,
                    Arrays.equals(expectedRawKeys[idx], compiledMasked));

            // Unmasking with syndrome == 0 must recover exact raw domain key
            byte[] recoveredClean = officialMaterial.unmaskDomainKey(compiledMasked, tag, 0);
            org.junit.Assert.assertArrayEquals("Unmasking with syndrome == 0 must recover exact key for tag " + tag,
                    expectedRawKeys[idx], recoveredClean);

            // Unmasking with any non-zero syndrome must poison the domain key with strong bit avalanche
            int[] testSyndromes = new int[]{1, 0x00010000, 0x00080000, 0x00200000, 0x01000000, 0x80000000, 0xDEADBEEF};
            for (int syn : testSyndromes) {
                byte[] poisonedKey = officialMaterial.unmaskDomainKey(compiledMasked, tag, syn);
                assertFalse("Unmasking with syndrome " + syn + " must poison key for tag " + tag,
                        Arrays.equals(expectedRawKeys[idx], poisonedKey));
                int bitDiff = 0;
                for (int b = 0; b < 32; b++) {
                    bitDiff += Integer.bitCount((expectedRawKeys[idx][b] ^ poisonedKey[b]) & 0xFF);
                }
                assertTrue("Poisoned key bit avalanche (" + bitDiff + "/256) must be >= 64 bits", bitDiff >= 64);
            }
        }

        // Verify live runtime getters return the exact unmasked keys when untampered (syndrome == 0)
        org.junit.Assert.assertArrayEquals(officialMaterial.apkBindingDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledBuildSecretDigest());
        org.junit.Assert.assertArrayEquals(officialMaterial.innerStreamDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledInnerStreamDomainKey());
        org.junit.Assert.assertArrayEquals(officialMaterial.outerAeadDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledOuterAeadDomainKey());
        org.junit.Assert.assertArrayEquals(officialMaterial.apkBindingDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledApkBindingDomainKey());
        org.junit.Assert.assertArrayEquals(officialMaterial.fileContextDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledFileContextDomainKey());
        org.junit.Assert.assertArrayEquals(officialMaterial.configContextDomainKey32,
                com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledConfigContextDomainKey());

        // 2. Verify Tamper Behavior:
        //    When tampered (Debugger TracerPid, Frida/Xposed/Thread injection, DEX/VFS tamper, or APK signature mismatch),
        //    the app does NOT crash and normal non-encrypted features continue working, while decryption of protected
        //    .vtx files, v1e links, and LockedProfileVault entries fails 100% of the time!
        Proxy sshProxy = createSshFullTunnelProxy("Official-Protected-Tunnel");
        SharePayload protectedPayload = SharePayload.fromSingleProxy(sshProxy, true);

        com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy =
                new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
        policy.encrypt = true;
        policy.envelopeVersion = 5;
        policy.password = "Official#VortexPass2026";
        policy.lockConfigReadOnly = true;

        byte[] officialVtxBytes = VortexFileCodec.encodeToBytes(null, protectedPayload, policy);
        VortexLinkCodec.EncodedLinkResult officialEncryptedLink =
                VortexLinkCodec.encodeEncryptedWithStats(null, protectedPayload, policy);
        String officialVaultCipher = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                null,
                sshProxy.protocol,
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"id\":\"official-uuid-999\"}}]}",
                0L
        );

        // Baseline: untampered official app decrypts all three cleanly
        assertEquals(1, VortexFileCodec.decodeFromBytes(null, officialVtxBytes, "Official#VortexPass2026").profiles.size());
        assertEquals(1, VortexLinkCodec.decode(null, officialEncryptedLink.url, "Official#VortexPass2026").profiles.size());
        assertTrue(new String(
                com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, officialVaultCipher),
                StandardCharsets.UTF_8).contains("official-uuid-999"));

        // Protected metadata cannot be accepted by the ordinary link decoder.
        assertTrue(protectedPayload.lockedReadOnly);
        assertProtectedPlainLinkRejected(protectedPayload);
        SharePayload expiring = ordinaryPlainSshCodecFixture();
        expiring.expiresAtMillis = expiring.createdAt + 60_000L;
        assertProtectedPlainLinkRejected(expiring);

        // Now test 4 distinct tampering scenarios:
        // Scenario A: ptrace / gdb / frida-server debugger attached (TracerPid = 4321)
        // Scenario B: Stealth Frida gum-js-loop thread or Xposed/Zygisk memory map (IntrusionMask = 0x08 | 0x01)
        // Scenario C: VFS openat redirection / classes.dex modification (DexOrVfsTamperSyndrome = 0x20 | 0x40)
        // Scenario D: PackageManager hook / Dual-Path APK certificate mismatch
        for (int scenario = 0; scenario < 4; scenario++) {
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();

            if (scenario == 0) {
                com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(4321, 0, null);
            } else if (scenario == 1) {
                com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(0, 0x09, null);
            } else if (scenario == 2) {
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDexOrVfsTamperForTest(0x60);
            } else {
                byte[] realApkCert = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256(
                        "Official-Release-Cert-A".getBytes(StandardCharsets.UTF_8));
                byte[] hookedPmCert = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256(
                        "Repackaged-Attacker-Cert-X".getBytes(StandardCharsets.UTF_8));
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDualPathDigestsForTest(realApkCert, hookedPmCert);
            }

            try {
                // (i) Plain profile operations still work for an independent, ordinary profile.
                // The encrypted exports above intentionally set protection flags on protectedPayload.
                assertOrdinaryPlainSshCodecRoundTrip();
                assertNotNull("HWID generation must remain operational",
                        com.github.vortexvpn.service.sharing.VortexCryptoEngine.getDeviceHwid(null));

                // (ii) Protected .vtx decryption MUST fail!
                try {
                    VortexFileCodec.decodeFromBytes(null, officialVtxBytes, "Official#VortexPass2026");
                    fail("Tampered app (scenario " + scenario + ") must NOT be able to decrypt official .vtx file");
                } catch (ShareException expected) {
                    assertTrue(
                            expected.getCode() == ShareException.Code.INVALID_PASSWORD
                                    || expected.getCode() == ShareException.Code.CHECKSUM_MISMATCH
                                    || expected.getCode() == ShareException.Code.CORRUPT_PAYLOAD
                    );
                }

                // (iii) Protected v1e:// link decryption MUST fail!
                try {
                    VortexLinkCodec.decode(null, officialEncryptedLink.url, "Official#VortexPass2026");
                    fail("Tampered app (scenario " + scenario + ") must NOT be able to decrypt official v1e link");
                } catch (ShareException expected) {
                    assertTrue(
                            expected.getCode() == ShareException.Code.INVALID_PASSWORD
                                    || expected.getCode() == ShareException.Code.CHECKSUM_MISMATCH
                                    || expected.getCode() == ShareException.Code.CORRUPT_PAYLOAD
                    );
                }

                // (iv) LockedProfileVault decryption MUST fail!
                try {
                    com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, officialVaultCipher);
                    fail("Tampered app (scenario " + scenario + ") must NOT be able to decrypt LockedProfileVault");
                } catch (IllegalStateException expected) {
                    assertNotNull(expected.getMessage());
                }
            } finally {
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
                com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
            }
        }

        // 3. Verify Strict Distinction Between Tampering and Legitimate Open-Source Custom Builds:
        //    Developer B clones the repository and builds with their own (Secret_B, KeystoreCert_B).
        //    - Build B works 100% normally for its own encrypted .vtx files, v1e links, and LockedProfileVault!
        //    - Build B CANNOT decrypt Build A's encrypted .vtx files, v1e links, or LockedProfileVault!
        //    - Build A CANNOT decrypt Build B's encrypted .vtx files, v1e links, or LockedProfileVault!
        String developerBSecretHex = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
        com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.DerivedBuildMaterial devBMaterial =
                com.github.vortexvpn.service.sharing.VortexBuildSecretDeriver.deriveAllFromHexSecret(developerBSecretHex);
        byte[] devBCertDigest = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256(
                "Developer-B-Custom-Keystore-Cert".getBytes(StandardCharsets.UTF_8));

        try {
            // Configure runtime to represent untampered Custom Build B (matching Dual-Path Cert_B + Secret_B, syndrome == 0)
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedDualPathDigestsForTest(devBCertDigest, devBCertDigest);
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(
                    0, 0, devBMaterial.apkBindingDomainKey32);

            // (a) Custom Build B cannot decrypt Official Build A's artifacts even with the right password
            try {
                VortexFileCodec.decodeFromBytes(null, officialVtxBytes, "Official#VortexPass2026");
                fail("Custom Build B must NOT be able to decrypt Official Build A's .vtx file");
            } catch (ShareException expected) {
                assertTrue(
                        expected.getCode() == ShareException.Code.INVALID_PASSWORD
                                || expected.getCode() == ShareException.Code.CHECKSUM_MISMATCH
                                || expected.getCode() == ShareException.Code.CORRUPT_PAYLOAD
                );
            }

            try {
                VortexLinkCodec.decode(null, officialEncryptedLink.url, "Official#VortexPass2026");
                fail("Custom Build B must NOT be able to decrypt Official Build A's v1e link");
            } catch (ShareException expected) {
                assertTrue(
                        expected.getCode() == ShareException.Code.INVALID_PASSWORD
                                || expected.getCode() == ShareException.Code.CHECKSUM_MISMATCH
                                || expected.getCode() == ShareException.Code.CORRUPT_PAYLOAD
                );
            }

            // (b) Custom Build B CAN encrypt and decrypt its own .vtx files, v1e links, and LockedProfileVault 100% normally!
            byte[] devBVtxBytes = VortexFileCodec.encodeToBytes(null, protectedPayload, policy);
            SharePayload devBDecodedVtx = VortexFileCodec.decodeFromBytes(null, devBVtxBytes, "Official#VortexPass2026");
            assertEquals("Custom Build B must decrypt its own .vtx files normally", 1, devBDecodedVtx.profiles.size());
            assertTrue(ShareValidator.areProxiesEquivalent(sshProxy, devBDecodedVtx.toProxies().get(0)));

            VortexLinkCodec.EncodedLinkResult devBLink = VortexLinkCodec.encodeEncryptedWithStats(null, protectedPayload, policy);
            SharePayload devBDecodedLink = VortexLinkCodec.decode(null, devBLink.url, "Official#VortexPass2026");
            assertEquals("Custom Build B must decrypt its own v1e links normally", 1, devBDecodedLink.profiles.size());

            String devBVault = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                    null,
                    sshProxy.protocol,
                    "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"id\":\"dev-b-uuid-777\"}}]}",
                    0L
            );
            assertTrue("Custom Build B must decrypt its own LockedProfileVault normally",
                    new String(
                            com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, devBVault),
                            StandardCharsets.UTF_8).contains("dev-b-uuid-777"));

            // (c) Switch back to Official Build A and verify Official Build A cannot decrypt Custom Build B's files
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();

            try {
                VortexFileCodec.decodeFromBytes(null, devBVtxBytes, "Official#VortexPass2026");
                fail("Official Build A must NOT decrypt Custom Build B's .vtx file");
            } catch (ShareException expected) {
                assertTrue(
                        expected.getCode() == ShareException.Code.INVALID_PASSWORD
                                || expected.getCode() == ShareException.Code.CHECKSUM_MISMATCH
                                || expected.getCode() == ShareException.Code.CORRUPT_PAYLOAD
                );
            }
        } finally {
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedDualPathDigestsForTest();
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        }
    }

    @Test
    public void testSuite14_InternalStorageIsolationFilesProviderLockdownAndLegacyLogPurge() throws Exception {
        // 1. Verify FilesProvider is fail-closed and exposes zero roots or internal files
        com.github.vortexvpn.service.FilesProvider provider = new com.github.vortexvpn.service.FilesProvider();
        assertFalse("FilesProvider.onCreate must return false", provider.onCreate());
        try (android.database.Cursor roots = provider.queryRoots(null)) {
            assertNotNull(roots);
            assertEquals("FilesProvider must never expose any storage roots to Android SAF", 0, roots.getCount());
        }
        try (android.database.Cursor search = provider.querySearchDocuments("/data/data/com.github.vortexvpn/files", "dns", null)) {
            assertNotNull(search);
            assertEquals("FilesProvider search must return 0 results", 0, search.getCount());
        }
        assertFalse("FilesProvider.isChildDocument must always return false",
                provider.isChildDocument("/data/data/com.github.vortexvpn/files", "/data/data/com.github.vortexvpn/files/dns.json"));

        try {
            provider.queryChildDocuments("/data/data/com.github.vortexvpn/files", null, (String) null);
            fail("FilesProvider.queryChildDocuments must fail closed");
        } catch (java.io.FileNotFoundException expected) {
            // Expected
        }
        try {
            provider.openDocument("/data/data/com.github.vortexvpn/files/dns.json", "r", null);
            fail("FilesProvider.openDocument must fail closed");
        } catch (java.io.FileNotFoundException expected) {
            // Expected
        }
        try {
            provider.openDocument("/data/data/com.github.vortexvpn/databases/vortexvpn", "r", null);
            fail("FilesProvider.openDocument must reject database path traversal");
        } catch (java.io.FileNotFoundException expected) {
            // Expected
        }

        // 2. Verify MyApplication.purgeSensitiveDiskArtifacts wipes /files/logs/*.txt and lingering config.json
        java.io.File tempRoot = java.nio.file.Files.createTempDirectory("vortex_purge_test").toFile();
        try {
            java.io.File filesDir = new java.io.File(tempRoot, "files");
            java.io.File cacheDir = new java.io.File(tempRoot, "cache");
            java.io.File logsDir = new java.io.File(filesDir, "logs");
            assertTrue(logsDir.mkdirs());
            assertTrue(cacheDir.mkdirs());

            java.io.File legacyLogFile = new java.io.File(logsDir, "2026-11-01_23-08-43-423.txt");
            String leakedLogContent = "libxivpn 2026-11-01 20:08:43 start {\n"
                    + "  \"outbounds\": [{\n"
                    + "    \"vortexTunnel\": {\n"
                    + "      \"customPayload\": \"POST / HTTP/1.1[crlf]Host: t.example [crlf][crlf]\",\n"
                    + "      \"remoteProxy\": \"www.proxy.example:80\"\n"
                    + "    }\n"
                    + "  }]\n"
                    + "} 7\n";
            org.apache.commons.io.FileUtils.writeStringToFile(legacyLogFile, leakedLogContent, StandardCharsets.UTF_8);

            java.io.File lingeringConfig = new java.io.File(filesDir, "config.json");
            org.apache.commons.io.FileUtils.writeStringToFile(lingeringConfig, leakedLogContent, StandardCharsets.UTF_8);

            java.io.File dnsFile = new java.io.File(filesDir, "dns.json");
            org.apache.commons.io.FileUtils.writeStringToFile(dnsFile, "{\"queryStrategy\":\"UseIPv4\"}", StandardCharsets.UTF_8);

            java.io.File rulesFile = new java.io.File(filesDir, "rules.json");
            org.apache.commons.io.FileUtils.writeStringToFile(rulesFile, "[]", StandardCharsets.UTF_8);

            MyApplication.purgeSensitiveDiskArtifacts(filesDir, cacheDir);

            assertFalse("Legacy log file must be permanently wiped and deleted", legacyLogFile.exists());
            assertFalse("Legacy logs directory must be removed", logsDir.exists());
            assertFalse("Lingering config.json must be permanently wiped and deleted", lingeringConfig.exists());
            assertTrue("Legitimate dns.json must remain intact inside private filesDir", dnsFile.exists());
            assertTrue("Legitimate rules.json must remain intact inside private filesDir", rulesFile.exists());

            // 3. Verify VortexLogManager.redactSensitive scrubs any core config dump or customPayload line
            String redactedDump = com.github.vortexvpn.tunnel.VortexLogManager.redactSensitive(leakedLogContent);
            assertFalse("Redacted log must never contain customPayload", redactedDump.contains("t.example"));
            assertFalse("Redacted log must never contain remoteProxy", redactedDump.contains("proxy.example"));
            assertEquals("[REDACTED_CORE_CONFIG]", redactedDump);

            String singleLinePayload = "\"customPayload\": \"POST / HTTP/1.1[crlf]Host: t.example\"";
            String redactedSingle = com.github.vortexvpn.tunnel.VortexLogManager.redactSensitive(singleLinePayload);
            assertFalse("Redacted single-line payload must never contain t.example", redactedSingle.contains("t.example"));
        } finally {
            org.apache.commons.io.FileUtils.deleteDirectory(tempRoot);
        }
    }

    @Test
    public void testSuite15_PolymorphicShieldStartupVerificationAndDiagnosticLogging() throws Exception {
        com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        com.github.vortexvpn.tunnel.VortexLogManager.clear();

        try {
            // 1. Validate normal startup sequence at main application entry point
            com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport cleanReport =
                    MyApplication.verifyPolymorphicShieldStartup(null);
            assertNotNull("Startup verification report must be recorded", cleanReport);
            assertTrue("MyApplication.getLastShieldStartupReport must match returned report",
                    cleanReport == MyApplication.getLastShieldStartupReport());
            assertTrue("Untampered polymorphic shield must report verified=true", cleanReport.isVerified());
            assertTrue("All VORTEX_BUILD_SECRET_HEX derived constants must be valid", cleanReport.constantsPresentAndValid);
            assertTrue("256-byte S-Box bijection must pass", cleanReport.sboxBijectionValid);
            assertTrue("MBA odd multipliers & ARX tables must pass", cleanReport.mbaAndArxValid);
            assertEquals("All 6 White-Box masked domain tables must be verified", 6, cleanReport.verifiedDomainCount);
            assertTrue("White-Box unmask & off-heap ARX self-test must pass", cleanReport.whiteBoxSelfTestPassed);
            assertEquals("Clean constant anomaly mask must be 0", 0, cleanReport.constantAnomalyMask);
            assertEquals("Clean live tamper syndrome must be 0", 0, cleanReport.liveTamperSyndrome);
            assertEquals("Public marker ID must be an 8-char hex fingerprint prefix", 8, cleanReport.publicMarkerId.length());

            // 2. Verify controlled, non-sensitive diagnostic logging was emitted
            String logsText = com.github.vortexvpn.tunnel.VortexLogManager.getAllLogsAsText();
            assertTrue("Startup diagnostic log must record status=VERIFIED",
                    logsText.contains("PolymorphicShield init: status=VERIFIED"));
            assertTrue("Startup diagnostic log must confirm constants=VALID and domains=6/6",
                    logsText.contains("constants=VALID domains=6/6 sboxBijection=OK mbaArx=OK wbSelfTest=OK"));

            String envBuildSecret = System.getenv("VORTEX_BUILD_SECRET_HEX");
            if (envBuildSecret != null && !envBuildSecret.trim().isEmpty()) {
                assertFalse("Diagnostic log must NEVER leak VORTEX_BUILD_SECRET_HEX",
                        logsText.toLowerCase(java.util.Locale.US).contains(envBuildSecret.trim().toLowerCase(java.util.Locale.US)));
            }

            // 3. Seal a V5 payload in clean untampered state
            byte[] samplePlaintext = "{\"vortex\":\"startup-shield-check\"}".getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy v5Policy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            v5Policy.encrypt = true;
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope cleanEnvelope =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encryptV5(
                            null,
                            samplePlaintext,
                            v5Policy,
                            com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_CONFIG
                    );
            assertTrue(Arrays.equals(samplePlaintext,
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, cleanEnvelope, "")));

            // 4. Simulate unauthorized tampering / bypass attempt of derived constants
            com.github.vortexvpn.tunnel.VortexLogManager.clear();
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedConstantTamperMaskForTest(0x18);

            com.github.vortexvpn.service.sharing.VortexNativeBridge.PolymorphicShieldVerificationReport tamperedReport =
                    MyApplication.verifyPolymorphicShieldStartup(null);
            assertNotNull(tamperedReport);
            assertFalse("Tampered shield constants must NOT pass verification", tamperedReport.isVerified());
            assertFalse("Tampered shield constants must set constantsPresentAndValid=false", tamperedReport.constantsPresentAndValid);
            assertTrue("Constant anomaly mask must be non-zero", tamperedReport.constantAnomalyMask != 0);
            assertTrue("Live tamper syndrome must latch non-zero value", tamperedReport.liveTamperSyndrome != 0);

            String tamperedLogs = com.github.vortexvpn.tunnel.VortexLogManager.getAllLogsAsText();
            assertTrue("Tampered startup must NOT fail silently — must log status=TAMPER_DETECTED",
                    tamperedLogs.contains("PolymorphicShield init: status=TAMPER_DETECTED"));
            assertTrue("Tampered startup must emit explicit Shield ALERT log",
                    tamperedLogs.contains("ALERT: Polymorphic shield tamper/anomaly detected"));

            // 5. Verify that latched constant tampering poisons the domain key schedule and blocks decryption
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, cleanEnvelope, "");
                fail("Decryption must fail when derived constants tamper latch is active");
            } catch (com.github.vortexvpn.service.sharing.ShareException expected) {
                assertEquals(com.github.vortexvpn.service.sharing.ShareException.Code.INTEGRITY_CHECK_FAILED, expected.getCode());
            }
        } finally {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        }
    }

    @Test
    public void testSuite16_AntiHttpCustomReverseEngineeringHardeningFeistelSpongeAndZeroRodataStrings() throws Exception {
        com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        try {
            // 1. Verify C++ JNI and Pure Java 12-Round White-Box Feistel-ARX-MBA Key Schedule Sponge bit-for-bit equivalence
            byte[] sampleInputKey = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256(
                    "VORTEX-FEISTEL-TEST-INPUT".getBytes(StandardCharsets.UTF_8)
            );
            byte[] sampleContext = "VORTEX-FEISTEL-SALT-CONTEXT-2026".getBytes(StandardCharsets.UTF_8);

            for (int domainTag = 1; domainTag <= 6; domainTag++) {
                byte[] nativeOrAuto = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                        sampleInputKey,
                        sampleContext,
                        domainTag
                );
                byte[] pureJava = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32PureJava(
                        sampleInputKey,
                        sampleContext,
                        domainTag
                );
                assertNotNull(nativeOrAuto);
                assertEquals(32, nativeOrAuto.length);
                assertTrue("Native C++ and JVM register Feistel sponge must be bit-for-bit identical for domainTag=" + domainTag,
                        Arrays.equals(pureJava, nativeOrAuto));
                assertFalse("Feistel sponge output must never equal input key", Arrays.equals(sampleInputKey, nativeOrAuto));
            }

            // 2. Verify strict avalanche (~50% bit flip) on 1-bit input change and domain separation (tag 2 = INNER_STREAM, tag 3 = OUTER_AEAD)
            byte[] flippedInputKey = Arrays.copyOf(sampleInputKey, 32);
            flippedInputKey[15] ^= 0x01;
            byte[] outOrig = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    sampleInputKey,
                    sampleContext,
                    2
            );
            byte[] outFlip = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    flippedInputKey,
                    sampleContext,
                    2
            );
            byte[] outOtherDomain = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    sampleInputKey,
                    sampleContext,
                    3
            );
            assertFalse(Arrays.equals(outOrig, outFlip));
            assertFalse(Arrays.equals(outOrig, outOtherDomain));

            int hammingBits = 0;
            for (int i = 0; i < 32; i++) {
                hammingBits += Integer.bitCount((outOrig[i] ^ outFlip[i]) & 0xFF);
            }
            assertTrue("1-bit input flip must trigger strong Feistel avalanche (expected 64..192 of 256 bits, got " + hammingBits + ")",
                    hammingBits >= 64 && hammingBits <= 192);

            // 3. Verify silent branchless key poisoning under simulated Frida / debugger syndrome
            com.github.vortexvpn.service.sharing.VortexNativeBridge.setSimulatedRuntimeIntegrityStateForTest(4321, 0x01, null);
            byte[] outPoisoned = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32(
                    sampleInputKey,
                    sampleContext,
                    2
            );
            byte[] outPoisonedJava = com.github.vortexvpn.service.sharing.VortexNativeBridge.transformThroughWhiteBoxFeistel32PureJava(
                    sampleInputKey,
                    sampleContext,
                    2
            );
            assertTrue("Poisoned C++ and Java Feistel sponge outputs must still match bit-for-bit",
                    Arrays.equals(outPoisonedJava, outPoisoned));
            assertFalse("Active TracerPid/Frida syndrome must silently poison Feistel sponge output", Arrays.equals(outOrig, outPoisoned));
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();

            // 4. Verify V5 Coupled Non-Linear S-Box + CFB/ARX Inner Cipher defeats Known-Plaintext XOR keystream recovery
            byte[] iv16 = new byte[16];
            for (int i = 0; i < 16; i++) iv16[i] = (byte) (i * 19 + 7);
            byte[] ptA = new byte[64];
            byte[] ptB = new byte[64];
            Arrays.fill(ptA, (byte) 0x41);
            Arrays.fill(ptB, (byte) 0x41);
            ptB[0] ^= 0x01; // Only byte 0 differs by 1 bit; bytes 1..63 are identical!

            byte[] ctA = com.github.vortexvpn.service.sharing.VortexCryptoEngine.applyV5CoupledInnerCipher(ptA, outOrig, iv16, true);
            byte[] ctB = com.github.vortexvpn.service.sharing.VortexCryptoEngine.applyV5CoupledInnerCipher(ptB, outOrig, iv16, true);

            assertTrue(Arrays.equals(ptA, com.github.vortexvpn.service.sharing.VortexCryptoEngine.applyV5CoupledInnerCipher(ctA, outOrig, iv16, false)));
            assertTrue(Arrays.equals(ptB, com.github.vortexvpn.service.sharing.VortexCryptoEngine.applyV5CoupledInnerCipher(ctB, outOrig, iv16, false)));

            int differingTailBytes = 0;
            for (int i = 1; i < 64; i++) {
                // In a linear XOR stream cipher, ctA[i] == ctB[i] for all i >= 1 since ptA[i] == ptB[i].
                // In V5 Coupled CFB/ARX S-Box mode, byte 0's difference cascades non-linearly across subsequent bytes!
                if (ctA[i] != ctB[i]) {
                    differingTailBytes++;
                }
            }
            assertTrue("V5 Coupled Inner Cipher must cascade 1-bit change in byte 0 across subsequent bytes (got " + differingTailBytes + "/63)",
                    differingTailBytes >= 45);

            // 5. Verify compiled libvortex_shield.so contains ZERO plaintext .rodata road-sign strings
            java.io.File hostSo = new java.io.File("src/test/jniLibs/libvortex_shield.so");
            if (!hostSo.exists()) {
                hostSo = new java.io.File("app/src/test/jniLibs/libvortex_shield.so");
            }
            if (hostSo.exists()) {
                byte[] soBytes = org.apache.commons.io.FileUtils.readFileToByteArray(hostSo);
                String soAscii = new String(soBytes, StandardCharsets.ISO_8859_1);
                String[] forbiddenRoadSigns = new String[]{
                        "TracerPid:",
                        "/proc/self/maps",
                        "/proc/self/status",
                        "frida-agent",
                        "frida-gadget",
                        "gum-js-loop",
                        "libxposed",
                        "lsposed",
                        "VTX5-CASCADE-CHACHA20-INNER",
                        "VTX5-CASCADE-AES256-GCM",
                        "VTX5-CASCADE-STEALTH-CLOAK",
                        "VTX5-ENVELOPE-CLOAK-STREAM",
                        "VTX5-ENVELOPE-CLOAK-MAC"
                };
                for (String forbidden : forbiddenRoadSigns) {
                    assertFalse("Compiled libvortex_shield.so must NOT expose plaintext road-sign string '" + forbidden + "' in .rodata",
                            soAscii.contains(forbidden));
                }
            }
        } finally {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        }
    }

    @Test
    public void testSuite17_RedTeamAntiSignatureSpoofingSyscallVerificationAndKeyCommittedTranscript() throws Exception {
        com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedSignatureSpoofSyndromeForTest();
        try {
            // 1. Verify ASN.1 DER X.509 certificate plausibility filter (anti-FakeGApps / dummy byte[] spoof)
            byte[] validDerCert = new byte[512];
            for (int i = 0; i < validDerCert.length; i++) {
                validDerCert[i] = (byte) ((i * 37 + 13) & 0xFF);
            }
            validDerCert[0] = 0x30; // ASN.1 SEQUENCE
            validDerCert[1] = (byte) 0x82; // 2-byte length
            validDerCert[2] = 0x01;
            validDerCert[3] = (byte) 0xFC; // 508 bytes payload (4 + 508 == 512)
            validDerCert[4] = 0x30; // TBSCertificate ASN.1 SEQUENCE
            assertTrue("Valid ASN.1 DER X.509 structure must pass plausibility check",
                    com.github.vortexvpn.service.sharing.ApkSignatureVerifier.isPlausibleX509CertBytes(validDerCert));

            byte[] dummySpoofCert = "FAKE-SPOOFED-SIGNATURE-BYTES-1234567890".getBytes(StandardCharsets.UTF_8);
            assertFalse("Non-ASN.1 dummy signature spoof bytes must be rejected",
                    com.github.vortexvpn.service.sharing.ApkSignatureVerifier.isPlausibleX509CertBytes(dummySpoofCert));

            byte[] lengthMismatchDerCert = Arrays.copyOf(validDerCert, validDerCert.length);
            lengthMismatchDerCert[3] = (byte) 0xAA; // Declared length != actual buffer length
            assertFalse("ASN.1 DER cert with mismatched outer length must be rejected",
                    com.github.vortexvpn.service.sharing.ApkSignatureVerifier.isPlausibleX509CertBytes(lengthMismatchDerCert));

            // 2. Seal a V5 `.vtx` payload, a `v1e` link, and a `LockedProfileVault` record in clean state
            Proxy sampleProxy = createSshFullTunnelProxy("RedTeam-Fortress-2.0.27");
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy policy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            policy.encrypt = true;
            policy.lockConfigReadOnly = true;

            SharePayload samplePayload = SharePayload.fromSingleProxy(sampleProxy, true);
            byte[] vtxBytes = VortexFileCodec.encodeToBytes(null, samplePayload, policy);
            String v1eLink = ShareEngine.exportSmartLink(null, sampleProxy, true, policy).link;
            String vaultRecord = com.github.vortexvpn.service.sharing.LockedProfileVault.sealConfigForAtRestStorage(
                    null,
                    sampleProxy.protocol,
                    sampleProxy.config,
                    0L
            );
            byte[] cleanBindingKey = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.computeDualPathApkBindingKey(null);

            // Verify clean decryption works
            SharePayload previewClean = VortexFileCodec.decodeFromBytes(null, vtxBytes, "");
            assertEquals(1, previewClean.profiles.size());
            SharePayload linkClean = ShareEngine.parseAnyText(null, v1eLink, "");
            assertEquals(1, linkClean.profiles.size());
            byte[] cleanVaultBytes = com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, vaultRecord);
            assertNotNull(cleanVaultBytes);
            assertTrue(cleanVaultBytes.length > 16);

            // 3. Simulate each Xposed/LSPosed signature-spoofing module vector:
            //    0x0100: GET_SIGNING_CERTIFICATES vs GET_SIGNATURES mismatch (XSpoofSignatures / CorePatch)
            //    0x0200: PackageInfo.CREATOR replacement (KillerApplication / NP Manager Signature Killer)
            //    0x0400: ActivityThread.sPackageManager / Context.getPackageManager dynamic Proxy (HookPMS / Key-Forward)
            //    0x0800: Malformed ASN.1 DER certificate injection (FakeGApps)
            //    0x1000: XposedBridge / LSPosed / XSpoofSignatures / KeyForward stack or classloader presence
            int[] spoofVectors = new int[]{0x0100, 0x0200, 0x0400, 0x0800, 0x1000};
            for (int vectorMask : spoofVectors) {
                com.github.vortexvpn.service.sharing.ApkSignatureVerifier.setSimulatedSignatureSpoofSyndromeForTest(vectorMask);
                byte[] poisonedBindingKey = com.github.vortexvpn.service.sharing.ApkSignatureVerifier.computeDualPathApkBindingKey(null);
                assertFalse("Signature spoof syndrome 0x" + Integer.toHexString(vectorMask) + " must silently poison dual-path APK key",
                        Arrays.equals(cleanBindingKey, poisonedBindingKey));

                try {
                    VortexFileCodec.decodeFromBytes(null, vtxBytes, "");
                    fail(".vtx decryption must fail when signature-spoofing syndrome 0x" + Integer.toHexString(vectorMask) + " is active");
                } catch (com.github.vortexvpn.service.sharing.ShareException expected) {
                    assertEquals(com.github.vortexvpn.service.sharing.ShareException.Code.CHECKSUM_MISMATCH, expected.getCode());
                }

                try {
                    ShareEngine.parseAnyText(null, v1eLink, "");
                    fail("v1e link decryption must fail when signature-spoofing syndrome 0x" + Integer.toHexString(vectorMask) + " is active");
                } catch (com.github.vortexvpn.service.sharing.ShareException expected) {
                    assertEquals(com.github.vortexvpn.service.sharing.ShareException.Code.CHECKSUM_MISMATCH, expected.getCode());
                }

                try {
                    com.github.vortexvpn.service.sharing.LockedProfileVault.unsealToWipeableBytes(null, vaultRecord);
                    fail("LockedProfileVault unsealing must fail when signature-spoofing syndrome 0x" + Integer.toHexString(vectorMask) + " is active");
                } catch (LockedProfileVault.ProtectedProfileUnavailable expected) {
                    assertFalse(expected.expired);
                }
            }
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedSignatureSpoofSyndromeForTest();

            // 4. Verify V5 256-Bit Key-Committed Canonical Transcript AAD (`buildCanonicalAadWithKeyCommitment`)
            byte[] pt = "{\"vortex\":\"key-commitment-fortress-v5\"}".getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope envV5 =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encryptV5(
                            null,
                            pt,
                            policy,
                            com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_FILE
                    );
            assertTrue(Arrays.equals(pt, com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(null, envV5, "")));

            // Verify key commitment AAD changes if kInner or kOuter changes by 1 bit
            byte[] k1 = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256("K1".getBytes(StandardCharsets.UTF_8));
            byte[] k2 = com.github.vortexvpn.service.sharing.VortexNativeBridge.rawSha256("K2".getBytes(StandardCharsets.UTF_8));
            byte[] k1Flip = Arrays.copyOf(k1, 32);
            k1Flip[0] ^= 0x01;
            byte[] aad1 = com.github.vortexvpn.service.sharing.VortexCryptoEngine.buildCanonicalAadWithKeyCommitment(
                    envV5, k1, k2, new byte[32], new byte[16], new byte[12]
            );
            byte[] aad2 = com.github.vortexvpn.service.sharing.VortexCryptoEngine.buildCanonicalAadWithKeyCommitment(
                    envV5, k1Flip, k2, new byte[32], new byte[16], new byte[12]
            );
            assertFalse("Key-committed AAD must change when kInner changes by 1 bit", Arrays.equals(aad1, aad2));

            // 5. Verify newly obfuscated native strings (`.apk`, `/data/app/`, `com.github.vortexvpn`, `KillerApplication`, `SignatureKiller`)
            //    do NOT appear in compiled libvortex_shield.so
            java.io.File hostSo = new java.io.File("src/test/jniLibs/libvortex_shield.so");
            if (!hostSo.exists()) {
                hostSo = new java.io.File("app/src/test/jniLibs/libvortex_shield.so");
            }
            if (hostSo.exists()) {
                byte[] soBytes = org.apache.commons.io.FileUtils.readFileToByteArray(hostSo);
                String soAscii = new String(soBytes, StandardCharsets.ISO_8859_1);
                String[] extraForbiddenStrings = new String[]{
                        "/data/app/",
                        "com.github.vortexvpn",
                        "KillerApplication",
                        "SignatureKiller"
                };
                for (String forbidden : extraForbiddenStrings) {
                    assertFalse("Compiled libvortex_shield.so must NOT expose plaintext string '" + forbidden + "'",
                            soAscii.contains(forbidden));
                }
            }
        } finally {
            com.github.vortexvpn.service.sharing.ApkSignatureVerifier.clearSimulatedSignatureSpoofSyndromeForTest();
            com.github.vortexvpn.service.sharing.VortexNativeBridge.clearSimulatedRuntimeIntegrityStateForTest();
        }
    }

    @Test
    public void testSuite18_ExecutiveSecurityAndPerformancePillarsV3() throws Exception {
        android.content.Context ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext();

        // 1. Pillar 1: Anti-Tamper, R8 Full Mode & ProGuard Log Stripping / Native Bridge Rules
        java.io.File gradlePropsFile = new java.io.File("gradle.properties");
        if (!gradlePropsFile.exists()) {
            gradlePropsFile = new java.io.File("../gradle.properties");
        }
        assertTrue("gradle.properties must exist", gradlePropsFile.exists());
        String gradlePropsText = org.apache.commons.io.FileUtils.readFileToString(gradlePropsFile, StandardCharsets.UTF_8);
        assertTrue("gradle.properties must configure R8 mode explicitly",
                gradlePropsText.contains("android.enableR8.fullMode="));

        java.io.File proguardFile = new java.io.File("proguard-rules.pro");
        if (!proguardFile.exists()) {
            proguardFile = new java.io.File("app/proguard-rules.pro");
        }
        assertTrue("app/proguard-rules.pro must exist", proguardFile.exists());
        String proguardText = org.apache.commons.io.FileUtils.readFileToString(proguardFile, StandardCharsets.UTF_8);
        assertTrue("ProGuard rules must strip android.util.Log calls in release",
                proguardText.contains("-assumenosideeffects class android.util.Log"));
        assertTrue("ProGuard rules must protect VortexNativeBridge",
                proguardText.contains("-keep class com.github.vortexvpn.service.sharing.VortexNativeBridge { *; }"));
        assertTrue("ProGuard rules must protect VortexPolymorphicGenerated",
                proguardText.contains("-keep class com.github.vortexvpn.service.sharing.VortexPolymorphicGenerated { *; }"));
        assertTrue("ProGuard rules must protect all app classes & ViewModel/Worker constructors under R8 Full Mode",
                proguardText.contains("-keep class com.github.vortexvpn.** { *; }")
                        && proguardText.contains("androidx.lifecycle.AndroidViewModel"));
        assertFalse("ProGuard rules must NOT disable shrinking (-dontshrink) which triggers R8 LocationManagerCompat NPE on compileSdk 36.1",
                proguardText.contains("-dontshrink"));

        // 2. Pillar 2.1 & 2.2: EncryptedSharedPreferences & 256-bit AES SQLCipher Key Management
        android.content.SharedPreferences securePrefs = com.github.vortexvpn.MyApplication.getSecureSharedPreferences(ctx);
        assertNotNull("EncryptedSharedPreferences instance must be available", securePrefs);
        securePrefs.edit().putString("SELECTED_LABEL", "Vortex-2.0.28-Secure").apply();
        assertEquals("Vortex-2.0.28-Secure", securePrefs.getString("SELECTED_LABEL", ""));

        byte[] dbKey1 = com.github.vortexvpn.database.VortexSecurityStorage.getOrCreateDatabasePassphrase(ctx);
        byte[] dbKey2 = com.github.vortexvpn.database.VortexSecurityStorage.getOrCreateDatabasePassphrase(ctx);
        assertNotNull(dbKey1);
        assertEquals("SQLCipher passphrase must be 256-bit (32 bytes)", 32, dbKey1.length);
        assertTrue("SQLCipher passphrase must be deterministically persisted across launches",
                Arrays.equals(dbKey1, dbKey2));

        // 3. Pillar 2.3: ZeroStringFieldSanitizer Direct Buffer Zeroization without Restricted String.value Reflection
        java.io.File sanitizerSrc = new java.io.File("src/main/java/com/github/vortexvpn/service/sharing/ZeroStringFieldSanitizer.java");
        if (!sanitizerSrc.exists()) {
            sanitizerSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/service/sharing/ZeroStringFieldSanitizer.java");
        }
        assertTrue(sanitizerSrc.exists());
        String sanitizerCode = org.apache.commons.io.FileUtils.readFileToString(sanitizerSrc, StandardCharsets.UTF_8);
        assertFalse("ZeroStringFieldSanitizer must NOT use restricted String.class.getDeclaredField(\"value\") reflection",
                sanitizerCode.contains("getDeclaredField(\"value\")"));

        assertEquals(32, com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.wipeByteBuffer(dbKey1));
        for (byte b : dbKey1) {
            assertEquals("wipeByteBuffer must zeroize every byte via Arrays.fill", (byte) 0, b);
        }
        com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.wipeByteBuffer(dbKey2);

        char[] sensitiveChars = "SecretPasswordCharBuffer2026".toCharArray();
        assertEquals(sensitiveChars.length, com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.wipeCharBuffer(sensitiveChars));
        for (char c : sensitiveChars) {
            assertEquals("wipeCharBuffer must zeroize every char to '\\0'", '\0', c);
        }

        // 4. Pillar 3.1: Off-Main-Thread Room Database Execution & Startup Anti-Deadlock / Anti-Recursion Guards
        java.io.File myAppSrc = new java.io.File("src/main/java/com/github/vortexvpn/MyApplication.java");
        if (!myAppSrc.exists()) {
            myAppSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/MyApplication.java");
        }
        assertTrue(myAppSrc.exists());
        String myAppCode = org.apache.commons.io.FileUtils.readFileToString(myAppSrc, StandardCharsets.UTF_8);
        assertFalse("MyApplication.java must NOT enable .allowMainThreadQueries()",
                myAppCode.contains(".allowMainThreadQueries()"));
        assertFalse("MyApplication.java must NOT override getSharedPreferences(String, int) which causes recursive StackOverflowError with EncryptedSharedPreferences",
                myAppCode.contains("public SharedPreferences getSharedPreferences(String name"));

        java.io.File appDbSrc = new java.io.File("src/main/java/com/github/vortexvpn/database/AppDatabase.java");
        if (!appDbSrc.exists()) {
            appDbSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/database/AppDatabase.java");
        }
        assertTrue(appDbSrc.exists());
        String appDbCode = org.apache.commons.io.FileUtils.readFileToString(appDbSrc, StandardCharsets.UTF_8);
        assertTrue("AppDatabase.java must use newCachedThreadPool to prevent thread-pool starvation deadlock on startup",
                appDbCode.contains("Executors.newCachedThreadPool"));
        assertFalse("AppDatabase.java must NOT share DB_IO_EXECUTOR with Room's internal transaction executor",
                appDbCode.contains(".setTransactionExecutor(DB_IO_EXECUTOR)"));

        com.github.vortexvpn.database.AppDatabase db = com.github.vortexvpn.database.AppDatabase.getInstance();
        if (db == null) {
            db = com.github.vortexvpn.database.AppDatabase.buildEncryptedDatabase(ctx, com.github.vortexvpn.MyApplication.DB_NAME);
        }
        assertNotNull(db);
        Proxy p3 = createSshFullTunnelProxy("Vortex-2.0.28-OffMainThread");
        db.proxyDao().add(p3);
        Proxy fetched = db.proxyDao().find("Vortex-2.0.28-OffMainThread", "none");
        assertNotNull("Off-main-thread ProxyDao wrapper must persist and retrieve proxy cleanly", fetched);
        assertEquals("ssh", fetched.protocol);
        db.proxyDao().delete("Vortex-2.0.28-OffMainThread", "none");

        // 5. Pillar 3.2 & 3.3: Dynamic Go Socket Buffer Sizing & Modern Activity Result API
        java.io.File goSrc = new java.io.File("../native/core/vortexcore.go");
        if (!goSrc.exists()) {
            goSrc = new java.io.File("native/core/vortexcore.go");
        }
        assertTrue(goSrc.exists());
        String goCode = org.apache.commons.io.FileUtils.readFileToString(goSrc, StandardCharsets.UTF_8);
        assertTrue("vortexcore.go must implement computeDynamicSocketBufferBytes",
                goCode.contains("func computeDynamicSocketBufferBytes"));
        assertTrue("vortexcore.go must inspect system RAM via detectSystemRamStatsMB",
                goCode.contains("func detectSystemRamStatsMB"));

        java.io.File vpnSvcSrc = new java.io.File("src/main/java/com/github/vortexvpn/service/VortexVpnService.java");
        if (!vpnSvcSrc.exists()) {
            vpnSvcSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/service/VortexVpnService.java");
        }
        assertTrue(vpnSvcSrc.exists());
        String vpnSvcCode = org.apache.commons.io.FileUtils.readFileToString(vpnSvcSrc, StandardCharsets.UTF_8);
        assertTrue("VortexVpnService.java must pass VORTEX_NETWORK_TYPE to native UDP socket tuning",
                vpnSvcCode.contains("VORTEX_NETWORK_TYPE"));
        assertTrue("VortexVpnService.java must isolate active profile reloads via markConfigStaleIfProfileActive and onProfileRenamedInPlace",
                vpnSvcCode.contains("markConfigStaleIfProfileActive") && vpnSvcCode.contains("onProfileRenamedInPlace"));

        securePrefs.edit().putString("SELECTED_LABEL", "Active-Connected-Profile").putString("SELECTED_SUBSCRIPTION", "none").apply();
        assertTrue("Selected profile must be recognized as used in active session",
                com.github.vortexvpn.service.VortexVpnService.isProfileUsedInActiveSession(ctx, "Active-Connected-Profile", "none"));
        assertFalse("Unrelated profile must NOT be recognized as used in active session",
                com.github.vortexvpn.service.VortexVpnService.isProfileUsedInActiveSession(ctx, "Unrelated-Edited-Profile", "none"));

        java.io.File proxiesFragSrc = new java.io.File("src/main/java/com/github/vortexvpn/ui/home/ProxiesFragment2.kt");
        if (!proxiesFragSrc.exists()) {
            proxiesFragSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/ui/home/ProxiesFragment2.kt");
        }
        assertTrue(proxiesFragSrc.exists());
        String proxiesFragCode = org.apache.commons.io.FileUtils.readFileToString(proxiesFragSrc, StandardCharsets.UTF_8);
        assertTrue("ProxiesFragment2.kt must prompt with switch_profile_confirm_title when switching profiles while connected",
                proxiesFragCode.contains("R.string.switch_profile_confirm_title")
                        && proxiesFragCode.contains("R.string.yes_action")
                        && proxiesFragCode.contains("R.string.no_action"));

        java.io.File homeFragSrc = new java.io.File("src/main/java/com/github/vortexvpn/ui/home/HomeFragment.kt");
        if (!homeFragSrc.exists()) {
            homeFragSrc = new java.io.File("app/src/main/java/com/github/vortexvpn/ui/home/HomeFragment.kt");
        }
        assertTrue(homeFragSrc.exists());
        String homeFragCode = org.apache.commons.io.FileUtils.readFileToString(homeFragSrc, StandardCharsets.UTF_8);
        assertTrue("HomeFragment.kt must use registerForActivityResult(ActivityResultContracts.StartActivityForResult())",
                homeFragCode.contains("registerForActivityResult") && homeFragCode.contains("ActivityResultContracts.StartActivityForResult()"));
        assertFalse("HomeFragment.kt must NOT call deprecated startActivityForResult(",
                homeFragCode.contains("startActivityForResult("));
    }

    @Test
    public void testSuite19_MultiSourceTrustedTimeConsensusEpochMigrationAndVtxPolicy() throws Exception {
        android.content.Context ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext();
        com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(ctx);
        try {
            long buildFloor = com.github.vortexvpn.service.sharing.VortexNativeBridge.getCompiledBuildTimestampMillis();
            final long trustedBase = Math.max(buildFloor + 3_600_000L, System.currentTimeMillis());

            // 1. Multi-source clean consensus ignores rogue +30-day outlier and anchors monotonic clock
            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.ConsensusResult directConsensus =
                    com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.selectConsensus(
                            Arrays.asList(
                                    trustedBase - 400L,
                                    trustedBase + 150L,
                                    trustedBase + 50L,
                                    trustedBase + 350L,
                                    trustedBase + 30L * 24L * 3600L * 1000L
                            ),
                            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.CONSENSUS_TOLERANCE_MS
                    );
            assertTrue(directConsensus.hasMultiSourceConsensus());
            assertEquals(4, directConsensus.agreedSources);
            assertTrue(Math.abs(directConsensus.consensusUtcMs - trustedBase) < 1_000L);

            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.setTimeSourceFetcherForTest(source -> {
                switch (source.id) {
                    case "google":
                        return trustedBase + 400L;
                    case "cloudflare":
                        return trustedBase - 300L;
                    case "apple":
                        return trustedBase + 150L;
                    case "wikipedia":
                        return trustedBase + 50L;
                    case "microsoft":
                        return trustedBase + 30L * 24L * 3600L * 1000L; // outlier
                    default:
                        return 0L;
                }
            });
            assertTrue("Multi-source consensus sync must succeed with clean sources",
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.syncTrustedTimeBlocking(ctx, true));
            long syncedNow = com.github.vortexvpn.service.sharing.SecureTimeKeeper.getTrustedCurrentTimeMillis(ctx);
            assertTrue("Trusted time must match clean consensus median within tolerance",
                    Math.abs(syncedNow - trustedBase) < 5_000L);

            // 2. Cross-epoch / APK upgrade migration does NOT poison HWM or falsely expire fresh timed QR links
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(ctx);
            android.content.SharedPreferences timePrefs =
                    ctx.getSharedPreferences("vortex_shield_v4_time_guard", android.content.Context.MODE_PRIVATE);
            timePrefs.edit()
                    .putString("hwm_epoch_v5", "legacy-epoch-v4")
                    .putLong("hwm_max_ms", trustedBase - 60_000L)
                    .putString("hwm_hmac_v4", "OLD-KEY-HMAC-SIGNATURE")
                    .commit();

            Proxy sampleProxy = createSshFullTunnelProxy("Timed-Share-V28");
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy qrPolicy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            qrPolicy.encrypt = true;
            qrPolicy.lockConfigReadOnly = true;
            qrPolicy.expiresAtMillis = trustedBase + 24L * 3600L * 1000L;

            String timedV1e = ShareEngine.exportSmartLink(ctx, sampleProxy, true, qrPolicy).link;
            long afterMigrationNow = com.github.vortexvpn.service.sharing.SecureTimeKeeper.getTrustedCurrentTimeMillis(ctx);
            assertTrue("Migrated trusted clock must never poison to Long.MAX_VALUE/4",
                    afterMigrationNow < (Long.MAX_VALUE / 8L));
            SharePayload parsedLink = ShareEngine.parseAnyText(ctx, timedV1e, "");
            assertEquals(1, parsedLink.profiles.size());
            assertTrue(parsedLink.lockedReadOnly);
            assertEquals(qrPolicy.expiresAtMillis, parsedLink.expiresAtMillis);

            // 2b. Lagging phone wall clock offline WITH valid sealed HWM in current Epoch must still import valid link,
            // while expired link and pm-clear rollback must still be rejected.
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.setSimulatedWallClockAndRestartForTest(
                    buildFloor - 2L * 3600L * 1000L);
            SharePayload laggingClockValidParse = ShareEngine.parseAnyText(ctx, timedV1e, "");
            assertEquals("Valid sealed HWM must allow unexpired link despite lagging phone clock",
                    1, laggingClockValidParse.profiles.size());
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy expiredWithLagPol =
                        new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
                expiredWithLagPol.encrypt = true;
                expiredWithLagPol.lockConfigReadOnly = true;
                expiredWithLagPol.expiresAtMillis = afterMigrationNow - 60_000L;
                String expiredWithLagLink = ShareEngine.exportSmartLink(ctx, sampleProxy, true, expiredWithLagPol).link;
                ShareEngine.parseAnyText(ctx, expiredWithLagLink, "");
                fail("Expired profile must still be rejected when phone wall clock lags behind verified HWM");
            } catch (ShareException expectedLagExpired) {
                assertEquals(ShareException.Code.PROFILE_EXPIRED, expectedLagExpired.getCode());
            }
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.setSimulatedWallClockAndRestartForTest(-1L);

            // 3. Same-epoch tamper rejects timed profiles offline, yet recovers cleanly via multi-source consensus
            String activeEpoch = timePrefs.getString("hwm_epoch_v5", "");
            assertFalse(activeEpoch.isEmpty());
            timePrefs.edit()
                    .putLong("hwm_max_ms", afterMigrationNow - 1_500L)
                    .putString("hwm_hmac_v4", "TAMPERED-OFFLINE-HMAC")
                    .commit();
            long offlineAfterTamper = com.github.vortexvpn.service.sharing.SecureTimeKeeper.getTrustedCurrentTimeMillis(ctx);
            assertTrue("Offline tamper must never poison timestamp to Long.MAX_VALUE/4",
                    offlineAfterTamper < (Long.MAX_VALUE / 8L));
            assertTrue("Offline tampered HWM must reject timed profile",
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.isExpired(
                            ctx, qrPolicy.expiresAtMillis, trustedBase));

            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.setDirectConsensusForTest(trustedBase, 4);
            assertFalse("Verified external consensus must allow valid unexpired profile",
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.isExpired(
                            ctx, qrPolicy.expiresAtMillis, trustedBase));
            SharePayload recoveredParse = ShareEngine.parseAnyText(ctx, timedV1e, "");
            assertEquals(1, recoveredParse.profiles.size());

            // Genuinely expired profile must still be rejected even with phone clock rolled back
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.simulateClearDataAndWallClockRollbackForTest(
                    ctx, buildFloor - 30L * 24L * 3600L * 1000L);
            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.setDirectConsensusForTest(trustedBase, 4);
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy expiredPolicy =
                        new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
                expiredPolicy.encrypt = true;
                expiredPolicy.lockConfigReadOnly = true;
                expiredPolicy.expiresAtMillis = trustedBase - 60_000L;
                String expiredLink = ShareEngine.exportSmartLink(ctx, sampleProxy, true, expiredPolicy).link;
                ShareEngine.parseAnyText(ctx, expiredLink, "");
                fail("Expired profile must still be rejected under external consensus");
            } catch (ShareException expected) {
                assertEquals(ShareException.Code.PROFILE_EXPIRED, expected.getCode());
            }

            // Clearing data + rolling phone clock back offline (without consensus) must reject even after init call
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.simulateClearDataAndWallClockRollbackForTest(
                    ctx, buildFloor - 2L * 3600L * 1000L);
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.getTrustedCurrentTimeMillis(ctx);
            try {
                ShareEngine.parseAnyText(ctx, timedV1e, "");
                fail("Cleared data + rolled back wall clock without consensus must reject timed profile");
            } catch (ShareException expectedClearRollback) {
                assertEquals(ShareException.Code.PROFILE_EXPIRED, expectedClearRollback.getCode());
            }
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.setSimulatedWallClockAndRestartForTest(-1L);

            // 4. Pre-AEAD unauthenticated createdAtMillis cannot ratchet floor when ciphertext fails verification
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(ctx);
            com.github.vortexvpn.service.sharing.TrustedNetworkTimeSync.setDirectConsensusForTest(trustedBase, 4);
            long floorBeforeSpoof = com.github.vortexvpn.service.sharing.SecureTimeKeeper.getMinimumTrustedFloorMillis(ctx);
            byte[] pt = "{\"vortex\":\"aead-floor-check\"}".getBytes(StandardCharsets.UTF_8);
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy v5Pol =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            v5Pol.encrypt = true;
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.EncryptedEnvelope spoofEnv =
                    com.github.vortexvpn.service.sharing.VortexCryptoEngine.encryptV5(
                            ctx, pt, v5Pol, com.github.vortexvpn.service.sharing.VortexCryptoEngine.CONTEXT_CONFIG);
            spoofEnv.createdAtMillis = trustedBase + 90L * 24L * 3600L * 1000L; // forged +90 days
            byte[] corruptCt = android.util.Base64.decode(
                    spoofEnv.ciphertextB64, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP);
            corruptCt[0] ^= 0x55;
            spoofEnv.ciphertextB64 = android.util.Base64.encodeToString(
                    corruptCt, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
            try {
                com.github.vortexvpn.service.sharing.VortexCryptoEngine.decrypt(ctx, spoofEnv, "");
                fail("Corrupted envelope must fail AEAD check");
            } catch (ShareException expected) {
                assertEquals(ShareException.Code.CHECKSUM_MISMATCH, expected.getCode());
            }
            assertEquals("Failed unauthenticated AEAD must not advance trusted floor",
                    floorBeforeSpoof,
                    com.github.vortexvpn.service.sharing.SecureTimeKeeper.getMinimumTrustedFloorMillis(ctx));

            // 5. Timed .vtx export/import round-trip + presetDurationMillis resolution + Activity handler wiring
            com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy vtxPolicy =
                    new com.github.vortexvpn.service.sharing.VortexCryptoEngine.SecurityPolicy();
            vtxPolicy.encrypt = true;
            vtxPolicy.lockConfigReadOnly = true;
            vtxPolicy.presetDurationMillis = 24L * 3600L * 1000L;

            byte[] vtxBytes = ShareEngine.exportVtxBytes(
                    ctx, Collections.singletonList(sampleProxy), true, vtxPolicy);
            SharePayload vtxDecoded = VortexFileCodec.decodeFromBytes(ctx, vtxBytes, "");
            assertEquals(1, vtxDecoded.profiles.size());
            assertTrue(".vtx locked flag must be preserved", vtxDecoded.lockedReadOnly);
            assertTrue(".vtx expiration timestamp must be resolved against trusted time",
                    vtxDecoded.expiresAtMillis >= trustedBase + 23L * 3600L * 1000L);

            String[] activityFiles = new String[]{
                    "src/main/java/com/github/vortexvpn/ui/proxy/ProxyActivity.java",
                    "src/main/java/com/github/vortexvpn/ui/proxy/SshActivity.java",
                    "src/main/java/com/github/vortexvpn/ui/proxy/OpenVpnActivity.java"
            };
            for (String relPath : activityFiles) {
                java.io.File src = new java.io.File(relPath);
                if (!src.exists()) {
                    src = new java.io.File("app/" + relPath);
                }
                assertTrue("Expected file must exist: " + relPath, src.exists());
                String code = org.apache.commons.io.FileUtils.readFileToString(src, StandardCharsets.UTF_8);
                assertTrue(relPath + " must implement onRequestExportVtxWithPolicy",
                        code.contains("onRequestExportVtxWithPolicy"));
                assertTrue(relPath + " must pass pendingSharePolicy to the encrypted file writer",
                        code.contains("pendingSharePolicy") && code.contains("writeProtectedVtx"));
            }
        } finally {
            com.github.vortexvpn.service.sharing.SecureTimeKeeper.resetForTest(ctx);
        }
    }
}


