package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import android.os.Build;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.x509.X509V3CertificateGenerator;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Date;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;

/** Local-only check of the actual Android socket provider and relay. */
@RunWith(AndroidJUnit4.class)
public class PayloadListenerTest {
    @Test public void keepaliveLeavesConnectedSocketUsableWithoutInjectingBytes() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
             Socket peer = listener.accept()) {
            client.setSoTimeout(3000);
            peer.setSoTimeout(3000);
            for (int i = 0; i < 10; i++) {
                LocalTunnelEngine.configureTcpKeepAlive(client);
                assertTrue(client.getKeepAlive());
                assertTrue(client.getTcpNoDelay());
                client.getOutputStream().write(171 + i);
                assertEquals(171 + i, peer.getInputStream().read());
                peer.getOutputStream().write(42 + i);
                assertEquals(42 + i, client.getInputStream().read());
            }
            client.shutdownOutput();
            assertEquals(-1, peer.getInputStream().read());
        }
    }

    @Test public void stagedConflictOverPlainTcp() throws Exception {
        exercise(false, "409 Conflict");
    }

    @Test public void stagedConflictInsideVerifiedListenerTls() throws Exception {
        exercise(true, "409 Conflict");
    }

    @Test public void independentResourcesOverPlainTcp() throws Exception {
        exercise(false, "403 Forbidden");
    }

    @Test public void independentResourcesInsideVerifiedListenerTls() throws Exception {
        exercise(true, "403 Forbidden");
    }

    @Test public void framedPageOverPlainTcp() throws Exception {
        exercise(false, "403 Forbidden", true);
    }

    @Test public void framedPageInsideVerifiedListenerTls() throws Exception {
        exercise(true, "403 Forbidden", true);
    }

    @Test public void distinctAuthorityOverPlainTcp() throws Exception {
        distinctAuthority(false);
    }

    @Test public void distinctAuthorityInsideVerifiedListenerTls() throws Exception {
        distinctAuthority(true);
    }

    private static void distinctAuthority(boolean tls) throws Exception {
        exercise(tls, "403 Forbidden", true, true);
        exercise(tls, "301 Moved Permanently\r\nLocation: /unused", false, true);
        exercise(tls, "400 Bad Request", false, true);
    }

    private static void exercise(boolean tls, String status) throws Exception {
        exercise(tls, status, false);
    }

    private static void exercise(boolean tls, String status, boolean page) throws Exception {
        exercise(tls, status, page, false);
    }

    private static void exercise(boolean tls, String status, boolean page, boolean distinct) throws Exception {
        assertEquals(35, Build.VERSION.SDK_INT);
        InetAddress local = InetAddress.getByName("127.0.0.1");
        SSLContext context = tls ? loopbackContext() : null;
        try (ServerSocket server = tls
                ? context.getServerSocketFactory().createServerSocket(0, 2, local)
                : new ServerSocket(0, 2, local)) {
            server.setSoTimeout(10000);
            VortexTunnelSettings vt = new VortexTunnelSettings();
            vt.usePayload = vt.useProxy = true;
            vt.remoteProxy = "127.0.0.1:" + server.getLocalPort();
            vt.sni = "outer.test";
            vt.useTls = tls;
            vt.allowInsecure = false;
            vt.customPayload = "GET /first HTTP/1.1[crlf]Host: " + (distinct ? "info.test" : "[sni]") + "[crlf*2]"
                    + "GET /second HTTP/1.1[crlf]Host: [host][crlf*2]";
            var path = V2RayPayload.create("inner.test", 8443, vt, vt.sni, false, 0, null);
            var engine = new LocalTunnelEngine(null, vt, path.host, path.port, "grpc", "inner.test", "/", path);
            if (tls) engine.setCustomSslSocketFactory(context.getSocketFactory(), false);
            try (Socket client = new Socket(local, engine.start()); Socket peer = server.accept()) {
                client.setSoTimeout(10000);
                peer.setSoTimeout(10000);
                if (tls) {
                    SSLSocket wrapped = (SSLSocket) peer;
                    SSLParameters params = wrapped.getSSLParameters();
                    params.setApplicationProtocols(new String[]{"h2", "http/1.1"});
                    wrapped.setSSLParameters(params);
                    wrapped.startHandshake();
                    assertEquals("http/1.1", wrapped.getApplicationProtocol());
                }
                client.getOutputStream().write(0x16);
                assertEquals("GET /first HTTP/1.1\r\nHost: " + (distinct ? "info.test" : "outer.test") + "\r\n\r\n",
                        LocalTunnelEngine.readSingleHttpHeader(peer.getInputStream()));
                String body = page ? "<html><body>403 Forbidden</body></html>" : "one";
                String type = page ? "Content-Type: text/html; charset=UTF-8\r\n" : "";
                peer.getOutputStream().write(("HTTP/1.1 " + status + "\r\n" + type
                        + "Content-Length: " + body.length() + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                peer.getOutputStream().write(body.getBytes(StandardCharsets.US_ASCII));
                assertEquals("GET /second HTTP/1.1\r\nHost: inner.test\r\n\r\n",
                        LocalTunnelEngine.readSingleHttpHeader(peer.getInputStream()));
                String handoff = status.startsWith("301 ") ? "HTTP/1.1 200 Connection established\r\n\r\n"
                        : "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                peer.getOutputStream().write((handoff + "N").getBytes(StandardCharsets.US_ASCII));
                assertEquals(0x16, peer.getInputStream().read());
                assertEquals('N', client.getInputStream().read());
                assertTrue(engine.hasPayloadHandoff());
                assertFalse(engine.isTunnelVerified());
                assertFalse(engine.isKeyExchangeVerified());
            } finally {
                engine.stop();
            }
        }
    }

    // Test identity exists only in memory. The relay checks the DNS name
    // against this test root. No app trust settings or device stores change.
    private static SSLContext loopbackContext() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair = generator.generateKeyPair();
        var cert = new X509V3CertificateGenerator();
        X500Principal name = new X500Principal("CN=outer.test");
        cert.setSubjectDN(name);
        cert.setIssuerDN(name);
        cert.setSerialNumber(BigInteger.ONE);
        long now = System.currentTimeMillis();
        cert.setNotBefore(new Date(now - 60000));
        cert.setNotAfter(new Date(now + 3600000));
        cert.setPublicKey(pair.getPublic());
        cert.setSignatureAlgorithm("SHA256withRSA");
        cert.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "outer.test")));
        var identity = cert.generate(pair.getPrivate());
        var keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        char[] empty = new char[0];
        keys.setKeyEntry("server", pair.getPrivate(), empty, new Certificate[]{identity});
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, empty);
        var roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null, null);
        roots.setCertificateEntry("issuer", identity);
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(roots);
        var context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), trust.getTrustManagers(), null);
        return context;
    }
}
