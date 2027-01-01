package com.github.vortexvpn;

import com.github.vortexvpn.tunnel.LocalTunnelEngine;

import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

final class LoopbackTls {
    private LoopbackTls() {}

    // Trust the ephemeral loopback certificate only in this test relay.
    static void trust(LocalTunnelEngine relay, byte[] publicCert) throws Exception {
        relay.setCustomSslSocketFactory(factory(publicCert), false);
    }

    static SSLSocketFactory factory(byte[] publicCert) throws Exception {
        KeyStore roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null, null);
        roots.setCertificateEntry("test", CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(publicCert)));
        TrustManagerFactory managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(roots);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, managers.getTrustManagers(), null);
        return context.getSocketFactory();
    }
}
