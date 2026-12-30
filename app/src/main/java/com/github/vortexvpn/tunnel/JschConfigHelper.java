package com.github.vortexvpn.tunnel;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.security.Security;
import java.util.Properties;

/**
 * Configures JSch with BouncyCastle cryptographic implementations so modern SSH algorithms
 * (ssh-ed25519, curve25519-sha256, chacha20-poly1305@openssh.com) as well as legacy Dropbear/OpenSSH
 * algorithms (ssh-rsa, diffie-hellman-group14-sha1, diffie-hellman-group1-sha1) work reliably on all Android versions.
 */
public final class JschConfigHelper {

    private static volatile boolean initialized = false;

    private JschConfigHelper() {
    }

    public static synchronized void ensureInitialized() {
        if (initialized) {
            return;
        }
        try {
            Provider existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
            if (existing == null || !existing.getClass().getName().equals(BouncyCastleProvider.class.getName())) {
                Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
                Security.addProvider(new BouncyCastleProvider());
            }
        } catch (Throwable ignored) {
        }

        // Bind Ed25519 / Ed448 / Curve25519 / ChaCha20 directly to JSch's BouncyCastle lightweight crypto classes
        // so JSch never strips ssh-ed25519 or curve25519-sha256 on Android's Conscrypt/AndroidOpenSSL JCA.
        JSch.setConfig("ssh-ed25519", "com.jcraft.jsch.bc.SignatureEd25519");
        JSch.setConfig("ssh-ed448", "com.jcraft.jsch.bc.SignatureEd448");
        JSch.setConfig("keypairgen.eddsa", "com.jcraft.jsch.bc.KeyPairGenEdDSA");
        JSch.setConfig("xdh", "com.jcraft.jsch.bc.XDH");
        JSch.setConfig("chacha20-poly1305@openssh.com", "com.jcraft.jsch.bc.ChaCha20Poly1305");
        JSch.setConfig("sntrup761", "com.jcraft.jsch.bc.SNTRUP761");

        initialized = true;
    }

    public static void configureSession(Session session, final String password) {
        ensureInitialized();

        final String safePass = password != null ? password : "";
        session.setPassword(safePass);

        Properties config = new Properties();
        config.put("StrictHostKeyChecking", "yes");
        config.put("PreferredAuthentications", "password,publickey,keyboard-interactive");
        // A profile has one password. JSch otherwise asks UserInfo for the same
        // password again immediately. Recovery belongs to the paced session retry.
        config.put("MaxAuthTries", "1");
        config.put("Compression", "none");

        // Ensure BouncyCastle backed Ed25519 & XDH implementations on session config
        config.put("ssh-ed25519", "com.jcraft.jsch.bc.SignatureEd25519");
        config.put("ssh-ed448", "com.jcraft.jsch.bc.SignatureEd448");
        config.put("keypairgen.eddsa", "com.jcraft.jsch.bc.KeyPairGenEdDSA");
        config.put("xdh", "com.jcraft.jsch.bc.XDH");
        config.put("chacha20-poly1305@openssh.com", "com.jcraft.jsch.bc.ChaCha20Poly1305");

        // Support both modern (ssh-ed25519, ecdsa, rsa-sha2) and legacy (ssh-rsa, ssh-dss) host keys
        String hostKeyAlgs = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-dss";
        config.put("server_host_key", hostKeyAlgs);
        config.put("PubkeyAcceptedAlgorithms", hostKeyAlgs);

        // Prioritize modern Curve25519 KEX and AEAD ciphers (chacha20-poly1305 & aes128-gcm) for fastest handshake & ARM64 throughput
        String kexAlgs = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1";
        String fastCiphers = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr,aes192-ctr,aes256-cbc,aes128-cbc,3des-ctr,3des-cbc";
        String fastMacs = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1-etm@openssh.com,hmac-sha1";
        config.put("kex", kexAlgs);
        config.put("cipher.s2c", fastCiphers);
        config.put("cipher.c2s", fastCiphers);
        config.put("mac.s2c", fastMacs);
        config.put("mac.c2s", fastMacs);
        config.put("CheckKexes", "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256");
        config.put("CheckSignatures", "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256");
        config.put("CheckCiphers", fastCiphers);

        session.setConfig(config);

        session.setUserInfo(new InteractivePasswordUserInfo(safePass));
    }

    static CharSequence authenticatedNotice(Session session) {
        if (session == null || !session.isConnected()
                || !(session.getUserInfo() instanceof InteractivePasswordUserInfo info)) return "";
        return info.notice;
    }

    private static final class InteractivePasswordUserInfo implements UserInfo, UIKeyboardInteractive {
        private final String password;
        private volatile CharSequence notice = "";

        InteractivePasswordUserInfo(String password) {
            this.password = password;
        }

        @Override
        public String getPassphrase() {
            return null;
        }

        @Override
        public String getPassword() {
            return password;
        }

        @Override
        public boolean promptPassword(String message) {
            return true;
        }

        @Override
        public boolean promptPassphrase(String message) {
            return true;
        }

        @Override
        public boolean promptYesNo(String message) {
            return false;
        }

        @Override
        public void showMessage(String message) {
            // Pool members also receive banners. Only the authenticated primary
            // session may publish a message, after the tunnel has been verified.
            if (notice.length() == 0) notice = TunnelNotice.serverMessage(message, password);
        }

        @Override
        public String[] promptKeyboardInteractive(String destination, String name, String instruction, String[] prompt, boolean[] echo) {
            if (prompt == null) {
                return null;
            }
            String[] responses = new String[prompt.length];
            for (int i = 0; i < prompt.length; i++) {
                responses[i] = password;
            }
            return responses;
        }
    }
}
