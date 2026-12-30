package com.github.vortexvpn.service;

import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/** Recovery is owned by the service, never by each SOCKS stream or proof target. */
final class ReconnectPolicy {
    static final int MAX_AUTH_RETRIES = 15;

    // Keep only the last proven SSH route, in process memory. A new Service can
    // recover a recently stopped connection without retaining the configuration.
    static final class History {
        private final byte[] nonce = new byte[32];
        // A retiring service must not re-authorize a route selected before
        // its replacement took ownership. Both fields are guarded by history.
        private long selection;
        private Proof last;

        History() {
            new SecureRandom().nextBytes(nonce);
        }

        private record Proof(byte[] profile, String hostKey, int retries, long notBefore) {}

        private byte[] identify(long id, String config) {
            if (config == null || config.isEmpty()) return null;
            byte[] encoded = config.getBytes(StandardCharsets.UTF_8);
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                digest.update(nonce);
                digest.update(Long.toString(id).getBytes(StandardCharsets.US_ASCII));
                digest.update((byte) 0);
                return digest.digest(encoded);
            } catch (NoSuchAlgorithmException unavailable) {
                return null; // No proof, no automatic authentication retry.
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    private final History history;
    private byte[] selected;
    private long routeId;
    private long selection = -1;
    private int authRetries;
    private volatile long notBefore;

    ReconnectPolicy(History history) {
        this.history = history;
    }

    /** Called on the state worker after resolving groups. Only SSH needs an identity proof. */
    boolean selectRoute(long id, String sshConfig) {
        boolean switched = selection != -1 && routeId != id;
        if (switched) notBefore = 0;
        routeId = id;
        selected = history.identify(id, sshConfig);
        synchronized (history) {
            selection = ++history.selection;
            if (recoveryKey() == null) {
                history.last = null;
                authRetries = 0;
            } else {
                // A fresh Android Service does not mean a fresh login budget.
                authRetries = history.last.retries;
                notBefore = Math.max(notBefore, history.last.notBefore);
            }
        }
        return switched;
    }

    // Pin the very first recovery handshake, including transport-only drops.
    // Waiting for an authentication refusal would disclose credentials first.
    String recoveryKey() {
        synchronized (history) {
            History.Proof proof = history.last;
            return selection == history.selection && selected != null && proof != null
                    && MessageDigest.isEqual(selected, proof.profile) ? proof.hostKey : null;
        }
    }

    void verified(String checkedSshKey) {
        authRetries = 0;
        notBefore = 0;
        synchronized (history) {
            if (selection != history.selection) return;
            history.last = selected == null || checkedSshKey == null ? null
                    : new History.Proof(selected, checkedSshKey, 0, 0);
        }
    }

    private void revoke() {
        synchronized (history) {
            if (selection == history.selection) history.last = null;
        }
    }

    int authRetries() { return authRetries; }

    long remaining(long now) {
        return Math.max(0, notBefore - now);
    }

    // A generic JSch refusal can mean a previous login is still active. Do
    // not replay new credentials, accept another host, or override a pin. In
    // OpenVPN, TEMP is handled by the native session; AUTH_FAILED is final.
    boolean retry(ErrorCode reason, String checkedSshKey, long retryAfter, long now) {
        if (reason == ErrorCode.SSH_AUTH_REJECTED) {
            if (checkedSshKey == null || !checkedSshKey.equals(recoveryKey())
                    || authRetries >= MAX_AUTH_RETRIES) {
                revoke();
                return false;
            }
            long cooldown = Math.min(60_000L, 5_000L << Math.min(authRetries++, 4));
            retryAfter = Math.max(retryAfter, cooldown);
        } else if (!reason.isRetryable()) {
            revoke();
            return false;
        } else if (reason == ErrorCode.RATE_LIMITED && retryAfter <= 0) {
            retryAfter = 5_000L;
        }
        if (retryAfter > 0) {
            notBefore = Math.max(notBefore, now + retryAfter);
            synchronized (history) {
                String key = recoveryKey();
                if (key != null) {
                    history.last = new History.Proof(selected, key, authRetries, notBefore);
                }
            }
        }
        return true;
    }
}
