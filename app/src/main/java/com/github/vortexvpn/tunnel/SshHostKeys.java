package com.github.vortexvpn.tunnel;

import com.github.vortexvpn.xrayconfig.SshSettings;
import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.HostKeyRepository;
import com.jcraft.jsch.UserInfo;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/** Validate a configured OpenSSH SHA256 pin before authentication. If the
 * profile is unpinned, require key continuity across this engine's sessions. */
final class SshHostKeys implements HostKeyRepository {
    private String expected;
    private volatile boolean mismatch;
    private boolean checked;

    SshHostKeys(String fingerprint) {
        mismatch = !SshSettings.validHostKey(fingerprint);
        expected = fingerprint == null ? "" : fingerprint.trim().replaceFirst("^SHA256:", "").replaceFirst("=$", "");
    }

    @Override public synchronized int check(String host, byte[] key) {
        if (mismatch) return CHANGED;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key);
            String current = Base64.getEncoder().withoutPadding().encodeToString(digest);
            if (expected.isEmpty()) expected = current;
            if (current.equals(expected)) {
                checked = true;
                return OK;
            }
        } catch (NoSuchAlgorithmException ignored) {
        }
        mismatch = true;
        return CHANGED;
    }

    boolean mismatch() { return mismatch; }
    synchronized String checkedKey() {
        return mismatch || !checked ? null : "SHA256:" + expected;
    }
    @Override public String getKnownHostsRepositoryID() { return "Vortex"; }
    @Override public HostKey[] getHostKey() { return new HostKey[0]; }
    @Override public HostKey[] getHostKey(String host, String type) { return getHostKey(); }
    @Override public void add(HostKey key, UserInfo info) {}
    @Override public void remove(String host, String type) {}
    @Override public void remove(String host, String type, byte[] key) {}
}
