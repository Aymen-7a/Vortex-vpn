package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

/**
 * Session state for one native OpenVPN outbound. Only the OpenVPN 3 control
 * channel can change readiness. This class never dials a user destination.
 */
public final class OpenVpnTunnelEngine {
    // Match the native connection deadline. RECONNECTING can be repeated
    // while OpenVPN refreshes a session token or honours a TEMP response.
    private static final long RECOVERY_MS = 25_000L;
    private volatile ErrorCode failure;
    private volatile boolean ready;
    private volatile boolean stopped;
    private boolean authenticated;
    private long recoveringUntil;
    private long readySince;

    public boolean isSessionReady() { return ready && !stopped && failure == null; }
    public ErrorCode failure() { return failure; }

    public synchronized void acceptEvent(String code) {
        acceptEvent(code, now());
    }

    static long now() {
        return java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
    }

    synchronized void acceptEvent(String code, long at) {
        if (stopped || failure != null) return;
        ready = false;
        switch (code) {
            case "CONNECTED":
                authenticated = ready = true;
                readySince = at;
                recoveringUntil = 0;
                break;
            case "RECONNECTING":
                if (authenticated && recoveringUntil == 0) recoveringUntil = at + RECOVERY_MS;
                break;
            case "CREDENTIALS_REQUIRED": failure = ErrorCode.OPENVPN_CREDENTIALS_REQUIRED; break;
            case "AUTH_FAILED": failure = ErrorCode.OPENVPN_AUTH_REJECTED; break;
            case "TLS_FAILED": failure = ErrorCode.OPENVPN_TLS_FAILED; break;
            case "CONFIG_ERROR": failure = ErrorCode.OPENVPN_CONFIG_INVALID; break;
            case "PROTECT_FAILED": failure = ErrorCode.SOCKET_PROTECTION_FAILED; break;
            case "TUN_FAILED": failure = ErrorCode.OPENVPN_TUN_FAILED; break;
            case "TIMEOUT": failure = ErrorCode.REMOTE_TIMEOUT; break;
            default: failure = ErrorCode.OPENVPN_TRANSPORT_FAILED;
        }
        notifyAll();
    }

    public synchronized boolean recovering(long now) {
        return !stopped && failure == null && !ready && recoveringUntil != 0 && now < recoveringUntil;
    }

    public synchronized boolean probeStalled(long started, long now) {
        return isSessionReady() && now - Math.max(started, readySince) >= 8_000L;
    }

    public synchronized void stop() {
        ready = false;
        stopped = true;
        notifyAll();
    }

    public synchronized boolean waitForInitialHandshake(long millis) {
        long end = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(millis);
        while (!ready && failure == null && !stopped) {
            long remaining = end - System.nanoTime();
            if (remaining <= 0) break;
            try {
                java.util.concurrent.TimeUnit.NANOSECONDS.timedWait(this, remaining);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return isSessionReady();
    }
}
