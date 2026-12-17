package com.github.vortexvpn.service;

import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

/** Select typed evidence for the current attempt; a failed network probe is not a login rejection. */
public final class ConnectionFailurePolicy {
    private ConnectionFailurePolicy() {}

    public static ErrorCode select(boolean expired, ErrorCode terminal,
                                   ErrorCode transport, ErrorCode ssh, ErrorCode fallback) {
        if (expired) return ErrorCode.PROTECTED_PROFILE_EXPIRED;
        if (terminal != null) return terminal;
        if (ssh != null && !ssh.isRetryable()) return ssh;
        if (transport != null) return transport;
        return ssh != null ? ssh : fallback;
    }
}
