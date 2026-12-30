package com.github.vortexvpn.service;

import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Time limits for initial V2Ray payload verification. Progress never proves authentication. */
final class PayloadStartup {
    static final int MAX_MS = 16_000;
    private static final long QUIET_MS = 4_500;
    private final List<LocalTunnelEngine> relays;
    private final long limit;

    private PayloadStartup(List<LocalTunnelEngine> relays) {
        this.relays = relays;
        limit = now() + MAX_MS;
    }

    static PayloadStartup selected(List<LocalTunnelEngine> selected) {
        List<LocalTunnelEngine> custom = new ArrayList<>();
        for (LocalTunnelEngine engine : selected) {
            if (engine.isAdaptivePayload()) custom.add(engine);
        }
        return custom.isEmpty() ? null : new PayloadStartup(custom);
    }

    static long now() {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
    }

    record Progress(int stage, boolean handedOff, boolean busy, long up, long down, long retryAfter) {}

    Progress progress() {
        int stage = 0;
        boolean handedOff = false, busy = false;
        long up = 0, down = 0, retryAfter = 0;
        for (LocalTunnelEngine relay : relays) {
            LocalTunnelEngine.EngineMetrics metrics = relay.getMetrics();
            stage += relay.getPayloadMilestone();
            handedOff |= relay.hasPayloadHandoff();
            busy |= metrics.queuedConnections > 0 || metrics.activeConnections > 0;
            up += metrics.totalBytesUplink;
            down += metrics.totalBytesDownlink;
            retryAfter = Math.max(retryAfter, relay.getPayloadRetryAfterMs());
        }
        return new Progress(stage, handedOff, busy, up, down, retryAfter);
    }

    // Only switch probe hosts if a usable transport was actually opened.
    // Repeating a failed proxy negotiation with another probe target cannot help.
    Probe begin(boolean first, ErrorCode failure) {
        Progress p = progress();
        long now = now();
        if (now >= limit || p.retryAfter > 0 || failure == ErrorCode.RATE_LIMITED
                || (failure != null && !failure.isRetryable())) return null;
        if (!first && (!p.handedOff || (failure != null && !p.busy && p.down == 0))) return null;
        return new Probe(now, limit, p);
    }

    final class Probe {
        private final Window timer;
        private final Progress start;
        private volatile boolean authenticatedHttps;

        private Probe(long now, long limit, Progress start) {
            this.start = start;
            timer = new Window(now, limit, start);
        }

        int timeoutMs() {
            return (int) Math.max(1L, limit - now());
        }

        void httpsReady() {
            authenticatedHttps = true;
        }

        boolean expired(ErrorCode failure) {
            return timer.expired(now(), progress(), failure, authenticatedHttps);
        }

        boolean passedTraffic() {
            return authenticatedHttps && now() <= limit && passed(start, progress());
        }
    }

    static boolean passed(Progress start, Progress current) {
        return current.handedOff && current.up > start.up && current.down > start.down;
    }

    // One observer, one window per target. Repeated sockets and chatter at
    // the same stage do not buy extra time. All targets share the hard limit.
    static final class Window {
        private final long limit;
        private final Progress start;
        private long deadline, refusedAt = Long.MIN_VALUE;
        private int stage;
        private boolean opened, sent, received, tls;

        Window(long now, long limit, Progress start) {
            this.limit = limit;
            this.start = start;
            stage = start.stage;
            opened = start.handedOff;
            deadline = now + QUIET_MS;
        }

        boolean expired(long now, Progress p, ErrorCode failure, boolean httpsReady) {
            if (now >= limit || (failure != null && !failure.isRetryable())) return true;
            if (failure != null && !p.busy && !passed(start, p)) {
                if (refusedAt == Long.MIN_VALUE) refusedAt = now;
                if (now - refusedAt >= 200) return true;
            } else {
                refusedAt = Long.MIN_VALUE;
            }
            if (p.stage > stage) {
                stage = p.stage;
                deadline = Math.max(deadline, now + QUIET_MS);
            }
            if (!opened && p.handedOff) {
                opened = true;
                deadline = Math.max(deadline, now + 5_000);
            }
            if (!sent && p.up > start.up) {
                sent = true;
                deadline = Math.max(deadline, now + 5_000);
            }
            if (!received && passed(start, p)) {
                received = true;
                deadline = Math.max(deadline, now + 6_500);
            }
            if (!tls && httpsReady) {
                tls = true;
                deadline = Math.max(deadline, now + 3_000);
            }
            return now >= deadline;
        }
    }

    static long reconnectDelay(int attempt, int jitterMs, long retryAfter, ErrorCode reason) {
        int power = Math.max(0, Math.min(7, attempt));
        long delay = Math.min(30_000L, (400L << power) + Math.max(0, Math.min(199, jitterMs)));
        if (reason == ErrorCode.RATE_LIMITED && retryAfter <= 0) retryAfter = 5_000;
        return Math.max(delay, retryAfter);
    }
}
