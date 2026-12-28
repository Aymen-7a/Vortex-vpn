package com.github.vortexvpn.tunnel;

import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;

/**
 * Coalesce periodic work for one VPN verifier or one SSH session pool. Never block the pulse or reconnect timer on
 * DNS, TLS, the SSH session lock or an IPC reply. A network change supersedes
 * an in-flight result and is checked once on the new route.
 */
public final class HeartbeatChecks {
    private final Executor worker;
    private final Consumer<Boolean> verify;
    private boolean running;
    private boolean changed;
    private boolean closed;

    public HeartbeatChecks(Executor worker, Consumer<Boolean> verify) {
        this.worker = worker;
        this.verify = verify;
    }

    public synchronized void request(boolean networkChanged) {
        if (closed) return;
        changed |= networkChanged;
        if (running) return;
        running = true;
        try {
            worker.execute(this::run);
        } catch (RejectedExecutionException stopped) {
            running = false;
        }
    }

    private void run() {
        boolean refresh;
        synchronized (this) {
            if (closed) return;
            refresh = changed;
            changed = false;
        }
        try {
            verify.accept(refresh);
        } finally {
            synchronized (this) {
                running = false;
                if (changed) request(true);
            }
        }
    }

    public synchronized boolean current() {
        return !closed && !changed;
    }

    public synchronized void close() {
        closed = true;
        changed = false;
    }
}
