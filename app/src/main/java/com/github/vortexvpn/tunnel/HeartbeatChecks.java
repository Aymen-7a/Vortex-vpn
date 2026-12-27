package com.github.vortexvpn.tunnel;

import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

/** Bounded work for a heartbeat source. A network change supersedes the
 * running result and replaces any previous pending refresh. */
public final class HeartbeatChecks {
    public interface Work { void run(long ticket); }
    private final Executor worker;
    private long epoch;
    private boolean running;
    private Work pending;

    public HeartbeatChecks(Executor worker) {
        this.worker = worker;
    }

    public synchronized boolean current(long ticket) { return epoch == ticket; }

    public synchronized void invalidate() {
        ++epoch;
        pending = null;
    }

    public void request(boolean refresh, Work work) {
        long ticket;
        synchronized (this) {
            if (refresh) ++epoch;
            if (running) {
                if (refresh) pending = work;
                return;
            }
            running = true;
            ticket = epoch;
        }
        try {
            worker.execute(() -> drain(ticket, work));
        } catch (RejectedExecutionException stopped) {
            synchronized (this) {
                pending = null;
                running = false;
            }
        }
    }

    private void drain(long ticket, Work work) {
        for (;;) {
            try {
                if (current(ticket)) work.run(ticket);
            } catch (RuntimeException ignored) {
                // Unexpected failures cannot prevent following pulses.
            }
            synchronized (this) {
                if (pending == null) {
                    running = false;
                    return;
                }
                work = pending;
                pending = null;
                ticket = epoch;
            }
        }
    }
}
