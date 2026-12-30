package com.github.vortexvpn.tunnel;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/** Network teardown for sockets already detached from a live route. */
public final class SocketCleanup {
    // Outlive service executors: onDestroy() cancels probes and their timers,
    // but must never discard queued socket closes or run them on the caller.
    private static final Executor CLOSER = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "VPN-SocketCleanup");
        thread.setDaemon(true);
        return thread;
    });

    private SocketCleanup() {}

    public static void retire(Socket wire, Socket tls) {
        if (wire == null && tls == null) return;
        CLOSER.execute(() -> {
            // Interrupt an in-flight read before Conscrypt flushes close_notify.
            close(wire);
            if (tls != wire) close(tls);
        });
    }

    private static void close(Socket socket) {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }
}
