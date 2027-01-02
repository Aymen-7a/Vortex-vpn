package com.github.vortexvpn.tunnel;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** One socket read budget per authored request, including informational headers and the entire body. */
final class PayloadInput extends PushbackInputStream {
    private final Socket socket;
    private final LongSupplier clock;
    private final int budgetMs;
    private int timeoutMs;
    private long started;
    private boolean reading;

    PayloadInput(Socket socket, int capacity, LongSupplier clock) throws IOException {
        super(socket.getInputStream(), capacity);
        this.socket = socket;
        this.clock = clock;
        budgetMs = timeoutMs = socket.getSoTimeout();
    }

    static void beginResponse(InputStream input) {
        if (input instanceof PayloadInput stream && stream.budgetMs > 0) {
            stream.started = stream.clock.getAsLong();
            stream.reading = true;
        }
    }

    // Keep this very same pushback buffer for native data, without the HTTP deadline.
    static void finish(InputStream input) throws IOException {
        if (input instanceof PayloadInput stream) {
            stream.reading = false;
            if (stream.timeoutMs != stream.budgetMs && !stream.socket.isClosed()) {
                stream.socket.setSoTimeout(stream.budgetMs);
                stream.timeoutMs = stream.budgetMs;
            }
        }
    }

    private void beforeRead() throws IOException {
        long left = budgetMs - TimeUnit.NANOSECONDS.toMillis(clock.getAsLong() - started);
        if (left <= 0) throw new SocketTimeoutException("Payload response deadline exceeded");
        // Avoid a setsockopt per byte in chunk-size lines.
        if (left > timeoutMs || timeoutMs - left >= 50 || (left < 50 && left != timeoutMs)) {
            socket.setSoTimeout((int) left);
            timeoutMs = (int) left;
        }
    }

    @Override public int read() throws IOException {
        if (reading) beforeRead();
        return super.read();
    }

    @Override public int read(byte[] b, int offset, int count) throws IOException {
        if (reading && count > 0) beforeRead();
        return super.read(b, offset, count);
    }
}
