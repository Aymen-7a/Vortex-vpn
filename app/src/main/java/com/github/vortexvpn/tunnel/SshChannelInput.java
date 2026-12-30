package com.github.vortexvpn.tunnel;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;

/**
 * Single JSch session reader -> one forwarding worker. Signal space and
 * data directly instead of polling a PipedInputStream on saturation.
 * The session reader is shared with other channels and keepalive replies.
 */
final class SshChannelInput extends InputStream {
    private static final long STALL_NANOS = TimeUnit.SECONDS.toNanos(10);
    private final int limit;
    private byte[] ring;
    private int head, size;
    private boolean closed;

    SshChannelInput(int limit) {
        if (limit <= 0) throw new IllegalArgumentException("Invalid SSH input limit");
        this.limit = limit;
        ring = new byte[Math.min(32 * 1024, limit)];
    }

    final OutputStream receiver = new OutputStream() {
        @Override public void write(int b) throws IOException {
            receive(new byte[]{(byte) b}, 0, 1);
        }

        @Override public void write(byte[] bytes, int off, int len) throws IOException {
            receive(bytes, off, len);
        }

        @Override public void close() {
            SshChannelInput.this.close();
        }
    };

    private void await(long nanos) throws InterruptedIOException {
        try {
            if (nanos == 0) wait();
            else TimeUnit.NANOSECONDS.timedWait(this, nanos);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("SSH channel interrupted");
        }
    }

    private synchronized void receive(byte[] bytes, int off, int len) throws IOException {
        if (off < 0 || len < 0 || off > bytes.length - len) throw new IndexOutOfBoundsException();
        while (len > 0) {
            if (size == ring.length && size < limit) {
                byte[] larger = new byte[Math.min(limit, ring.length * 2)];
                copyHead(larger, 0, size);
                head = 0;
                ring = larger;
            }
            if (size == limit) {
                long deadline = System.nanoTime() + STALL_NANOS;
                while (size == limit && !closed) {
                    long left = deadline - System.nanoTime();
                    // Fail only this channel if its client stopped consuming.
                    if (left <= 0) throw new IOException("SSH downstream stalled");
                    await(left);
                }
            }
            if (closed) throw new IOException("SSH channel closed");
            int tail = (head + size) % ring.length;
            int n = Math.min(len, Math.min(ring.length - size, ring.length - tail));
            System.arraycopy(bytes, off, ring, tail, n);
            if (size == 0) notifyAll();
            size += n;
            off += n;
            len -= n;
        }
    }

    private void copyHead(byte[] out, int off, int n) {
        int first = Math.min(n, ring.length - head);
        System.arraycopy(ring, head, out, off, first);
        if (first < n) System.arraycopy(ring, 0, out, off + first, n - first);
    }

    @Override public synchronized int read(byte[] out, int off, int len) throws IOException {
        if (off < 0 || len < 0 || off > out.length - len) throw new IndexOutOfBoundsException();
        if (len == 0) return 0;
        while (size == 0 && !closed) await(0);
        if (size == 0) return -1;
        int n = Math.min(size, len);
        copyHead(out, off, n);
        if (size == limit) notifyAll();
        head = (head + n) % ring.length;
        size -= n;
        return n;
    }

    @Override public synchronized int read() throws IOException {
        while (size == 0 && !closed) await(0);
        if (size == 0) return -1;
        if (size == limit) notifyAll();
        int value = ring[head] & 255;
        head = (head + 1) % ring.length;
        size--;
        return value;
    }

    @Override public synchronized int available() { return size; }

    @Override public synchronized void close() {
        closed = true;
        notifyAll(); // A peer FIN leaves the final queued bytes readable.
    }
}
