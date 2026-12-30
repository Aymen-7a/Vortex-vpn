package com.github.vortexvpn.tunnel;

import com.jcraft.jsch.ChannelDirectTCPIP;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.VortexForwarding;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * One BadVPN UDPGW stream per SSH engine. 127.0.0.1:7300 is resolved by
 * the authenticated SSH server. Never dial it on the phone or fall back
 * to a direct datagram socket. DNS has its own SSH TCP mapping.
 */
final class SshUdpGateway implements AutoCloseable {
    private static final int PORT = 7300;
    private static final int KEEPALIVE = 1, REBIND = 2, IPV6 = 8;
    private static final int MAX_FLOWS = 256;
    private static final int MAX_PACKETS = 128;
    private static final int MAX_BYTES = 512 * 1024;
    private static final long RETRY_NANOS = TimeUnit.SECONDS.toNanos(30);
    private static final long KEEPALIVE_NANOS = TimeUnit.SECONDS.toNanos(10);
    private static final long MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(4);

    private final Supplier<Session> authenticated;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "SSH-UDP-Writer");
        thread.setDaemon(true);
        return thread;
    });
    private final ArrayDeque<Pending> pending = new ArrayDeque<>();
    private final Map<Key, Flow> flows = new LinkedHashMap<>(16, .75f, true);
    private final Map<Integer, Flow> ids = new HashMap<>();
    private int queuedBytes, nextId;
    private boolean draining, closed;
    private long retryAt, lastWrite;
    private Link link;
    private Session rejected;

    SshUdpGateway(Supplier<Session> authenticated) {
        this.authenticated = authenticated;
    }

    private record Key(Association owner, String host, int port) {}
    private record Flow(Key key, int id, byte[] address, HevSocks5Pipeline.UdpReply reply) {}
    private record Pending(Key key, byte[] address, byte[] data, HevSocks5Pipeline.UdpReply reply, long queued) {}

    /** A flow belongs to one authenticated SOCKS control socket. */
    final class Association implements AutoCloseable {
        private boolean ended;

        void send(HevSocks5Pipeline.Socks5UdpPacket packet, HevSocks5Pipeline.UdpReply reply) {
            // UDPGW only defines numeric endpoints. Xray's TUN provides IPs.
            if (packet.address == null || packet.port == 0 || packet.port == 53
                    || packet.data.length == 0 || packet.data.length + packet.address.length + 5 > 65535) return;
            try {
                InetAddress address = InetAddress.getByAddress(packet.address);
                if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isMulticastAddress()
                        || address.isLinkLocalAddress()) return;
            } catch (UnknownHostException malformed) {
                return;
            }
            synchronized (SshUdpGateway.this) {
                long now = System.nanoTime();
                Session session = authenticated.get();
                if (ended || closed || session == null || !session.isConnected()
                        || (session == rejected && now - retryAt < 0)
                        || pending.size() >= MAX_PACKETS || queuedBytes + packet.data.length > MAX_BYTES) return;
                pending.addLast(new Pending(new Key(this, packet.host, packet.port),
                        packet.address, packet.data, reply, now));
                queuedBytes += packet.data.length;
                schedule();
            }
        }

        @Override public void close() {
            synchronized (SshUdpGateway.this) {
                ended = true;
                flows.values().removeIf(flow -> {
                    if (flow.key.owner != this) return false;
                    ids.remove(flow.id);
                    return true;
                });
            }
        }
    }

    private static final class Link {
        final Session session;
        final ChannelDirectTCPIP channel;
        final SshChannelInput input = new SshChannelInput(SshTunnelEngine.MAX_CHANNEL_INPUT_BYTES);
        final OutputStream output;
        boolean confirmed;

        Link(Session session) throws Exception {
            this.session = session;
            channel = VortexForwarding.open(session);
            try {
                channel.setHost("127.0.0.1");
                channel.setPort(PORT);
                channel.setOrgIPAddress("127.0.0.1");
                channel.setOrgPort(0);
                channel.setOutputStream(input.receiver);
                output = channel.getOutputStream();
                channel.connect(3500);
            } catch (Exception failed) {
                channel.disconnect();
                throw failed;
            }
        }

        void close() {
            input.close();
            channel.disconnect();
        }
    }

    /** Called from the existing SSH maintenance tick, never performs I/O. */
    synchronized void pulse() {
        if (!closed && link != null && System.nanoTime() - lastWrite >= KEEPALIVE_NANOS) schedule();
    }

    private void schedule() {
        if (draining) return;
        draining = true;
        writer.execute(this::drain);
    }

    private Link connect() throws Exception {
        Session session;
        synchronized (this) {
            if (closed) return null;
            if (link != null) return link;
            session = authenticated.get();
            if (session == null || !session.isConnected() ||
                    (session == rejected && System.nanoTime() - retryAt < 0)) return null;
        }
        Link fresh;
        try {
            fresh = new Link(session);
        } catch (Exception unavailable) {
            synchronized (this) {
                rejected = session;
                retryAt = System.nanoTime() + RETRY_NANOS;
            }
            VortexLogManager.log("SSH", "UDP gateway unavailable. TCP and tunneled DNS remain available");
            return null;
        }
        synchronized (this) {
            if (!closed && session.isConnected()) {
                link = fresh;
                rejected = null;
                Thread reader = new Thread(() -> receive(fresh), "SSH-UDP-Reader");
                reader.setDaemon(true);
                reader.start();
                return fresh;
            }
        }
        fresh.close();
        return null;
    }

    private void drain() {
        Link current = null;
        try {
            while (true) {
                Pending item;
                synchronized (this) {
                    if (closed) return;
                    item = pending.pollFirst();
                    if (item == null) {
                        current = link;
                        if (current == null || System.nanoTime() - lastWrite < KEEPALIVE_NANOS) return;
                    } else {
                        queuedBytes -= item.data.length;
                        if (item.key.owner.ended || System.nanoTime() - item.queued > MAX_AGE_NANOS) continue;
                    }
                }
                if (item == null) {
                    if (idle(current)) {
                        retire(current);
                    } else {
                        current.output.write(new byte[]{3, 0, KEEPALIVE, 0, 0});
                        current.output.flush();
                        synchronized (this) { lastWrite = System.nanoTime(); }
                    }
                    return;
                }
                current = connect();
                if (current == null) continue;
                // Coalesce only datagrams already waiting. Never hold the
                // first packet for a timer, or wait for a reply before sending.
                int buffered = 0;
                for (int count = 0; ; count++) {
                    byte[] frame = encode(current, item);
                    if (frame != null) {
                        current.output.write(frame);
                        buffered += frame.length;
                    }
                    if (count == 15 || buffered >= 16 * 1024) break;
                    synchronized (this) {
                        if (current != link || closed) return;
                        item = pending.pollFirst();
                        if (item == null) break;
                        queuedBytes -= item.data.length;
                    }
                }
                if (buffered > 0) {
                    current.output.flush();
                    synchronized (this) { lastWrite = System.nanoTime(); }
                }
            }
        } catch (Exception failed) {
            if (current != null) retire(current);
        } finally {
            synchronized (this) {
                draining = false;
                if (!closed && !pending.isEmpty()) schedule();
            }
        }
    }

    private synchronized boolean idle(Link current) {
        return closed || current != link || flows.isEmpty();
    }

    // PacketProto lengths and connection IDs are little-endian. The address
    // and destination port inside the UDPGW payload are in network order.
    private synchronized byte[] encode(Link current, Pending item) {
        if (closed || current != link || item.key.owner.ended
                || System.nanoTime() - item.queued > MAX_AGE_NANOS) return null;
        Flow flow = flows.get(item.key);
        boolean fresh = flow == null;
        if (fresh) {
            if (flows.size() >= MAX_FLOWS) {
                Flow oldest = flows.values().iterator().next();
                flows.remove(oldest.key);
                ids.remove(oldest.id);
            }
            int id;
            do { id = nextId++ & 65535; } while (ids.containsKey(id));
            flow = new Flow(item.key, id, item.address, item.reply);
            flows.put(item.key, flow);
            ids.put(id, flow);
        }
        int port = flow.key.port;
        int n = 5 + flow.address.length + item.data.length;
        byte[] frame = new byte[n + 2];
        frame[0] = (byte) n;
        frame[1] = (byte) (n >>> 8);
        frame[2] = (byte) ((fresh ? REBIND : 0) | (flow.address.length == 16 ? IPV6 : 0));
        frame[3] = (byte) flow.id;
        frame[4] = (byte) (flow.id >>> 8);
        System.arraycopy(flow.address, 0, frame, 5, flow.address.length);
        int start = 5 + flow.address.length;
        frame[start] = (byte) (port >>> 8);
        frame[start + 1] = (byte) port;
        System.arraycopy(item.data, 0, frame, start + 2, item.data.length);
        return frame;
    }

    private void receive(Link current) {
        try {
            DataInputStream input = new DataInputStream(current.input);
            while (true) {
                int size = input.readUnsignedByte() | (input.readUnsignedByte() << 8);
                if (size < 3) break;
                byte[] body = new byte[size];
                input.readFully(body);
                if (body[0] == KEEPALIVE && size == 3) continue;
                if ((body[0] & ~IPV6) != 0) break;
                int addrLen = body[0] == IPV6 ? 16 : 4;
                int start = 3 + addrLen;
                if (size <= start + 2) break;
                int id = (body[1] & 255) | ((body[2] & 255) << 8);
                int port = ((body[start] & 255) << 8) | (body[start + 1] & 255);
                Flow flow;
                boolean firstResponse;
                synchronized (this) {
                    if (link != current || closed) return;
                    flow = ids.get(id);
                    if (flow == null || flow.key.owner.ended || flow.key.port != port
                            || !Arrays.equals(flow.address, Arrays.copyOfRange(body, 3, start))) continue;
                    firstResponse = !current.confirmed;
                    current.confirmed = true;
                }
                if (firstResponse) VortexLogManager.log("SSH", "UDP gateway verified by relay traffic on port 7300");
                try {
                    flow.reply.send(Arrays.copyOfRange(body, start + 2, size));
                } catch (IOException associationClosed) {
                    flow.key.owner.close();
                }
            }
        } catch (IOException ended) {
            // A failed gateway is isolated from other SSH forwarding channels.
        } finally {
            retire(current);
        }
    }

    private void retire(Link current) {
        synchronized (this) {
            if (link != current) return;
            if (!current.confirmed && !flows.isEmpty() && !closed) {
                rejected = current.session;
                retryAt = System.nanoTime() + RETRY_NANOS;
            }
            link = null;
            flows.clear();
            ids.clear();
        }
        current.close();
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        pending.clear();
        queuedBytes = 0;
        rejected = null;
        Link old = link;
        if (old != null) writer.execute(() -> retire(old));
        writer.shutdown();
    }
}
