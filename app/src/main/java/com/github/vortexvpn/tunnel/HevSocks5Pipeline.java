package com.github.vortexvpn.tunnel;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Vortex V8 Engine — {@code HevSocks5Tunnel}-Inspired High-Throughput Pipeline & UDP-in-TCP Relay.
 *
 * Implements the core performance and protocol primitives of {@code hev-socks5-tunnel}:
 * 1. Adaptive Ring-Buffer Write Coalescing ({@link #pumpAdaptiveCoalesced}):
 *    Greedily coalesces back-to-back available stream bytes into a single 64 KB burst before
 *    emitting a kernel/channel write + flush, reducing syscall, TLS record, and SSH channel
 *    packetization overhead while keeping 0ms latency when {@code in.available() == 0}.
 * 2. Zero-Allocation Word-Aligned WebSocket Frame Masking ({@link #maskInPlaceFast} & {@link #writeMaskedWebSocketFrameDirect}):
 *    Eliminates per-frame heap allocations on 64 KB relay chunks.
 * 3. RFC 1928 SOCKS5 {@code UDP ASSOCIATE} (0x03) & {@code FWD_UDP} UDP-in-TCP Bridge:
 *    Parses and constructs RFC 1928 UDP headers and bridges UDP payloads (such as port 53 DNS
 *    queries via RFC 1035 2-byte length-prefixed TCP streams) across TCP/SSH/OpenVPN tunnels.
 */
public final class HevSocks5Pipeline {

    public static final int SOCKS5_CMD_CONNECT = 0x01;
    public static final int SOCKS5_CMD_UDP_ASSOCIATE = 0x03;
    public static final int COALESCE_HIGH_WATERMARK = 49_152; // 48 KB coalescing target inside 64 KB buffer
    public static final int MAX_UDP_PAYLOAD_BYTES = 65_507;
    public static final int UDP_ASSOCIATE_IDLE_TIMEOUT_MS = 120_000;

    private static final AtomicLong totalCoalescedBursts = new AtomicLong(0L);
    private static final AtomicLong totalUdpRelayedPackets = new AtomicLong(0L);

    private HevSocks5Pipeline() {
    }

    public static long getTotalCoalescedBursts() {
        return totalCoalescedBursts.get();
    }

    public static long getTotalUdpRelayedPackets() {
        return totalUdpRelayedPackets.get();
    }

    /**
     * Functional callback for forwarding a parsed SOCKS5 UDP datagram over an underlying tunnel
     * (e.g., SSH {@code direct-tcpip} channel or OpenVPN stream) and returning the response payload.
     */
    public interface TcpStreamDialer {
        @Nullable
        SocketOrChannel openStream(@NonNull String destHost, int destPort, int timeoutMs) throws Exception;
    }

    /**
     * Direct datagram forwarder callback for SOCKS5 {@code UDP ASSOCIATE} (0x03).
     */
    public interface UdpDatagramForwarder {
        @Nullable
        byte[] forwardDatagram(@NonNull String destHost, int destPort, @NonNull byte[] payload, int timeoutMs) throws Exception;

        // A UDP transfer can have zero, one or several replies, in any order.
        // Synchronous DNS adapters keep the original request/reply contract.
        default void accept(Socks5UdpPacket packet, UdpReply reply) throws Exception {
            byte[] answer = forwardDatagram(packet.host, packet.port, packet.data, 5_000);
            if (answer != null && answer.length > 0) reply.send(answer);
        }
    }

    public interface UdpReply {
        void send(byte[] payload) throws IOException;
    }

    public interface SocketOrChannel extends AutoCloseable {
        @NonNull InputStream getInputStream() throws IOException;
        @NonNull OutputStream getOutputStream() throws IOException;
        @Override void close();
    }

    /**
     * Parsed representation of an RFC 1928 SOCKS5 UDP request/response frame:
     * {@code +----+------+------+----------+----------+----------+}
     * {@code |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |}
     * {@code +----+------+------+----------+----------+----------+}
     * {@code | 2  |  1   |  1   | Variable |    2     | Variable |}
     */
    public static class Socks5UdpFrame {
        public final int frag;
        public final int atyp;
        public final String host;
        public final int port;
        public final byte[] data;

        public Socks5UdpFrame(int frag, int atyp, @NonNull String host, int port, @NonNull byte[] data) {
            this.frag = frag;
            this.atyp = atyp;
            this.host = host;
            this.port = port;
            this.data = data;
        }

        @NonNull
        public byte[] extractPayload() {
            return data;
        }
    }

    public static final class Socks5UdpPacket extends Socks5UdpFrame {
        final byte[] address;

        public Socks5UdpPacket(int frag, int atyp, @NonNull String host, int port, @NonNull byte[] data) {
            this(frag, atyp, host, port, data, null);
        }

        private Socks5UdpPacket(int frag, int atyp, String host, int port, byte[] data, byte[] address) {
            super(frag, atyp, host, port, data);
            this.address = address;
        }
    }

    /**
     * Parses an RFC 1928 SOCKS5 UDP datagram packet.
     */
    @Nullable
    public static Socks5UdpPacket parseSocks5UdpPacket(@NonNull byte[] packet, int offset, int length) {
        if (length < 10 || offset < 0 || offset > packet.length - length) {
            return null;
        }
        int pos = offset;
        int end = offset + length;
        // RSV must be 0x0000
        if (packet[pos] != 0x00 || packet[pos + 1] != 0x00) {
            return null;
        }
        int frag = packet[pos + 2] & 0xFF;
        if (frag != 0x00) {
            // Fragmented SOCKS5 UDP datagrams are dropped per RFC 1928 / HevSocks5Tunnel spec
            return null;
        }
        int atyp = packet[pos + 3] & 0xFF;
        pos += 4;

        String host;
        byte[] address = null;
        try {
            if (atyp == 0x01) { // IPv4
                if (pos + 4 + 2 > end) return null;
                address = Arrays.copyOfRange(packet, pos, pos + 4);
                host = InetAddress.getByAddress(address).getHostAddress();
                pos += 4;
            } else if (atyp == 0x03) { // Domain
                if (pos + 1 > end) return null;
                int dlen = packet[pos++] & 0xFF;
                if (dlen <= 0 || pos + dlen + 2 > end) return null;
                host = new String(packet, pos, dlen, StandardCharsets.US_ASCII);
                pos += dlen;
            } else if (atyp == 0x04) { // IPv6
                if (pos + 16 + 2 > end) return null;
                address = Arrays.copyOfRange(packet, pos, pos + 16);
                host = InetAddress.getByAddress(address).getHostAddress();
                pos += 16;
            } else {
                return null;
            }
        } catch (Exception e) {
            return null;
        }

        int port = ((packet[pos] & 0xFF) << 8) | (packet[pos + 1] & 0xFF);
        pos += 2;
        byte[] payload = Arrays.copyOfRange(packet, pos, end);
        return new Socks5UdpPacket(frag, atyp, host, port, payload, address);
    }

    /**
     * Encodes an RFC 1928 SOCKS5 UDP datagram packet.
     */
    @NonNull
    public static byte[] buildSocks5UdpPacket(@NonNull String host, int port, @NonNull byte[] payload, int payloadOffset, int payloadLen) {
        byte[] addrBytes;
        int atyp;
        try {
            if (host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
                addrBytes = InetAddress.getByName(host).getAddress();
                atyp = 0x01;
            } else if (host.contains(":")) {
                addrBytes = InetAddress.getByName(host).getAddress();
                atyp = (addrBytes.length == 16) ? 0x04 : 0x01;
            } else {
                byte[] dom = host.getBytes(StandardCharsets.US_ASCII);
                addrBytes = new byte[1 + dom.length];
                addrBytes[0] = (byte) (dom.length & 0xFF);
                System.arraycopy(dom, 0, addrBytes, 1, dom.length);
                atyp = 0x03;
            }
        } catch (Exception e) {
            byte[] dom = host.getBytes(StandardCharsets.US_ASCII);
            addrBytes = new byte[1 + dom.length];
            addrBytes[0] = (byte) (dom.length & 0xFF);
            System.arraycopy(dom, 0, addrBytes, 1, dom.length);
            atyp = 0x03;
        }

        int headerLen = 4 + addrBytes.length + 2;
        byte[] out = new byte[headerLen + payloadLen];
        out[0] = 0x00; // RSV
        out[1] = 0x00; // RSV
        out[2] = 0x00; // FRAG
        out[3] = (byte) atyp;
        System.arraycopy(addrBytes, 0, out, 4, addrBytes.length);
        int portPos = 4 + addrBytes.length;
        out[portPos] = (byte) ((port >> 8) & 0xFF);
        out[portPos + 1] = (byte) (port & 0xFF);
        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, out, headerLen, payloadLen);
        }
        return out;
    }

    /**
     * Executes RFC 1035 DNS-over-TCP / HevSocks5 UDP-in-TCP framing (2-byte big-endian length prefix + raw UDP payload)
     * directly over an open stream pair.
     */
    @Nullable
    public static byte[] forwardUdpPayloadOverTcpStream(
            @NonNull OutputStream rawOut,
            @NonNull InputStream rawIn,
            @NonNull byte[] udpPayload
    ) {
        if (udpPayload.length == 0 || udpPayload.length > MAX_UDP_PAYLOAD_BYTES) {
            return null;
        }
        try {
            DataOutputStream dos = new DataOutputStream(rawOut);
            DataInputStream dis = new DataInputStream(rawIn);
            byte[] framedReq = new byte[2 + udpPayload.length];
            framedReq[0] = (byte) ((udpPayload.length >> 8) & 0xFF);
            framedReq[1] = (byte) (udpPayload.length & 0xFF);
            System.arraycopy(udpPayload, 0, framedReq, 2, udpPayload.length);
            dos.write(framedReq);
            dos.flush();

            int respLen = dis.readUnsignedShort();
            if (respLen <= 0 || respLen > MAX_UDP_PAYLOAD_BYTES) {
                return null;
            }
            byte[] resp = new byte[respLen];
            dis.readFully(resp);
            return resp;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Executes RFC 1035 DNS-over-TCP framing (2-byte big-endian length prefix + raw UDP DNS query)
     * over a tunnel TCP/SSH stream (`HevSocks5Tunnel` UDP-in-TCP DNS bridge).
     */
    @Nullable
    public static byte[] forwardUdpPayloadOverTcpStream(
            @NonNull TcpStreamDialer dialer,
            @NonNull String destHost,
            int destPort,
            @NonNull byte[] udpPayload,
            int timeoutMs
    ) {
        if (udpPayload.length == 0 || udpPayload.length > MAX_UDP_PAYLOAD_BYTES) {
            return null;
        }
        try (SocketOrChannel stream = dialer.openStream(destHost, destPort, timeoutMs)) {
            if (stream == null) return null;
            return forwardUdpPayloadOverTcpStream(stream.getOutputStream(), stream.getInputStream(), udpPayload);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Handles a SOCKS5 {@code UDP ASSOCIATE} (cmd = 0x03) session using a {@link UdpDatagramForwarder}.
     */
    public static void handleSocks5UdpAssociate(
            @NonNull Socket controlSocket,
            @NonNull OutputStream controlOut,
            @NonNull InputStream controlIn,
            @NonNull UdpDatagramForwarder forwarder
    ) throws IOException {
        try (DatagramSocket udpRelay = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            udpRelay.setSoTimeout(2_000);
            int relayPort = udpRelay.getLocalPort();

            byte[] reply = new byte[]{
                    0x05, 0x00, 0x00, 0x01,
                    127, 0, 0, 1,
                    (byte) ((relayPort >> 8) & 0xFF),
                    (byte) (relayPort & 0xFF)
            };
            controlOut.write(reply);
            controlOut.flush();

            // The RFC 1928 control connection is normally silent even while
            // UDP is flowing. Count datagrams rather than TCP read timeouts.
            AtomicLong lastPacket = new AtomicLong(System.nanoTime());
            controlSocket.setSoTimeout(UDP_ASSOCIATE_IDLE_TIMEOUT_MS);
            final Thread udpWorker = new Thread(() -> {
                byte[] recvBuf = new byte[MAX_UDP_PAYLOAD_BYTES];
                java.net.SocketAddress sender = null;
                while (!controlSocket.isClosed() && !udpRelay.isClosed()) {
                    try {
                        DatagramPacket dp = new DatagramPacket(recvBuf, recvBuf.length);
                        udpRelay.receive(dp);
                        Socks5UdpPacket frame = parseSocks5UdpPacket(dp.getData(), dp.getOffset(), dp.getLength());
                        if (frame == null || frame.data.length == 0) {
                            continue;
                        }
                        if (!dp.getAddress().isLoopbackAddress()) continue;
                        // DatagramSocket.connect may discard packets already
                        // queued by the sender. Pin the source without reconnecting.
                        if (sender == null) sender = dp.getSocketAddress();
                        if (!sender.equals(dp.getSocketAddress())) continue;
                        lastPacket.set(System.nanoTime());
                        // Retain only the pinned local endpoint and the original
                        // address bytes. Do not retain the reused packet buffer
                        // or resolve an ATYP=DOMAIN through the device resolver.
                        java.net.SocketAddress endpoint = sender;
                        byte[] header = Arrays.copyOf(recvBuf, dp.getLength() - frame.data.length);
                        forwarder.accept(frame, payload -> {
                            if (udpRelay.isClosed() || controlSocket.isClosed()
                                    || payload.length > MAX_UDP_PAYLOAD_BYTES - header.length) return;
                            byte[] wrapped = Arrays.copyOf(header, header.length + payload.length);
                            System.arraycopy(payload, 0, wrapped, header.length, payload.length);
                            udpRelay.send(new DatagramPacket(wrapped, wrapped.length, endpoint));
                            lastPacket.set(System.nanoTime());
                            totalUdpRelayedPackets.incrementAndGet();
                        });
                    } catch (SocketTimeoutException ignored) {
                    } catch (Exception e) {
                        break;
                    }
                }
            }, "HevSocks5-UdpAssociateRelay");
            udpWorker.setDaemon(true);
            udpWorker.start();

            byte[] sink = new byte[16];
            try {
                while (udpWorker.isAlive() && !controlSocket.isClosed()) {
                    try {
                        if (controlIn.read(sink) == -1) break;
                    } catch (SocketTimeoutException quiet) {
                        long quietMs = (System.nanoTime() - lastPacket.get()) / 1_000_000L;
                        if (quietMs >= UDP_ASSOCIATE_IDLE_TIMEOUT_MS) break;
                    }
                }
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Handles a SOCKS5 {@code UDP ASSOCIATE} (cmd = 0x03) session on a local SOCKS5 server
     * (`SshTunnelEngine` or `OpenVpnTunnelEngine`), binding an ephemeral local UDP relay socket
     * and bridging datagrams over the tunnel until the TCP control connection closes.
     */
    public static void handleSocks5UdpAssociate(
            @NonNull Socket controlSocket,
            @NonNull InputStream controlIn,
            @NonNull OutputStream controlOut,
            @NonNull TcpStreamDialer dialer
    ) throws IOException {
        handleSocks5UdpAssociate(controlSocket, controlOut, controlIn, (destHost, destPort, payload, timeoutMs) ->
                forwardUdpPayloadOverTcpStream(dialer, destHost, destPort, payload, timeoutMs));
    }

    /**
     * Reads a burst from {@code in} into {@code buffer}, greedily coalescing immediately available
     * bytes in the kernel socket/pipe buffer (up to {@link #COALESCE_HIGH_WATERMARK}) before returning.
     *
     * @return Total number of bytes read into {@code buffer[0..return-1]}, or {@code -1} on EOF.
     */
    public static int readCoalescedBurst(@NonNull InputStream in, @NonNull byte[] buffer) throws IOException {
        return readCoalescedBurst(in, buffer, COALESCE_HIGH_WATERMARK);
    }

    public static int readCoalescedBurst(@NonNull InputStream in, @NonNull byte[] buffer, int maxCoalesceBytes) throws IOException {
        if (buffer.length == 0) return 0;
        int limit = Math.max(1, Math.min(buffer.length, maxCoalesceBytes));
        int initialReadMax = limit;
        if (in instanceof java.io.PushbackInputStream) {
            try {
                int avail = in.available();
                if (avail > 0) {
                    initialReadMax = Math.min(limit, avail);
                }
            } catch (IOException ignored) {
            }
        }
        int total = in.read(buffer, 0, initialReadMax);
        if (total <= 0) {
            return total;
        }
        boolean coalesced = false;
        while (total < limit) {
            int avail;
            try {
                avail = in.available();
            } catch (IOException ignored) {
                break;
            }
            if (avail <= 0) {
                break;
            }
            int toRead = Math.min(avail, limit - total);
            int r = in.read(buffer, total, toRead);
            if (r <= 0) {
                break;
            }
            total += r;
            coalesced = true;
        }
        if (coalesced) {
            totalCoalescedBursts.incrementAndGet();
        }
        return total;
    }

    /**
     * High-speed bidirectional/unidirectional stream pump with adaptive write coalescing
     * (inspired by {@code hev-socks5-tunnel}'s task splice loop).
     */
    public static void pumpAdaptiveCoalesced(
            @NonNull InputStream in,
            @NonNull OutputStream out,
            @Nullable AtomicLong byteCounter
    ) throws IOException {
        byte[] buf = LocalTunnelEngine.acquireRelayBuffer();
        try {
            int n;
            while ((n = readCoalescedBurst(in, buf)) != -1) {
                out.write(buf, 0, n);
                if (byteCounter != null) {
                    byteCounter.addAndGet(n);
                }
                if (in.available() <= 0) {
                    out.flush();
                }
            }
            out.flush();
        } finally {
            LocalTunnelEngine.releaseRelayBuffer(buf);
        }
    }

    /**
     * Fast in-place RFC 6455 WebSocket payload masking/unmasking using 4-byte unrolled loop.
     */
    public static void maskInPlaceFast(@NonNull byte[] buffer, int offset, int length, @NonNull byte[] maskKey4) {
        maskInPlaceFast(buffer, offset, length, maskKey4, 0);
    }

    public static void maskInPlaceFast(@NonNull byte[] buffer, int offset, int length, @NonNull byte[] maskKey4, int initialMaskOffset) {
        if (length <= 0) return;
        byte m0 = maskKey4[initialMaskOffset & 3];
        byte m1 = maskKey4[(initialMaskOffset + 1) & 3];
        byte m2 = maskKey4[(initialMaskOffset + 2) & 3];
        byte m3 = maskKey4[(initialMaskOffset + 3) & 3];

        int i = 0;
        int limit4 = length - 3;
        for (; i < limit4; i += 4) {
            int idx = offset + i;
            buffer[idx] ^= m0;
            buffer[idx + 1] ^= m1;
            buffer[idx + 2] ^= m2;
            buffer[idx + 3] ^= m3;
        }
        for (; i < length; i++) {
            buffer[offset + i] ^= maskKey4[(initialMaskOffset + i) & 3];
        }
    }

    /**
     * Convenience overload that writes a masked RFC 6455 WebSocket frame with given opcode.
     */
    public static void writeMaskedWebSocketFrameDirect(
            @NonNull OutputStream remoteOut,
            int opcode,
            @NonNull byte[] payloadBuf,
            int offset,
            int length,
            @NonNull byte[] maskKey4,
            @NonNull Object writeLock
    ) throws IOException {
        byte[] headerScratch = new byte[14];
        writeMaskedWebSocketFrameDirect(
                remoteOut,
                writeLock,
                (byte) (0x80 | (opcode & 0x0F)),
                payloadBuf,
                offset,
                length,
                maskKey4,
                headerScratch
        );
    }

    /**
     * Writes a masked RFC 6455 WebSocket frame directly to {@code remoteOut} inside {@code writeLock}
     * by masking {@code payloadBuf[offset..offset+length]} in-place and writing a stack-small 14-byte
     * header + payload without allocating a new 64 KB frame array on every chunk.
     */
    public static void writeMaskedWebSocketFrameDirect(
            @NonNull OutputStream remoteOut,
            @NonNull Object writeLock,
            byte firstByte,
            @NonNull byte[] payloadBuf,
            int offset,
            int length,
            @NonNull byte[] maskKey4,
            @NonNull byte[] headerScratch14
    ) throws IOException {
        int pos = 0;
        headerScratch14[pos++] = firstByte;
        if (length <= 125) {
            headerScratch14[pos++] = (byte) (0x80 | length);
        } else if (length <= 65535) {
            headerScratch14[pos++] = (byte) (0x80 | 126);
            headerScratch14[pos++] = (byte) ((length >> 8) & 0xFF);
            headerScratch14[pos++] = (byte) (length & 0xFF);
        } else {
            headerScratch14[pos++] = (byte) (0x80 | 127);
            long l = length;
            for (int i = 7; i >= 0; i--) {
                headerScratch14[pos + i] = (byte) (l & 0xFF);
                l >>= 8;
            }
            pos += 8;
        }
        headerScratch14[pos++] = maskKey4[0];
        headerScratch14[pos++] = maskKey4[1];
        headerScratch14[pos++] = maskKey4[2];
        headerScratch14[pos++] = maskKey4[3];

        maskInPlaceFast(payloadBuf, offset, length, maskKey4, 0);

        synchronized (writeLock) {
            remoteOut.write(headerScratch14, 0, pos);
            if (length > 0) {
                remoteOut.write(payloadBuf, offset, length);
            }
            remoteOut.flush();
        }
    }
}
