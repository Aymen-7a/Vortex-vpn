package com.jcraft.jsch;

/**
 * Narrow adapter for JSch 0.2.21's package-private receive-window setters.
 * Configure only unopened data channels. Session negotiation and the remote
 * peer's advertised window and packet limits stay under JSch's control.
 */
public final class VortexForwarding {
    private VortexForwarding() {}

    public static ChannelDirectTCPIP open(Session session) throws JSchException {
        ChannelDirectTCPIP channel = (ChannelDirectTCPIP) session.openChannel("direct-tcpip");
        // JSch replenishes credit below half the initial window. Its 128 KiB
        // forwarding default can stall after just 64 KiB on a mobile path.
        // This is flow control credit, not a 2 MiB allocation per channel.
        int window = 2 * 1024 * 1024;
        channel.setLocalWindowSizeMax(window);
        channel.setLocalWindowSize(window);
        channel.setLocalPacketSize(32 * 1024);
        return channel;
    }
}
