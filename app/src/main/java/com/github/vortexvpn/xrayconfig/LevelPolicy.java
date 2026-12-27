package com.github.vortexvpn.xrayconfig;

/**
 * Xray-core per-level policy configuration (`policy.levels["0"]`).
 * Prevents Xray-core's default 300-second (5-minute) `connIdle` timeout and 1-second half-close
 * (`uplinkOnly` / `downlinkOnly`) timeouts from dropping long-lived or screen-off VPN connections.
 */
public class LevelPolicy {
    public int handshake = 8;
    public int connIdle = 86400; // 24 hours (eliminates Xray's default 300s / 5-minute idle drop)
    // Xray's inactivity timer cancels immediately for zero. Give the open
    // direction time to drain after a half-close, without retaining it forever.
    public int uplinkOnly = 120;
    public int downlinkOnly = 120;
    public boolean statsUserUplink = false;
    public boolean statsUserDownlink = false;
    public int bufferSize = 512; // 512 KB per-connection internal Xray pipe buffer for V8 throughput
}
