package com.github.vortexvpn.xrayconfig;

/**
 * Xray-core per-level policy configuration (`policy.levels["0"]`).
 * Prevents Xray-core's default 300-second (5-minute) `connIdle` timeout and 1-second half-close
 * (`uplinkOnly` / `downlinkOnly`) timeouts from dropping long-lived or screen-off VPN connections.
 */
public class LevelPolicy {
    public int handshake = 8;
    public int connIdle = 86400; // 24 hours (eliminates Xray's default 300s / 5-minute idle drop)
    public int uplinkOnly = 0;   // 0 = disabled (prevents premature close when upload finishes before download)
    public int downlinkOnly = 0; // 0 = disabled (prevents premature close when download pauses)
    public boolean statsUserUplink = false;
    public boolean statsUserDownlink = false;
    public int bufferSize = 512; // 512 KB per-connection internal Xray pipe buffer for V8 throughput
}
