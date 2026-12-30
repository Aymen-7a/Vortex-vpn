package com.github.vortexvpn.xrayconfig;

/**
 * Generated Xray policy for each active user level.
 */
public class LevelPolicy {
    public int handshake = 8;
    public int connIdle = 86400; // 24 hours (eliminates Xray's default 300s / 5-minute idle drop)
    // ActivityTimer.SetTimeout(0) cancels immediately. Give the remaining
    // direction time to deliver a delayed response after a TCP half-close.
    public int uplinkOnly = 120;
    public int downlinkOnly = 120;
    public boolean statsUserUplink = false;
    public boolean statsUserDownlink = false;
    public int bufferSize = 512; // 512 KB per-connection internal Xray pipe buffer for V8 throughput
}
