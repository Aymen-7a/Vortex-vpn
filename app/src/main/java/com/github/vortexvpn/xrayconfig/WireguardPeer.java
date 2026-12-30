package com.github.vortexvpn.xrayconfig;

public class WireguardPeer {
    public String endpoint;
    public String publicKey;
    public String preSharedKey;
    public String[] allowedIPs = new String[0];
    public static final int DEFAULT_KEEP_ALIVE_SECONDS = 25;
    public int keepAlive = DEFAULT_KEEP_ALIVE_SECONDS;
}
