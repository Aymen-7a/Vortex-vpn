package com.github.vortexvpn.xrayconfig;

import com.github.vortexvpn.tunnel.VortexTunnelSettings;

public class Outbound<T> {
    public String tag;
    public String protocol;
    public T settings;
    public StreamSettings streamSettings;
    public MuxSettings mux;
    public VortexTunnelSettings vortexTunnel;
}
