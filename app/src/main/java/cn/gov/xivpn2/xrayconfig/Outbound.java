package cn.gov.xivpn2.xrayconfig;

import cn.gov.xivpn2.tunnel.VortexTunnelSettings;

public class Outbound<T> {
    public String tag;
    public String protocol;
    public T settings;
    public StreamSettings streamSettings;
    public MuxSettings mux;
    public VortexTunnelSettings vortexTunnel;
}
