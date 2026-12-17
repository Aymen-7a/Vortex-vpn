package com.github.vortexvpn.xrayconfig;

import com.github.vortexvpn.tunnel.VortexTunnelSettings;

public class Outbound<T> {
    public String tag;
    public String protocol;
    public T settings;
    public StreamSettings streamSettings;
    public MuxSettings mux;
    public VortexTunnelSettings vortexTunnel;

    /** Keep this outbound's metadata while substituting a newly typed settings payload. */
    public <S> Outbound<S> copyWithSettings(S replacement) {
        Outbound<S> copy = new Outbound<>();
        copy.tag = tag;
        copy.protocol = protocol;
        copy.settings = replacement;
        copy.streamSettings = streamSettings;
        copy.mux = mux;
        copy.vortexTunnel = vortexTunnel;
        return copy;
    }
}
