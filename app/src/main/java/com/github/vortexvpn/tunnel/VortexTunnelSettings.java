package com.github.vortexvpn.tunnel;

import com.google.gson.annotations.Expose;

public class VortexTunnelSettings {
    @Expose
    public boolean usePayload = false;

    @Expose
    public boolean useTls = false;

    @Expose
    public String customPayload = "";

    @Expose
    public String remoteProxy = "";

    @Expose
    public String sni = "";

    @Expose
    public String tlsVersion = "Default";

    @Expose
    public boolean allowInsecure = true;

    @Expose
    public boolean mux = true;

    @Expose
    public boolean fragmentEnabled = false;

    @Expose
    public String fragmentPackets = "tlshello";

    @Expose
    public String fragmentLength = "100-200";

    @Expose
    public String fragmentInterval = "10-20";

    @Expose
    public boolean payloadFragmentation = false;

    public VortexTunnelSettings() {
    }
}
