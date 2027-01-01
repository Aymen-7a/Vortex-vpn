package com.github.vortexvpn.xrayconfig;

public class OpenVpnSettings {
    public String remoteHostPort = "";
    public String proto = "tcp";
    public String username = "";
    public String password = "";
    public String ovpnConfig = "";
    // Explicit opt-out in the editor. Older profiles may have a migrated proxyEnabled=false.
    public boolean ignoreFileProxy = false;
    public boolean customOptionsEnabled = false;
    public String customOptions = "";
}
