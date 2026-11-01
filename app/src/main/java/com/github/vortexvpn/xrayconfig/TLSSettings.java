package com.github.vortexvpn.xrayconfig;

public class TLSSettings {
    public String serverName;
    public String[] alpn;
    public String fingerprint;
    public String verifyPeerCertByName;
    public String pinnedPeerCertSha256;
    public Boolean allowInsecure = true;
}
