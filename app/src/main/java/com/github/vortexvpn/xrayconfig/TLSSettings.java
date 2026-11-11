package com.github.vortexvpn.xrayconfig;

public class TLSSettings {
    public String serverName;
    public String[] alpn;
    public String fingerprint;
    public String verifyPeerCertByName;
    public String pinnedPeerCertSha256;
    public Boolean allowInsecure = true;

    /**
     * Migrates the deprecated Xray {@code allowInsecure} flag to {@code pinnedPeerCertSha256} (pcs)
     * and {@code verifyPeerCertByName} (vcn), and removes {@code allowInsecure} so it is omitted
     * from serialized VTX core JSON outbound stream settings.
     */
    public void migrateAllowInsecureToPcsAndVcn(String fallbackHost) {
        boolean insecureEnabled = (allowInsecure == null || Boolean.TRUE.equals(allowInsecure));
        if (insecureEnabled) {
            if (pinnedPeerCertSha256 == null) {
                pinnedPeerCertSha256 = "";
            }
            if (verifyPeerCertByName == null || verifyPeerCertByName.trim().isEmpty()) {
                if (serverName != null && !serverName.trim().isEmpty()) {
                    verifyPeerCertByName = serverName.trim();
                } else if (fallbackHost != null && !fallbackHost.trim().isEmpty()) {
                    verifyPeerCertByName = fallbackHost.trim();
                } else {
                    verifyPeerCertByName = "";
                }
            }
        }
        this.allowInsecure = null;
    }
}
