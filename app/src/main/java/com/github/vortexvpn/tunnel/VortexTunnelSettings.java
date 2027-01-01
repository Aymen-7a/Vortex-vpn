package com.github.vortexvpn.tunnel;

import com.google.gson.annotations.Expose;

public class VortexTunnelSettings {
    public static final String PAYLOAD_MODE_LEGACY = "legacy";
    public static final String PAYLOAD_MODE_ACCEPT_PAYLOADS = "acceptPayloads";

    public static boolean hasNativeHttpTransport(String network) {
        return "ws".equalsIgnoreCase(network) || "websocket".equalsIgnoreCase(network)
                || "httpupgrade".equalsIgnoreCase(network) || "xhttp".equalsIgnoreCase(network)
                || "splithttp".equalsIgnoreCase(network) || "grpc".equalsIgnoreCase(network);
    }

    @Expose
    public boolean usePayload = false;

    @Expose
    public String payloadMode = PAYLOAD_MODE_LEGACY;

    @Expose
    public boolean useProxy = false;

    @Expose
    public Boolean proxyEnabled = null;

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
    // Runtime only, for a native TLS layer delegated to the Java TCP relay.
    // The listener's HTTP preface always negotiates its own ALPN separately.
    public transient String[] streamAlpn;
    // The .ovpn file owns these CONNECT options. Never serialize them separately.
    public transient OpenVpnHttpProxy openVpnHttpProxy;

    @Expose
    public boolean allowInsecure = true;

    @Expose
    public String pinnedCertSha256 = "";

    @Expose
    public String verifyPeerCertByName = "";

    @Expose
    public boolean mux = false;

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

    /**
     * Normalizes flags and migrates legacy configurations where proxyEnabled was not explicitly stored.
     */
    public void normalizeAndMigrate() {
        if (payloadMode == null || payloadMode.trim().isEmpty()) payloadMode = PAYLOAD_MODE_LEGACY;
        if (customPayload == null) customPayload = "";
        if (remoteProxy == null) remoteProxy = "";
        if (sni == null) sni = "";
        if (tlsVersion == null || tlsVersion.trim().isEmpty()) tlsVersion = "Default";
        if (fragmentPackets == null || fragmentPackets.trim().isEmpty()) {
            fragmentPackets = "tlshello";
        } else {
            fragmentPackets = fragmentPackets.trim();
        }
        if (fragmentLength == null || fragmentLength.trim().isEmpty()) fragmentLength = "100-200";
        if (fragmentInterval == null || fragmentInterval.trim().isEmpty()) fragmentInterval = "10-20";
        if (!usePayload) {
            payloadFragmentation = false;
        }
        if (pinnedCertSha256 == null) pinnedCertSha256 = "";
        if (verifyPeerCertByName == null) verifyPeerCertByName = "";

        if (proxyEnabled != null) {
            useProxy = proxyEnabled;
        } else if (useProxy || !PAYLOAD_MODE_LEGACY.equals(payloadMode)) {
            // A saved proxy address can be an inactive draft in newer profiles.
            proxyEnabled = useProxy;
        } else {
            // Legacy config migration: previously remoteProxy was nested inside payload fields.
            // Only migrate as active proxy if remoteProxy is non-empty AND either payload was enabled
            // or neither payload nor TLS was enabled (legacy proxy-only config).
            boolean hasRemoteProxy = !remoteProxy.trim().isEmpty();
            useProxy = hasRemoteProxy && (usePayload || !useTls);
            proxyEnabled = useProxy;
        }
    }

    public boolean isPayloadActive() {
        return usePayload && customPayload != null && !customPayload.trim().isEmpty();
    }

    public boolean isAcceptPayloads() {
        return usePayload && PAYLOAD_MODE_ACCEPT_PAYLOADS.equals(payloadMode);
    }

    public boolean isProxyActive() {
        normalizeAndMigrate();
        return useProxy && remoteProxy != null && !remoteProxy.trim().isEmpty();
    }

    public boolean isTlsActive() {
        return useTls;
    }

    public boolean isFragmentActive() {
        return fragmentEnabled;
    }

    public boolean isActive() {
        return isPayloadActive() || isProxyActive() || isTlsActive() || isFragmentActive();
    }

    public boolean hasAnyConfiguredValues() {
        normalizeAndMigrate();
        return usePayload || useProxy || useTls || fragmentEnabled
                || !PAYLOAD_MODE_LEGACY.equals(payloadMode)
                || !customPayload.trim().isEmpty()
                || !remoteProxy.trim().isEmpty()
                || !sni.trim().isEmpty();
    }
}
