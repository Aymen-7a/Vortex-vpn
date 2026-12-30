package com.github.vortexvpn.xrayconfig;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class TLSSettings {
    public String serverName;
    public String minVersion;
    public String maxVersion;
    public String[] alpn;
    public String fingerprint;
    public String verifyPeerCertByName;
    public String pinnedPeerCertSha256;
    public Boolean allowInsecure = true;

    /**
     * Parses a comma-separated ALPN string (e.g. {@code "h3"}, {@code "h3,h2,http/1.1"}, {@code "h2,http/1.1"})
     * into a trimmed, non-empty array of ALPN protocol tokens, or returns {@code null} if blank.
     */
    public static String[] parseAlpnCsv(String rawAlpn) {
        if (rawAlpn == null) {
            return null;
        }
        String[] parts = rawAlpn.split(",");
        List<String> cleaned = new ArrayList<>();
        for (String p : parts) {
            if (p == null) continue;
            String t = p.trim();
            if (!t.isEmpty()) {
                cleaned.add(t);
            }
        }
        return cleaned.isEmpty() ? null : cleaned.toArray(new String[0]);
    }

    /**
     * Normalizes TLS ALPN array for the given transport network while preserving user-configured {@code h3}
     * (HTTP/3 / QUIC) alongside {@code h2} and {@code http/1.1}:
     * <ul>
     *   <li>Strips null or empty string tokens so Xray never receives {@code [""]}.</li>
     *   <li>For {@code grpc}: enforces {@code ["h2"]} unless the user explicitly specified {@code h3} only.</li>
     *   <li>For {@code ws} / {@code httpupgrade}: uses {@code ["http/1.1"]} unless the user explicitly included {@code h3}.</li>
     *   <li>For {@code xhttp}, {@code tcp}, {@code hysteria}, etc.: preserves user-configured {@code h3}, {@code h2}, {@code http/1.1}.</li>
     * </ul>
     */
    public static String[] normalizeAlpnForNetwork(String network, String[] currentAlpn) {
        String net = network != null ? network.trim().toLowerCase(Locale.ROOT) : "tcp";
        List<String> cleaned = new ArrayList<>();
        boolean hasH3 = false;
        boolean hasH2 = false;
        boolean hasHttp11 = false;
        if (currentAlpn != null) {
            for (String item : currentAlpn) {
                if (item == null) continue;
                for (String sub : item.split(",")) {
                    String t = sub.trim();
                    if (t.isEmpty()) continue;
                    if ("h3".equalsIgnoreCase(t)) {
                        t = "h3";
                        hasH3 = true;
                    } else if ("h2".equalsIgnoreCase(t)) {
                        t = "h2";
                        hasH2 = true;
                    } else if ("http/1.1".equalsIgnoreCase(t)) {
                        t = "http/1.1";
                        hasHttp11 = true;
                    }
                    if (!cleaned.contains(t)) {
                        cleaned.add(t);
                    }
                }
            }
        }

        if (hasH3) {
            return cleaned.toArray(new String[0]);
        }
        if ("grpc".equals(net)) {
            return new String[]{"h2"};
        }
        if ("ws".equals(net) || "httpupgrade".equals(net)) {
            return new String[]{"http/1.1"};
        }
        if (!cleaned.isEmpty()) {
            return cleaned.toArray(new String[0]);
        }
        return null;
    }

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
