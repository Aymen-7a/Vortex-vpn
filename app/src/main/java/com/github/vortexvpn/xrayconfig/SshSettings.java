package com.github.vortexvpn.xrayconfig;

public class SshSettings {
    public String hostPort = "";
    public String username = "";
    public String hostKeySha256 = "";
    public String password = "";

    /** Empty means no configured pin. Malformed imports must not silently become unpinned. */
    public static boolean validHostKey(String value) {
        return value == null || value.isEmpty() || value.trim().matches("(?:SHA256:)?[A-Za-z0-9+/]{43}=?");
    }
}
