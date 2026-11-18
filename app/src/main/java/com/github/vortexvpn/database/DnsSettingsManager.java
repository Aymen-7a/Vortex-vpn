package com.github.vortexvpn.database;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;
import com.github.vortexvpn.xrayconfig.DNSServer;
import com.github.vortexvpn.xrayconfig.XrayDNS;

/**
 * Standalone, zero-duplication DNS Configuration Manager for Vortex VPN.
 * Supports:
 * 1. DEFAULT ("افتراضي DNS" / "Default DNS" — operator default)
 * 2. GOOGLE ("Google DNS" — 8.8.8.8, 8.8.4.4)
 * 3. CLOUDFLARE ("Cloudflare DNS" — 1.1.1.1, 1.0.0.1)
 * 4. ALIBABA ("Alibaba DNS" — 223.5.5.5, 223.6.6.6)
 * 5. CUSTOM ("مخصص DNS" / "Custom DNS" — DNS 1 & DNS 2 split into 4 numeric IPv4 octets)
 */
public class DnsSettingsManager {

    public static final String PREF_DNS_MODE = "VORTEX_DNS_MODE";
    public static final String PREF_LAST_ACTIVE_DNS_MODE = "VORTEX_LAST_ACTIVE_DNS_MODE";
    public static final String PREF_CUSTOM_DNS_1 = "VORTEX_CUSTOM_DNS_1";
    public static final String PREF_CUSTOM_DNS_2 = "VORTEX_CUSTOM_DNS_2";

    public static final String GOOGLE_DNS_1 = "8.8.8.8";
    public static final String GOOGLE_DNS_2 = "8.8.4.4";

    public static final String CLOUDFLARE_DNS_1 = "1.1.1.1";
    public static final String CLOUDFLARE_DNS_2 = "1.0.0.1";

    public static final String ALIBABA_DNS_1 = "223.5.5.5";
    public static final String ALIBABA_DNS_2 = "223.6.6.6";

    public enum DnsMode {
        DEFAULT,
        GOOGLE,
        CLOUDFLARE,
        ALIBABA,
        CUSTOM;

        public static DnsMode fromName(String raw) {
            if (raw == null || raw.trim().isEmpty()) {
                return DEFAULT;
            }
            try {
                return DnsMode.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException e) {
                return DEFAULT;
            }
        }
    }

    public static DnsMode getCurrentMode(Context context) {
        if (context == null) return DnsMode.DEFAULT;
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        return DnsMode.fromName(sp != null ? sp.getString(PREF_DNS_MODE, DnsMode.DEFAULT.name()) : DnsMode.DEFAULT.name());
    }

    public static DnsMode getLastNonDefaultMode(Context context) {
        if (context == null) return DnsMode.CLOUDFLARE;
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        DnsMode mode = DnsMode.fromName(sp != null ? sp.getString(PREF_LAST_ACTIVE_DNS_MODE, DnsMode.CLOUDFLARE.name()) : DnsMode.CLOUDFLARE.name());
        return mode == DnsMode.DEFAULT ? DnsMode.CLOUDFLARE : mode;
    }

    public static boolean isQuickDnsEnabled(Context context) {
        return getCurrentMode(context) != DnsMode.DEFAULT;
    }

    /**
     * Toggles the quick DNS checkbox on the Home screen:
     * - When unchecked (false): switches to DEFAULT ("افتراضي").
     * - When checked (true): activates the last selected non-default DNS provider (defaulting to Cloudflare DNS).
     */
    public static DnsMode setQuickDnsEnabled(Context context, boolean enabled) {
        if (context == null) return DnsMode.DEFAULT;
        DnsMode targetMode = enabled ? getLastNonDefaultMode(context) : DnsMode.DEFAULT;
        String d1 = getCustomDns1(context);
        String d2 = getCustomDns2(context);
        if (targetMode == DnsMode.CUSTOM && !isValidIpv4(d1)) {
            targetMode = DnsMode.CLOUDFLARE;
        }
        saveDnsConfiguration(context, targetMode, d1, d2);
        return targetMode;
    }

    public static String getCustomDns1(Context context) {
        if (context == null) return "";
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        return sp != null ? sp.getString(PREF_CUSTOM_DNS_1, "8.8.8.8") : "8.8.8.8";
    }

    public static String getCustomDns2(Context context) {
        if (context == null) return "";
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        return sp != null ? sp.getString(PREF_CUSTOM_DNS_2, "8.8.4.4") : "8.8.4.4";
    }

    public static void saveDnsConfiguration(
            Context context,
            DnsMode mode,
            String customDns1,
            String customDns2
    ) {
        if (context == null) return;
        DnsMode safeMode = mode != null ? mode : DnsMode.DEFAULT;
        SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
        if (sp != null) {
            SharedPreferences.Editor editor = sp.edit();
            editor.putString(PREF_DNS_MODE, safeMode.name());
            if (safeMode != DnsMode.DEFAULT) {
                editor.putString(PREF_LAST_ACTIVE_DNS_MODE, safeMode.name());
            }
            if (customDns1 != null && !customDns1.trim().isEmpty()) {
                editor.putString(PREF_CUSTOM_DNS_1, customDns1.trim());
            }
            if (customDns2 != null) {
                editor.putString(PREF_CUSTOM_DNS_2, customDns2.trim());
            }
            editor.apply();
        }

        syncToDnsJsonFile(context.getFilesDir(), safeMode, customDns1, customDns2);
    }

    public static void syncToDnsJsonFile(
            File filesDir,
            DnsMode mode,
            String customDns1,
            String customDns2
    ) {
        if (filesDir == null) return;
        try {
            XrayDNS xrayDNS;
            try {
                xrayDNS = DNS.readDNSSettings(filesDir);
            } catch (Exception ignored) {
                xrayDNS = new XrayDNS();
            }
            if (xrayDNS == null) {
                xrayDNS = new XrayDNS();
            }
            if (xrayDNS.hosts == null) {
                xrayDNS.hosts = new HashMap<>();
            }
            xrayDNS.servers = new ArrayList<>();

            List<String> effectiveIps = resolveEffectiveServersForMode(mode, customDns1, customDns2);
            if (effectiveIps.isEmpty()) {
                DNSServer srv = new DNSServer();
                srv.address = CLOUDFLARE_DNS_1;
                srv.port = 53;
                srv.tag = "dns-out";
                xrayDNS.servers.add(srv);
            } else {
                for (String ip : effectiveIps) {
                    DNSServer srv = new DNSServer();
                    srv.address = ip;
                    srv.port = 53;
                    srv.tag = "dns-out";
                    xrayDNS.servers.add(srv);
                }
            }
            DNS.writeDNSSettings(filesDir, xrayDNS);
        } catch (IOException ignored) {
        }
    }

    public static List<String> getEffectiveServers(Context context) {
        DnsMode mode = getCurrentMode(context);
        return resolveEffectiveServersForMode(mode, getCustomDns1(context), getCustomDns2(context));
    }

    public static List<String> resolveEffectiveServersForMode(
            DnsMode mode,
            String customDns1,
            String customDns2
    ) {
        if (mode == null || mode == DnsMode.DEFAULT) {
            return Collections.emptyList();
        }
        switch (mode) {
            case GOOGLE:
                return Arrays.asList(GOOGLE_DNS_1, GOOGLE_DNS_2);
            case CLOUDFLARE:
                return Arrays.asList(CLOUDFLARE_DNS_1, CLOUDFLARE_DNS_2);
            case ALIBABA:
                return Arrays.asList(ALIBABA_DNS_1, ALIBABA_DNS_2);
            case CUSTOM: {
                List<String> list = new ArrayList<>(2);
                if (isValidIpv4(customDns1)) {
                    list.add(customDns1.trim());
                }
                if (isValidIpv4(customDns2) && !customDns2.trim().equals(customDns1 != null ? customDns1.trim() : "")) {
                    list.add(customDns2.trim());
                }
                if (list.isEmpty()) {
                    list.add(GOOGLE_DNS_1);
                }
                return list;
            }
            default:
                return Collections.emptyList();
        }
    }

    public static String getModeDisplayTitle(Context context, DnsMode mode) {
        if (context == null) return "DNS";
        DnsMode m = mode != null ? mode : DnsMode.DEFAULT;
        switch (m) {
            case DEFAULT:
                return context.getString(R.string.dns_mode_default_short);
            case GOOGLE:
                return context.getString(R.string.dns_mode_google_title);
            case CLOUDFLARE:
                return context.getString(R.string.dns_mode_cloudflare_title);
            case ALIBABA:
                return context.getString(R.string.dns_mode_alibaba_title);
            case CUSTOM:
                return context.getString(R.string.dns_mode_custom_title);
            default:
                return context.getString(R.string.dns_mode_default_short);
        }
    }

    public static String getCheckboxLabel(Context context) {
        if (context == null) return "DNS";
        DnsMode mode = getCurrentMode(context);
        return context.getString(R.string.dns_checkbox_format, getModeDisplayTitle(context, mode));
    }

    /**
     * Validates 4 numeric octet strings (each 0..255) and returns canonical "a.b.c.d", or null if invalid.
     */
    public static String validateAndJoinOctets(String o1, String o2, String o3, String o4) {
        int[] vals = new int[4];
        String[] parts = new String[]{o1, o2, o3, o4};
        for (int i = 0; i < 4; i++) {
            if (parts[i] == null) return null;
            String trimmed = parts[i].trim();
            if (trimmed.isEmpty() || trimmed.length() > 3) return null;
            try {
                int v = Integer.parseInt(trimmed);
                if (v < 0 || v > 255) return null;
                vals[i] = v;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return vals[0] + "." + vals[1] + "." + vals[2] + "." + vals[3];
    }

    public static boolean isValidIpv4(String ip) {
        if (ip == null) return false;
        String[] parts = ip.trim().split("\\.", -1);
        if (parts.length != 4) return false;
        return validateAndJoinOctets(parts[0], parts[1], parts[2], parts[3]) != null;
    }

    public static String[] splitIpv4ToOctets(String ip) {
        if (ip != null) {
            String[] parts = ip.trim().split("\\.", -1);
            if (parts.length == 4 && validateAndJoinOctets(parts[0], parts[1], parts[2], parts[3]) != null) {
                return new String[]{parts[0].trim(), parts[1].trim(), parts[2].trim(), parts[3].trim()};
            }
        }
        return new String[]{"", "", "", ""};
    }
}
