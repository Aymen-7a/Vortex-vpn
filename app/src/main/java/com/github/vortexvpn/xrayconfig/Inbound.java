package com.github.vortexvpn.xrayconfig;

import java.util.Map;

public class Inbound {
    public String protocol;
    public String listen;
    public int port;
    public Map<String, Object> settings;
    public Sniffing sniffing;
    public String tag;
}
