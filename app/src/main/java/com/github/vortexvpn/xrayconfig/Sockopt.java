package com.github.vortexvpn.xrayconfig;

public class Sockopt {
    public String dialerProxy;
    public Integer tcpKeepAliveInterval;
    public Integer tcpKeepAliveIdle;
    public Integer tcpUserTimeout;
    public Boolean tcpFastOpen;
    public Boolean tcpNoDelay;

    public static Sockopt createV8Default() {
        Sockopt s = new Sockopt();
        s.tcpKeepAliveIdle = 8;
        s.tcpKeepAliveInterval = 4;
        s.tcpUserTimeout = 20000;
        s.tcpFastOpen = true;
        s.tcpNoDelay = true;
        return s;
    }
}

