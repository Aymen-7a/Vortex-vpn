package com.github.vortexvpn.xrayconfig;

import com.google.gson.annotations.SerializedName;
import com.google.gson.JsonObject;


public class StreamSettings {
    public String network;
    public String security;
    public WsSettings wsSettings;
    @SerializedName(value = "httpupgradeSettings", alternate = {"httpUpgradeSettings"})
    public HttpUpgradeSettings httpupgradeSettings;
    public TLSSettings tlsSettings;
    public RealitySettings realitySettings;
    @SerializedName(value = "xHttpSettings", alternate = {"xhttpSettings", "splithttpSettings", "splitHttpSettings"})
    public XHttpSettings xHttpSettings;
    public RawSettings rawSettings;
    public Sockopt sockopt;
    public KcpSettings kcpSettings;
    public GRPCSettings grpcSettings;
    public HysteriaTransportSettings hysteriaSettings;
    public JsonObject finalmask;
}
