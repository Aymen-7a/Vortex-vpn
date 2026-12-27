package com.github.vortexvpn.xrayconfig;

import com.google.gson.annotations.SerializedName;

public class GRPCSettings {
    public String authority;
    public String serviceName;
    public boolean multiMode;
    @SerializedName("idle_timeout") public Integer idleTimeout;
    @SerializedName("health_check_timeout") public Integer healthCheckTimeout;
    @SerializedName("permit_without_stream") public Boolean permitWithoutStream;
}
