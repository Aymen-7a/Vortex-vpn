package com.github.vortexvpn.xrayconfig;

import com.google.gson.JsonObject;

public class XHttpSettings {
    public String path;
    public String mode;
    public String host;
    public JsonObject extra;
    public JsonObject downloadSettings;
    // Runtime only, set after the service has redirected a payload connection to loopback.
    @com.google.gson.annotations.SerializedName("vortexPayloadRelay")
    public Boolean vortexPayloadRelay;
}
