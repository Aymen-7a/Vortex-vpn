package com.github.vortexvpn.xrayconfig;


import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class RawHttpHeaderRequest {
    public List<String> path;
    public Map<String, String> headers = new HashMap<>(Map.of(
            "User-Agent", "Mozilla/5.0 (Android 10; Mobile; rv:128.0) Gecko/128.0 Firefox/128.0"
    ));
}
