package com.github.vortexvpn.xrayconfig;

import java.util.HashMap;
import java.util.Map;

public class Policy {
    public Map<String, LevelPolicy> levels = new HashMap<>();
    public SystemPolicy system;
}

