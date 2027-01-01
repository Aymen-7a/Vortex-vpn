package com.github.vortexvpn.service.sharing;

import static org.junit.Assert.assertFalse;

import com.github.vortexvpn.BuildConfig;

import org.junit.Test;

import java.lang.reflect.Field;
import java.util.Set;

public class BuildIsolationTest {
    private static final Set<String> PRIVATE_NAMES = Set.of(
            "VORTEX_KEYSTORE_BASE64", "VORTEX_STORE_PASSWORD", "VORTEX_KEY_PASSWORD",
            "STORE_PASSWORD", "KEY_PASSWORD", "KEYSTORE_PATH", "VORTEX_LOCAL_DEBUG_PASSWORD",
            "SIGNING_KEY_BASE64", "GITHUB_TOKEN", "GH_TOKEN");

    @Test
    public void signingCredentialsStayOutsideTestProcesses() {
        for (String name : PRIVATE_NAMES) {
            assertFalse("Unexpected signing environment variable " + name,
                    System.getenv().containsKey(name));
        }
    }

    @Test
    public void appConfigurationContainsNoCredentialFields() {
        for (Field field : BuildConfig.class.getDeclaredFields()) {
            assertFalse(PRIVATE_NAMES.contains(field.getName()));
            assertFalse("VORTEX_BUILD_SECRET_HEX".equals(field.getName()));
        }
    }
}
