package com.github.vortexvpn.database;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.Test;

public class ProfileRenameReferenceTest {
    @Test
    public void updatesSelectedAndMatchingMembersWithoutTouchingOtherSubscriptions() {
        String config = """
                {"protocol":"proxy-group","settings":{
                  "selected":{"label":"old","subscription":"work"},
                  "proxies":[{"label":"old","subscription":"work"},{"label":"old","subscription":"personal"}],
                  "futureSetting":{"label":"old","subscription":"work"}
                }}
                """;
        JsonObject settings = JsonParser.parseString(
                ProfileReferenceRewrite.rewriteCompositeLabel(config, "old", "جديد", "work"))
                .getAsJsonObject().getAsJsonObject("settings");
        assertEquals("جديد", settings.getAsJsonObject("selected").get("label").getAsString());
        assertEquals("جديد", settings.getAsJsonArray("proxies").get(0).getAsJsonObject().get("label").getAsString());
        assertEquals("old", settings.getAsJsonArray("proxies").get(1).getAsJsonObject().get("label").getAsString());
        assertEquals("old", settings.getAsJsonObject("futureSetting").get("label").getAsString());
    }

    @Test
    public void absentSubscriptionMatchesOnlyDefaultAndInvalidConfigStaysUntouched() {
        String chain = "{\"settings\":{\"proxies\":[{\"label\":\"old\"},{\"label\":\"old\",\"subscription\":null},{}]}}";
        assertSame(chain, ProfileReferenceRewrite.rewriteCompositeLabel(chain, "old", "new", "work"));
        assertEquals("{\"settings\":{\"proxies\":[{\"label\":\"new\"},{\"label\":\"new\",\"subscription\":null},{}]}}",
                ProfileReferenceRewrite.rewriteCompositeLabel(chain, "old", "new", "none"));
        String malformed = "{ this is not JSON";
        assertSame(malformed, ProfileReferenceRewrite.rewriteCompositeLabel(malformed, "old", "new", "none"));
    }
}
