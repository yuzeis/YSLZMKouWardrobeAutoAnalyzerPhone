package com.emanuelef.remote_capture.yka.profile;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class YkaCompatibilityProfileTest {
    @Test public void bundledProfileSelectsLegacyPortAndVersionedParser() throws Exception {
        String json = new String(Files.readAllBytes(
                Path.of("src/main/assets/yka/YKACompatibilityProfiles.json")),
                StandardCharsets.UTF_8);
        YkaCompatibilityProfile profile = YkaCompatibilityProfile.load(json);

        Assert.assertEquals("yslzm-cn-compact-mppc-v1", profile.profileId);
        Assert.assertTrue(profile.isKnownServicePort(9227));
        Assert.assertFalse(profile.isKnownServicePort(44333));
        Assert.assertEquals("00000003", profile.catalogBundleId);
        Assert.assertEquals(3, profile.catalogBundleIdValue);
        Assert.assertEquals(1, profile.parserVersion);
    }

    @Test public void builtInFallbackIsNotPinnedToOneCatalog() {
        // The fallback candidate always runs against the verified bundle's catalogs; a
        // pinned id made it fail every time the remote config moved to a new catalog.
        YkaCompatibilityProfile builtIn = YkaCompatibilityProfile.builtIn();
        Assert.assertFalse(builtIn.bindsCatalogBundle());
        Assert.assertTrue(builtIn.isKnownServicePort(9227));
    }

    @Test(expected = IllegalArgumentException.class)
    public void loadedProfileCannotClaimTheUnboundCatalogId() throws Exception {
        String json = new String(Files.readAllBytes(
                Path.of("src/main/assets/yka/YKACompatibilityProfiles.json")),
                StandardCharsets.UTF_8)
                .replace("\"catalog_bundle_id\":\"00000003\"",
                        "\"catalog_bundle_id\":\"00000000\"");
        YkaCompatibilityProfile.load(json);
    }

    @Test(expected = IllegalArgumentException.class)
    public void unsupportedParserVersionFailsClosed() {
        String invalid = "{\"schema_version\":1,\"active_profile_id\":\"p\","
                + "\"profiles\":[{\"profile_id\":\"p\",\"service_ports\":[9227],"
                + "\"transport\":\"compact-mppc-v1\",\"parser_version\":2,"
                + "\"catalog_bundle_id\":\"1\",\"protocol_signature\":{"
                + "\"client_authentication_type_ids\":[3],"
                + "\"server_handshake_type_ids\":[1],"
                + "\"server_business_wrapper_type_ids\":[34]}}]}";
        YkaCompatibilityProfile.load(invalid);
    }

    @Test(expected = IllegalArgumentException.class)
    public void decimalOpcodeFailsClosed() throws Exception {
        JsonObject document = bundledProfileDocument();
        JsonArray invalid = new JsonArray();
        invalid.add(143.5);
        businessOpcodes(document).add("fashion_info_ack", invalid);
        YkaCompatibilityProfile.load(document.toString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void missingRequiredOpcodeFailsClosed() throws Exception {
        JsonObject document = bundledProfileDocument();
        businessOpcodes(document).remove("photo_info");
        YkaCompatibilityProfile.load(document.toString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void duplicateBusinessOpcodeFailsClosed() throws Exception {
        JsonObject document = bundledProfileDocument();
        JsonArray duplicate = new JsonArray();
        duplicate.add(576);
        businessOpcodes(document).add("photo_info", duplicate);
        YkaCompatibilityProfile.load(document.toString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void overlappingServerProtocolTypesFailClosed() throws Exception {
        JsonObject document = JsonParser.parseString(bundledProfile()).getAsJsonObject();
        JsonObject signature = document.getAsJsonArray("profiles").get(0).getAsJsonObject()
                .getAsJsonObject("protocol_signature");
        JsonArray ids = new JsonArray(); ids.add(1);
        signature.add("key_exchange_type_ids", ids);
        YkaCompatibilityProfile.load(document.toString());
    }

    private static String bundledProfile() throws Exception {
        return new String(Files.readAllBytes(
                Path.of("src/main/assets/yka/YKACompatibilityProfiles.json")),
                StandardCharsets.UTF_8);
    }

    private static JsonObject bundledProfileDocument() throws Exception {
        return JsonParser.parseString(bundledProfile()).getAsJsonObject();
    }

    private static JsonObject businessOpcodes(JsonObject document) {
        return document.getAsJsonArray("profiles").get(0).getAsJsonObject()
                .getAsJsonObject("business_opcodes");
    }
}
