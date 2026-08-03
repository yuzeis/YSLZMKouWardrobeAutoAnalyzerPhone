package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;

public class YkaAutoCaptureStoreTest {
    @Test public void verifiedArtifactsBindAccountCanonicalAndJ1() throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        warnings.add("visible warning");
        JsonObject metadata = metadata(canonical, j1, warnings.size());

        YkaAutoCaptureStore.VerifiedArtifacts verified =
                YkaAutoCaptureStore.verifyArtifacts(canonical, j1, warnings, metadata);
        Assert.assertEquals("100000000000001", verified.accountId);
        Assert.assertEquals(canonical, verified.canonicalJson);
        Assert.assertEquals(YkaExportCodec.sha256Utf8(canonical),
                verified.canonicalSha256);
    }

    @Test public void modifiedArtifactOrBindingFailsClosed() throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);

        assertRejected("[0]", j1, warnings, metadata);
        JsonObject badBinding = metadata.deepCopy();
        badBinding.addProperty("account_binding_sha256", "0".repeat(64));
        assertRejected(canonical, j1, warnings, badBinding);
    }

    @Test public void multipleAuthenticationFrameTypesSurvivePersistentHandoff()
            throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        JsonObject identity = metadata.getAsJsonObject("account_identity");
        identity.remove("authentication_frame_type");
        JsonArray frameTypes = new JsonArray();
        frameTypes.add(3);
        frameTypes.add(82);
        identity.add("authentication_frame_types", frameTypes);

        YkaAutoCaptureStore.VerifiedArtifacts verified =
                YkaAutoCaptureStore.verifyArtifacts(canonical, j1, warnings, metadata);
        Assert.assertEquals(canonical, verified.canonicalJson);
    }

    @Test public void shiftedAuthenticationOpcodeDoesNotBreakPersistentHandoff()
            throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        JsonObject identity = metadata.getAsJsonObject("account_identity");
        JsonArray frameTypes = new JsonArray();
        frameTypes.add(82);
        identity.add("authentication_frame_types", frameTypes);

        YkaAutoCaptureStore.verifyArtifacts(canonical, j1, warnings, metadata);
    }

    @Test public void legacyAuthenticationFrameTypeIsRejected()
            throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        JsonObject identity = metadata.getAsJsonObject("account_identity");
        identity.addProperty("authentication_frame_type", 3);
        JsonArray frameTypes = new JsonArray();
        frameTypes.add(3);
        frameTypes.add(82);
        identity.add("authentication_frame_types", frameTypes);

        assertRejected(canonical, j1, warnings, metadata);
    }

    @Test public void invalidAuthenticationFrameTypeMetadataFailsClosed()
            throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        JsonObject identity = metadata.getAsJsonObject("account_identity");
        identity.remove("authentication_frame_type");
        identity.add("authentication_frame_types", new JsonArray());
        assertRejected(canonical, j1, warnings, metadata);

        JsonArray duplicateTypes = new JsonArray();
        duplicateTypes.add(3);
        duplicateTypes.add(3);
        identity.add("authentication_frame_types", duplicateTypes);
        assertRejected(canonical, j1, warnings, metadata);

        JsonArray mismatchedTypes = new JsonArray();
        mismatchedTypes.add(3);
        mismatchedTypes.add(82);
        identity.add("authentication_frame_types", mismatchedTypes);
        identity.addProperty("authentication_frame_type", 99);
        assertRejected(canonical, j1, warnings, metadata);
    }

    @Test public void schema1CaptureMetadataIsRejected() {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        metadata.addProperty("schema_version", 1);
        assertRejected(canonical, j1, warnings, metadata);
    }

    @Test public void schema3UnboundWardrobeMetadataIsAccepted() throws Exception {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        String canonicalSha = YkaExportCodec.sha256Utf8(canonical);
        String j1Sha = YkaExportCodec.sha256Utf8(j1);
        JsonObject identity = new JsonObject();
        identity.addProperty("status", "observed_absent");
        identity.addProperty("observation_count", 0);
        identity.addProperty("unique_identity_count", 0);
        JsonObject metadata = metadata(canonical, j1, 0);
        metadata.addProperty("schema_version", 3);
        metadata.addProperty("account_id", "");
        metadata.addProperty("binding_mode", YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY);
        metadata.addProperty("account_binding_sha256",
                YkaAutoCaptureProcessor.wardrobeBindingSha256(canonicalSha, j1Sha));
        metadata.addProperty("export_binding_sha256",
                YkaAutoCaptureProcessor.wardrobeBindingSha256(canonicalSha, j1Sha));
        metadata.add("account_identity", identity);

        YkaAutoCaptureStore.VerifiedArtifacts verified =
                YkaAutoCaptureStore.verifyArtifacts(canonical, j1, warnings, metadata);
        Assert.assertEquals("", verified.accountId);
        Assert.assertEquals(YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY,
                verified.bindingMode);
    }

    @Test public void schema3UnboundWardrobeRejectsIdentityFields() {
        String canonical = "[]";
        String j1 = YkaExportCodec.encodeJ1(canonical);
        ArrayList<String> warnings = new ArrayList<>();
        JsonObject metadata = metadata(canonical, j1, 0);
        metadata.addProperty("schema_version", 3);
        metadata.addProperty("account_id", "");
        metadata.addProperty("binding_mode", YkaAutoCaptureProcessor.BINDING_WARDROBE_ONLY);
        String binding = YkaAutoCaptureProcessor.wardrobeBindingSha256(
                YkaExportCodec.sha256Utf8(canonical), YkaExportCodec.sha256Utf8(j1));
        metadata.addProperty("account_binding_sha256", binding);
        metadata.addProperty("export_binding_sha256", binding);
        JsonObject identity = new JsonObject();
        identity.addProperty("status", "observed_absent");
        identity.addProperty("observation_count", 0);
        identity.addProperty("unique_identity_count", 0);
        identity.addProperty("fingerprint_sha256", "A".repeat(64));
        metadata.add("account_identity", identity);
        assertRejected(canonical, j1, warnings, metadata);
    }

    @Test public void warningJsonRoundTripPreservesNewlinesAndEmptyItems()
            throws Exception {
        ArrayList<String> warnings = new ArrayList<>();
        warnings.add("line one\nline two");
        warnings.add("");
        warnings.add(" trailing ");
        Assert.assertEquals(warnings, YkaAutoCaptureStore.decodeWarnings(
                YkaAutoCaptureStore.encodeWarnings(warnings)));
    }

    @Test public void lineBasedWarningPayloadIsRejected() {
        Assert.assertThrows(IOException.class, () ->
                YkaAutoCaptureStore.decodeWarnings("first\nsecond"));
    }

    private static JsonObject metadata(String canonical, String j1, int warningCount) {
        String canonicalSha = YkaExportCodec.sha256Utf8(canonical);
        String j1Sha = YkaExportCodec.sha256Utf8(j1);
        String fingerprint = "A".repeat(64);
        JsonObject identity = new JsonObject();
        identity.addProperty("status", "observed_present");
        identity.addProperty("evidence_strength", "framed_client_authentication");
        identity.addProperty("account_id", "100000000000001");
        identity.addProperty("fingerprint_sha256", fingerprint);
        identity.addProperty("observation_count", 1);
        JsonArray frameTypes = new JsonArray(); frameTypes.add(3);
        identity.add("authentication_frame_types", frameTypes);

        JsonObject metadata = new JsonObject();
        metadata.addProperty("schema_version", 2);
        metadata.addProperty("account_id", "100000000000001");
        metadata.addProperty("canonical_json_sha256", canonicalSha);
        metadata.addProperty("j1_sha256", j1Sha);
        metadata.addProperty("account_binding_sha256",
                YkaAutoCaptureProcessor.accountBindingSha256(
                        fingerprint, canonicalSha, j1Sha));
        metadata.addProperty("warning_count", warningCount);
        metadata.addProperty("parser_mode", "profile");
        metadata.addProperty("asset_provenance",
                YkaAutoCaptureProcessor.SOURCE_CONFIGURATION);
        metadata.addProperty("config_id", "fixture-config-v2");
        metadata.addProperty("config_version", 2);
        metadata.addProperty("config_payload_sha256", "B".repeat(64));
        metadata.addProperty("dictionary_id", "fixture-dictionary-v2");
        metadata.addProperty("dictionary_version", 2);
        metadata.addProperty("dictionary_payload_sha256", "C".repeat(64));
        metadata.add("account_identity", identity);
        return metadata;
    }

    private static void assertRejected(String canonical, String j1,
                                       ArrayList<String> warnings,
                                       JsonObject metadata) {
        Assert.assertThrows(IOException.class, () ->
                YkaAutoCaptureStore.verifyArtifacts(canonical, j1, warnings, metadata));
    }
}
