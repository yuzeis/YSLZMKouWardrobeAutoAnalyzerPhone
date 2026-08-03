package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigVerifier;
import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonArray;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaAutoCaptureProcessorBundleRaceTest {
    private static final String EXPECTED_CANONICAL_SHA256 =
            "375D7F1380EED595319B77660DEE8704A1BBA2041C2FE9733C3583D08530BCC4";
    private static final int EXPECTED_CANONICAL_LENGTH = 9585;

    @Test public void bundleOverloadKeepsConfigurationAsPreferredCandidate()
            throws Exception {
        YkaConfigBundle bundle = builtinBundle();
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            YkaAutoCaptureProcessor.Result result =
                    YkaAutoCaptureProcessor.processFastest(capture(), bundle, executor);
            Assert.assertNotNull(result);
            Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                    result.analysisSource);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void invalidConfigurationCandidateFallsBackToContentPath()
            throws Exception {
        YkaConfigBundle bundle = builtinBundle();
        Field profile = YkaConfigBundle.class.getDeclaredField("compatibilityProfile");
        profile.setAccessible(true);
        profile.set(bundle, null);

        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            YkaAutoCaptureProcessor.Result result =
                    YkaAutoCaptureProcessor.processFastest(capture(), bundle, executor);
            Assert.assertNotNull(result);
            Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_BUILT_IN,
                    result.analysisSource);
            Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                    result.assetProvenance);
            Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_BUILT_IN,
                    result.report.get("analysis_source").getAsString());
            Assert.assertEquals(result.report.get("opcode_resolution").getAsString(),
                    result.parserMode);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void formalReleasePassesTwentyDeterministicSimulations()
            throws Exception {
        YkaConfigBundle bundle = builtinBundle();
        byte[] pcapng = capture();
        byte[] expected = Files.readAllBytes(requireEvidence(
                "yka.integration.expected", latestExpectedEvidence()));
        byte[] trust = Files.readAllBytes(asset("YKAConfigTrust.json"));
        YkaC1Dictionary dictionary = YkaC1Dictionary.load(
                Files.readAllBytes(asset("YKAC1Dictionary.json")), trust);
        YkaCompactCodec.Catalog compactCatalog = dictionary.activeCatalog();
        String stableBinding = null;
        for(int round = 1; round <= 20; round++) {
            long started = System.nanoTime();
            YkaAutoCaptureProcessor.Result result =
                    YkaAutoCaptureProcessor.process(pcapng, bundle);
            long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(
                    System.nanoTime() - started);

            Assert.assertNotNull("round " + round, result);
            Assert.assertEquals("round " + round,
                    YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                    result.analysisSource);
            Assert.assertEquals("round " + round,
                    EXPECTED_CANONICAL_SHA256, result.canonicalSha256);
            Assert.assertEquals("round " + round,
                    EXPECTED_CANONICAL_LENGTH,
                    result.canonicalJson.getBytes(StandardCharsets.UTF_8).length);
            if(round == 1)
                assertOnlyCurrentPoolPartsChanged(expected,
                        result.canonicalJson);
            byte[] wire = YkaCompactCodec.encode(
                    result.canonicalJson, compactCatalog, null,
                    dictionary.supportedCodecCount());
            Assert.assertEquals("round " + round,
                    result.canonicalJson,
                    YkaCompactCodec.decode(wire, dictionary));
            Assert.assertTrue("round " + round + " exceeded 10 seconds",
                    elapsedMillis <= 10_000);
            if(stableBinding == null)
                stableBinding = result.accountBindingSha256;
            else
                Assert.assertEquals("round " + round,
                        stableBinding, result.accountBindingSha256);
            System.out.println("Ver1.2 simulation " + round
                    + "/20 PASS " + elapsedMillis + " ms "
                    + result.canonicalSha256.substring(0, 12));
        }
    }

    private static void assertOnlyCurrentPoolPartsChanged(
            byte[] historicalGolden,
            String currentCanonicalJson) {
        JsonArray historical = JsonParser.parseString(new String(
                historicalGolden, StandardCharsets.UTF_8)).getAsJsonArray();
        JsonArray current = JsonParser.parseString(
                currentCanonicalJson).getAsJsonArray();
        Assert.assertEquals(historical.size(), current.size());
        for(int index = 0; index < current.size(); index++) {
            JsonArray oldRow = historical.get(index).getAsJsonArray();
            JsonArray newRow = current.get(index).getAsJsonArray();
            String key = oldRow.get(0).getAsString();
            Assert.assertEquals(key, newRow.get(0).getAsString());
            if("lx29".equals(key)) {
                Assert.assertEquals(JsonParser.parseString(
                        "[\"lx29\",40,0,\"\",[73,92,73,173,73,255]]"),
                        newRow);
            } else if("pp29".equals(key)) {
                Assert.assertEquals(JsonParser.parseString(
                        "[\"pp29\",40,1,\"\",[8,9,73,9,8,90]]"),
                        newRow);
            } else {
                Assert.assertEquals("unexpected row change for " + key,
                        oldRow, newRow);
            }
        }
    }

    private static YkaConfigBundle builtinBundle() throws Exception {
        byte[] document = Files.readAllBytes(asset("YKAConfigBuiltin.json"));
        byte[] trust = Files.readAllBytes(asset("YKAConfigTrust.json"));
        return YkaConfigVerifier.verify(document, trust,
                Instant.parse("2026-08-04T02:00:00Z").toEpochMilli(),
                10003, 1072, false);
    }

    private static byte[] capture() throws Exception {
        Path path = requireEvidence(
                "yka.integration.capture", finalRuntimeEvidence());
        return Files.readAllBytes(path);
    }

    private static Path requireEvidence(String property, Path fallback) {
        String override = System.getProperty(property);
        Path path = override == null || override.isBlank()
                ? fallback : Path.of(override).toAbsolutePath().normalize();
        boolean available = Files.isRegularFile(path);
        if(Boolean.getBoolean("yka.integration.requireEvidence"))
            Assert.assertTrue("required integration evidence is missing: " + path,
                    available);
        else
            Assume.assumeTrue(
                    "private integration evidence is not in the source repository",
                    available);
        return path;
    }

    private static Path asset(String name) {
        return Path.of("src/main/assets/yka", name);
    }

    private static Path finalRuntimeEvidence() {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        if(Files.exists(local))
            return local;
        Path parent = cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        if(Files.exists(parent))
            return parent;
        return cwd.getParent() == null || cwd.getParent().getParent() == null
                ? parent : cwd.getParent().getParent().resolve("YKAPhone-ver1.0-Preview")
                .resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
    }

    private static Path latestExpectedEvidence() {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260723-rc1-256mib-race")
                .resolve("yka-auto-import.json");
        if(Files.exists(local))
            return local;
        Path parent = cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260723-rc1-256mib-race")
                .resolve("yka-auto-import.json");
        if(Files.exists(parent))
            return parent;
        return cwd.getParent() == null || cwd.getParent().getParent() == null
                ? parent : cwd.getParent().getParent().resolve("YKAPhone-ver1.0-Preview")
                .resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260723-rc1-256mib-race")
                .resolve("yka-auto-import.json");
    }
}
