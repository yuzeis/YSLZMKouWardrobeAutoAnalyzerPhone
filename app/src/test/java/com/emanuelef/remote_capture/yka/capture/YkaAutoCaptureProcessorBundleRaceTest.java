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
        String stableCanonical = null;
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
            if(round == 1) {
                assertOnlyCurrentPoolPartsChanged(expected,
                        result.canonicalJson);
                stableCanonical = result.canonicalSha256;
            } else {
                Assert.assertEquals("round " + round,
                        stableCanonical, result.canonicalSha256);
            }
            byte[] wire = YkaCompactCodec.encode(
                    YkaCompactCodec.projectCanonicalJson(
                            result.canonicalJson, compactCatalog),
                    compactCatalog, null);
            Assert.assertEquals("round " + round,
                    YkaCompactCodec.projectCanonicalJson(
                            result.canonicalJson, compactCatalog),
                    YkaCompactCodec.decode(wire, dictionary));
            Assert.assertTrue("round " + round + " exceeded 10 seconds",
                    elapsedMillis <= 10_000);
            if(stableBinding == null)
                stableBinding = result.accountBindingSha256;
            else
                Assert.assertEquals("round " + round,
                        stableBinding, result.accountBindingSha256);
            System.out.println("Ver1.4-beta2 simulation " + round
                    + "/20 PASS " + elapsedMillis + " ms "
                    + result.canonicalSha256.substring(0, 12));
        }
    }

    private static void assertOnlyCurrentPoolPartsChanged(
            byte[] historicalGolden,
            String currentCanonicalJson) throws Exception {
        JsonArray historical = JsonParser.parseString(new String(
                historicalGolden, StandardCharsets.UTF_8)).getAsJsonArray();
        JsonArray current = JsonParser.parseString(
                currentCanonicalJson).getAsJsonArray();
        JsonArray currentPools = JsonParser.parseString(new String(Files.readAllBytes(
                asset("YKAPoolCatalog.json")), StandardCharsets.UTF_8))
                .getAsJsonObject().getAsJsonArray("pools");
        Assert.assertEquals(currentPools.size(), current.size());

        com.google.gson.JsonObject historicalByKey = new com.google.gson.JsonObject();
        for(int index = 0; index < historical.size(); index++) {
            JsonArray row = historical.get(index).getAsJsonArray();
            historicalByKey.add(row.get(0).getAsString(), row);
        }

        int additions = 0;
        for(int index = 0; index < current.size(); index++) {
            JsonArray newRow = current.get(index).getAsJsonArray();
            String key = newRow.get(0).getAsString();
            Assert.assertEquals(currentPools.get(index).getAsJsonObject()
                    .get("key").getAsString(), key);
            if(!historicalByKey.has(key)) {
                Assert.assertTrue("unexpected current pool " + key,
                        isCurrentSourceAddition(key));
                if(!isNewlyMapped(key))
                    Assert.assertEquals(JsonParser.parseString(key.startsWith("bg")
                            ? "[\"" + key + "\",0]" : "[\"" + key + "\",0,0]"), newRow);
                additions++;
                continue;
            }
            JsonArray oldRow = historicalByKey.get(key).getAsJsonArray();
            if(isNewlyMapped(key)) {
                // Mapped for the first time by the rev27 release; the value depends on the
                // captured account, so only the row shape is fixed.
                Assert.assertEquals("row shape of " + key, oldRow.size(), newRow.size());
            } else if("lx29".equals(key)) {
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
        Assert.assertEquals(39, additions);
    }

    private static boolean isCurrentSourceAddition(String key) {
        return "wxz30".equals(key) || "wxf30".equals(key)
                || "xmcl1".equals(key) || "xmcl2".equals(key)
                || "xmcl3".equals(key) || "xmcl4".equals(key)
                || "xmcl5".equals(key)
                || "wxz31".equals(key) || "wxf31".equals(key)
                || "lx30".equals(key) || "pp30".equals(key)
                || "mh11".equals(key) || "cl31".equals(key)
                || "bg127".equals(key) || "bg128".equals(key)
                || "bg129".equals(key) || "bg130".equals(key)
                || "bg131".equals(key) || "bg132".equals(key)
                || "lx31".equals(key) || "pp31".equals(key)
                || "cl32".equals(key)
                || "wxz32".equals(key) || "wxf32".equals(key)
                || "lx32".equals(key) || "pp32".equals(key) || "cl33".equals(key)
                || "bg133".equals(key) || "bg134".equals(key)
                || "bg135".equals(key) || "bg136".equals(key)
                || "bg137".equals(key) || "bg138".equals(key)
                || "bg139".equals(key) || "bg140".equals(key)
                || "bg141".equals(key) || "bg142".equals(key)
                || "bg143".equals(key) || "bg144".equals(key);
    }

    private static boolean isNewlyMapped(String key) {
        return "cl31".equals(key) || "bg123".equals(key) || "bg124".equals(key)
                || "bg125".equals(key) || "bg126".equals(key) || "bg130".equals(key);
    }

    private static YkaConfigBundle builtinBundle() throws Exception {
        byte[] document = Files.readAllBytes(asset("YKAConfigBuiltin.json"));
        byte[] trust = Files.readAllBytes(asset("YKAConfigTrust.json"));
        return YkaConfigVerifier.verify(document, trust,
                Instant.parse("2026-11-28T00:00:00Z").toEpochMilli(),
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
