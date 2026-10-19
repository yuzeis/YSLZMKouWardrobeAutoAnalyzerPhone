package com.emanuelef.remote_capture.yka.capture;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class YkaAutoCaptureProcessorRaceIntegrationTest {
    @Test public void realLoginCaptureProducesGoldenWithinFiveSeconds() throws Exception {
        Path evidence = finalRuntimeEvidence();
        Assume.assumeTrue("private integration evidence is not in the source repository",
                Files.isRegularFile(evidence));
        byte[] pcapng = Files.readAllBytes(evidence);
        ExecutorService candidates = Executors.newFixedThreadPool(2);
        long started = System.nanoTime();
        YkaAutoCaptureProcessor.Result result;
        try {
            result = YkaAutoCaptureProcessor.processFastest(pcapng,
                    asset("YKAPoolCatalog.json"),
                    asset("YKACompactCatalog.json"),
                    asset("YKACompatibilityProfiles.json"),
                    candidates);
        } finally {
            candidates.shutdownNow();
        }
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        Assert.assertNotNull(result);
        Assert.assertEquals(
                "0D5BA195F0D939D2E3C02625104C2AEEA75323F2CDFC17CBED9912B8C98EA3E7",
                result.canonicalSha256);
        Assert.assertTrue(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION.equals(
                result.analysisSource)
                || YkaAutoCaptureProcessor.SOURCE_BUILT_IN.equals(
                result.analysisSource));
        Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                result.assetProvenance);
        Assert.assertEquals(result.analysisSource,
                result.report.get("analysis_source").getAsString());
        Assert.assertTrue("analysis took " + elapsedMillis + " ms",
                elapsedMillis < 5000);
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka", name)),
                StandardCharsets.UTF_8);
    }

    private static Path finalRuntimeEvidence() {
        String override = System.getProperty("yka.integration.capture");
        if(override != null && !override.isBlank())
            return Path.of(override).toAbsolutePath().normalize();
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        if(Files.isRegularFile(local))
            return local;
        if(cwd.getParent() == null)
            return local;
        Path parent = cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        if(Files.isRegularFile(parent))
            return parent;
        Path projectRoot = cwd.getParent().getParent();
        if(projectRoot == null)
            return parent;
        return projectRoot.resolve("YKAPhone-ver1.0-Preview")
                .resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
    }
}
