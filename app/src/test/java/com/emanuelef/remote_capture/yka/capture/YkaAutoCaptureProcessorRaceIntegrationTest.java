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
                "F3EB41A084FDBE4B294E46896FF58ABBE90081A6316FC7BF079655CAC0A93A90",
                result.canonicalSha256);
        Assert.assertEquals(YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                result.analysisSource);
        Assert.assertTrue("analysis took " + elapsedMillis + " ms",
                elapsedMillis < 5000);
    }

    private static String asset(String name) throws Exception {
        return new String(Files.readAllBytes(Path.of("src/main/assets/yka", name)),
                StandardCharsets.UTF_8);
    }

    private static Path finalRuntimeEvidence() {
        Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        Path local = cwd.resolve("evidence").resolve("mumu")
                .resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
        if(Files.exists(local))
            return local;
        return cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260722-beta3-final")
                .resolve("archive").resolve("superseded-runtime-runs")
                .resolve("runtime-final").resolve("YKAPhone-live-final.pcapng");
    }
}
