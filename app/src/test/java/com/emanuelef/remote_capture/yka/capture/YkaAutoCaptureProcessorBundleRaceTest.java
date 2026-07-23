package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigVerifier;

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
            "F3EB41A084FDBE4B294E46896FF58ABBE90081A6316FC7BF079655CAC0A93A90";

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
        } finally {
            executor.shutdownNow();
        }
    }

    @Test public void formalReleasePassesTwentyDeterministicSimulations()
            throws Exception {
        YkaConfigBundle bundle = builtinBundle();
        byte[] pcapng = capture();
        byte[] expected = Files.readAllBytes(latestExpectedEvidence());
        ExecutorService executor = Executors.newFixedThreadPool(2);
        String stableBinding = null;
        try {
            for(int round = 1; round <= 20; round++) {
                long started = System.nanoTime();
                YkaAutoCaptureProcessor.Result result =
                        YkaAutoCaptureProcessor.processFastest(pcapng, bundle, executor);
                long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(
                        System.nanoTime() - started);

                Assert.assertNotNull("round " + round, result);
                Assert.assertEquals("round " + round,
                        YkaAutoCaptureProcessor.SOURCE_CONFIGURATION,
                        result.analysisSource);
                Assert.assertEquals("round " + round,
                        EXPECTED_CANONICAL_SHA256, result.canonicalSha256);
                Assert.assertArrayEquals("round " + round, expected,
                        result.canonicalJson.getBytes(StandardCharsets.UTF_8));
                Assert.assertTrue("round " + round + " exceeded 10 seconds",
                        elapsedMillis <= 10_000);
                if(stableBinding == null)
                    stableBinding = result.accountBindingSha256;
                else
                    Assert.assertEquals("round " + round,
                            stableBinding, result.accountBindingSha256);
                System.out.println("Ver1.1 simulation " + round
                        + "/20 PASS " + elapsedMillis + " ms "
                        + result.canonicalSha256.substring(0, 12));
            }
        } finally {
            executor.shutdownNow();
            Assert.assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    private static YkaConfigBundle builtinBundle() throws Exception {
        byte[] document = Files.readAllBytes(asset("YKAConfigBuiltin.json"));
        byte[] trust = Files.readAllBytes(asset("YKAConfigTrust.json"));
        return YkaConfigVerifier.verify(document, trust,
                Instant.parse("2026-07-24T00:00:00Z").toEpochMilli(),
                10003, 1049, false);
    }

    private static byte[] capture() throws Exception {
        Path path = finalRuntimeEvidence();
        Assume.assumeTrue("private integration evidence is not in the source repository",
                Files.isRegularFile(path));
        return Files.readAllBytes(path);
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
        return cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260722-beta3-final")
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
        return cwd.getParent() == null ? local : cwd.getParent().resolve("evidence")
                .resolve("mumu").resolve("instance9-yslzm-20260723-rc1-256mib-race")
                .resolve("yka-auto-import.json");
    }
}
