package com.emanuelef.remote_capture.yka.capture;

import com.emanuelef.remote_capture.yka.pipeline.YkaCaptureAnalyzer;

import org.junit.Assert;
import org.junit.Test;

import java.io.File;
import java.util.Random;

public class YkaWindowDigestTest {
    @Test public void growingPrefixesMatchAFullHashOfTheSameBytes() {
        byte[] window = new byte[256 * 1024];
        new Random(20261202L).nextBytes(window);
        YkaWindowDigest digest = new YkaWindowDigest();
        File file = new File("window-a.pcapng");
        for(int length : new int[]{0, 1, 4096, 4096, 70_000, window.length})
            Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(window, length),
                    digest.sha256(file, window, length));
    }

    @Test public void anotherWindowOrAShorterPrefixStartsOver() {
        byte[] first = new byte[64 * 1024];
        byte[] second = new byte[64 * 1024];
        new Random(1L).nextBytes(first);
        new Random(2L).nextBytes(second);
        YkaWindowDigest digest = new YkaWindowDigest();
        File a = new File("window-a.pcapng");
        File b = new File("window-b.pcapng");

        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(first, 40_000),
                digest.sha256(a, first, 40_000));
        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(second, 50_000),
                digest.sha256(b, second, 50_000));
        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(second, 10_000),
                digest.sha256(b, second, 10_000));
        Assert.assertEquals(YkaCaptureAnalyzer.captureSha256(second, second.length),
                digest.sha256(b, second, second.length));
    }
}
