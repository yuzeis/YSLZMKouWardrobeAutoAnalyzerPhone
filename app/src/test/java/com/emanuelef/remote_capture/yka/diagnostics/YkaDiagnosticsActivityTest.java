package com.emanuelef.remote_capture.yka.diagnostics;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.io.File;

@RunWith(RobolectricTestRunner.class)
public class YkaDiagnosticsActivityTest {
    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test public void shareCleanupOnlyRemovesOlderDiagnosticCopies() throws Exception {
        File older = temporaryFolder.newFile("YKAPhone-diagnostics-old.json");
        File newer = temporaryFolder.newFile("YKAPhone-diagnostics-new.json");
        File analysis = temporaryFolder.newFile("YKAPhone-analysis-report-untouched.json");
        File directory = temporaryFolder.getRoot();
        Assert.assertTrue(older.setLastModified(1_700_000_000_000L));
        Assert.assertTrue(newer.setLastModified(1_700_000_060_000L));

        YkaDiagnosticsActivity.retainShareFiles(directory, 1);
        Assert.assertFalse(older.exists());
        Assert.assertTrue(newer.exists());
        Assert.assertTrue(analysis.exists());

        YkaDiagnosticsActivity.retainShareFiles(directory, 0);
        Assert.assertFalse(newer.exists());
        Assert.assertTrue(analysis.exists());
    }
}
