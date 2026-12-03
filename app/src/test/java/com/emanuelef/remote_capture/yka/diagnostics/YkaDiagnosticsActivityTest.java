package com.emanuelef.remote_capture.yka.diagnostics;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.io.File;
import java.io.StringWriter;
import java.util.Arrays;
import java.util.Locale;

@RunWith(RobolectricTestRunner.class)
public class YkaDiagnosticsActivityTest {
    @Rule public final TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test public void publicHistoryReplacesOfficialCollectorInStoredAndCurrentSessions()
            throws Exception {
        String officialHost = "official.example.test";
        String manualHost = "custom.example.test";
        String similarHost = "manual." + officialHost;
        String serviceName = "YKAPhone official diagnostic service";
        YkaDiagnosticSession stored = new YkaDiagnosticSession(
                "stored", "2026-01-01T00:00:00Z");
        stored.put("capture", "collector_host", officialHost);
        stored.recordError("transport",
                "endpoint=" + officialHost.toUpperCase(Locale.ROOT) + ":443",
                "retry\n" + officialHost + ".");
        String originalJson = stored.toJson();
        YkaDiagnosticSession historical = YkaDiagnosticSession.fromJson(originalJson);
        YkaDiagnosticSession current = new YkaDiagnosticSession();
        current.put("capture", "collector_host", manualHost);
        current.put("upload", "detail", "Retry " + similarHost + " then " + officialHost);

        StringWriter output = new StringWriter();
        YkaDiagnosticsActivity.writeDiagnostics(
                output, Arrays.asList(historical, current), officialHost, serviceName);

        JsonArray json = JsonParser.parseString(output.toString()).getAsJsonArray();
        Assert.assertEquals(2, json.size());
        JsonObject storedJson = json.get(0).getAsJsonObject();
        Assert.assertEquals("stored", storedJson.get("session_id").getAsString());
        Assert.assertEquals(serviceName, storedJson.getAsJsonObject("capture")
                .get("collector_host").getAsString());
        JsonObject errors = storedJson.getAsJsonObject("errors");
        Assert.assertEquals("endpoint=" + serviceName + ":443", errors.get("message").getAsString());
        Assert.assertEquals("retry\n" + serviceName + ".", errors.get("stack_trace").getAsString());
        JsonObject currentJson = json.get(1).getAsJsonObject();
        Assert.assertEquals(manualHost, currentJson.getAsJsonObject("capture")
                .get("collector_host").getAsString());
        Assert.assertEquals("Retry " + similarHost + " then " + serviceName,
                currentJson.getAsJsonObject("upload").get("detail").getAsString());
        Assert.assertEquals(originalJson, historical.toJson());
    }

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
