package com.emanuelef.remote_capture.yka.diagnostics;

import android.content.Context;
import android.content.ContextWrapper;

import androidx.test.core.app.ApplicationProvider;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.CaptureStats;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Collections;

@RunWith(RobolectricTestRunner.class)
public class YkaDiagnosticManagerTest {
    @Test
    public void staleAsyncSessionCannotPolluteNewDiagnosticSession() {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));

        String staleSession = YkaDiagnosticManager.start(context, settings);
        String currentSession = YkaDiagnosticManager.start(context, settings);

        Assert.assertNotEquals(staleSession, currentSession);
        Assert.assertTrue(YkaDiagnosticManager.putAllForSession(context, staleSession,
                "upload", Collections.singletonMap("state", "queued")));
        Assert.assertTrue(YkaDiagnosticManager.transitionForSession(context, staleSession,
                YkaDiagnosticState.FGS_STARTED, "late_foreground_callback"));
        Assert.assertTrue(YkaDiagnosticManager.failForSession(context, staleSession,
                "LATE_ASYNC_FAILURE", "late failure", null));
        JsonObject current = JsonParser.parseString(
                YkaDiagnosticManager.currentJson(context)).getAsJsonObject();
        Assert.assertFalse(current.has("upload"));
        Assert.assertFalse(current.has("errors"));
        Assert.assertEquals(YkaDiagnosticState.START_REQUESTED.name(),
                current.get("state").getAsString());
        JsonObject stale = JsonParser.parseString(
                YkaDiagnosticManager.currentJsonForSession(context, staleSession))
                .getAsJsonObject();
        Assert.assertEquals("queued",
                stale.getAsJsonObject("upload").get("state").getAsString());
        Assert.assertEquals("LATE_ASYNC_FAILURE",
                stale.getAsJsonObject("errors").get("type").getAsString());
    }

    @Test
    public void eachSessionKeepsOnlyItsOwnPartOfTheApplicationLog() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File log = new File(context.getCacheDir(), Log.DEFAULT_LOGGER_PATH);
        Files.write(log.toPath(), "before any session\n".getBytes(StandardCharsets.UTF_8));
        String first = YkaDiagnosticManager.start(context, null);
        append(log, "first session\n");
        String second = YkaDiagnosticManager.start(context, null);
        append(log, "second session\n");

        Assert.assertEquals("first session\n", copy(context, first));
        Assert.assertEquals("second session\n", copy(context, second));
        Assert.assertEquals("session\n", YkaSessionLog.tail(context, first, 8));
        Assert.assertEquals("", copy(context, "session-of-an-earlier-process"));

        Assert.assertTrue(YkaDiagnosticManager.failForSession(context, first,
                "LATE_ASYNC_FAILURE", "late failure", null));
        YkaDiagnosticManager.fail(context, "CURRENT_FAILURE", "failure", null);
        Assert.assertEquals("first session\n", loggedTail(context, first));
        Assert.assertEquals("second session\n", loggedTail(context, second));
    }

    private static void append(File file, String text) throws Exception {
        Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.APPEND);
    }

    private static String copy(Context context, String sessionId) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        YkaSessionLog.copyTo(context, sessionId, output);
        return output.toString("UTF-8");
    }

    private static String loggedTail(Context context, String sessionId) {
        return JsonParser.parseString(YkaDiagnosticManager.currentJsonForSession(context, sessionId))
                .getAsJsonObject().getAsJsonObject("runtime").get("app_log_tail").getAsString();
    }

    @Test
    public void clearingHistoryDoesNotRestoreClearedSessionsOrInterruptActiveCapture() {
        Context context = ApplicationProvider.getApplicationContext();
        String older = YkaDiagnosticManager.start(context, null);
        String active = YkaDiagnosticManager.start(context, null);
        YkaDiagnosticRepository history = YkaDiagnosticRepository.shared(context);
        history.clear();

        CaptureStats traffic = new CaptureStats();
        traffic.bytes_sent = 42;
        Assert.assertTrue(YkaDiagnosticManager.recordTrafficStatsForSession(
                context, active, traffic, false));
        YkaDiagnosticManager.put(context, "capture", "continued", true);
        Assert.assertFalse(YkaDiagnosticManager.putForSession(
                context, older, "upload", "state", "late"));
        Assert.assertTrue(history.snapshot().isEmpty());
        JsonObject activeDetails = JsonParser.parseString(
                YkaDiagnosticManager.currentJsonForSession(context, active)).getAsJsonObject();
        Assert.assertEquals(42, activeDetails.getAsJsonObject("traffic").get("bytes_sent").getAsInt());
        Assert.assertTrue(activeDetails.getAsJsonObject("capture").get("continued").getAsBoolean());

        String next = YkaDiagnosticManager.start(context, null);
        Assert.assertFalse(YkaDiagnosticManager.transitionForSession(
                context, active, YkaDiagnosticState.FGS_STARTED, "late_callback"));
        Assert.assertEquals(1, history.snapshot().size());
        Assert.assertEquals(next, history.latest().getSessionId());
    }

    @Test
    public void diagnosticPrivacyUsesUidScopeWithoutClaimingPackageIsolation() {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));

        YkaDiagnosticManager.start(context, settings);
        JsonObject privacy = JsonParser.parseString(
                YkaDiagnosticManager.currentJson(context)).getAsJsonObject()
                .getAsJsonObject("privacy");

        Assert.assertEquals("selected_android_uid",
                privacy.get("capture_scope").getAsString());
        Assert.assertTrue(privacy.get("shared_uid_traffic_possible").getAsBoolean());
        Assert.assertFalse(privacy.has("selected_game_only"));
    }

    @Test
    @Config(sdk = 35)
    public void oemSystemServiceFailuresCannotBlockDiagnosticStart() {
        Context base = ApplicationProvider.getApplicationContext();
        Context hostile = new ContextWrapper(base) {
            @Override public Context getApplicationContext() {
                return this;
            }

            @Override public Object getSystemService(String name) {
                if(Context.ACTIVITY_SERVICE.equals(name)
                        || Context.POWER_SERVICE.equals(name)
                        || Context.NOTIFICATION_SERVICE.equals(name))
                    throw new IllegalStateException("simulated OEM service failure: " + name);
                return super.getSystemService(name);
            }
        };

        String sessionId = YkaDiagnosticManager.start(hostile, null);
        Assert.assertNotNull(sessionId);
        Assert.assertFalse(sessionId.isEmpty());
        JsonObject value = JsonParser.parseString(
                YkaDiagnosticManager.currentJson(hostile)).getAsJsonObject();
        Assert.assertFalse(value.getAsJsonObject("compatibility")
                .get("notifications_enabled").getAsBoolean());
        Assert.assertEquals(-1L, value.getAsJsonObject("resources")
                .get("system_available_memory_bytes").getAsLong());
        Assert.assertFalse(value.getAsJsonObject("compatibility")
                .get("battery_optimization_ignored").getAsBoolean());
    }
}
