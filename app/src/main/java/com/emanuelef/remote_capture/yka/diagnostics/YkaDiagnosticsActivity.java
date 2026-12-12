package com.emanuelef.remote_capture.yka.diagnostics;

import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;
import com.emanuelef.remote_capture.yka.export.YkaShareFiles;
import com.emanuelef.remote_capture.yka.upload.YkaCollectorEndpoint;
import com.emanuelef.remote_capture.yka.upload.YkaUploadDisclosureDialog;
import com.emanuelef.remote_capture.yka.upload.YkaUploadService;
import com.google.gson.Gson;
import com.google.gson.stream.JsonWriter;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Viewer for the bounded, user-copyable YKA diagnostic history. */
public final class YkaDiagnosticsActivity extends BaseActivity {
    private static final String TAG = "YkaDiagnosticsActivity";
    // Five sessions with full log tails reach ~1.6 MB; a TextView that large stalls the UI.
    static final int MAX_DISPLAY_CHARS = 200_000;
    private static final String SHARE_PREFIX = "YKAPhone-diagnostics-";
    private static final String SHARE_SUFFIX = ".json";
    private static final Gson GSON = new Gson();
    private static final Pattern DOMAIN_NAME = Pattern.compile(
            "(?<![A-Za-z0-9-])[A-Za-z0-9-]++(?:\\.[A-Za-z0-9-]++)++");
    // Serialize viewer operations even when Android recreates the activity during a clear.
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-diagnostics-viewer");
        thread.setDaemon(true);
        return thread;
    });

    private TextView content;
    private TextView renewUpload;
    private View[] actions;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_yka_diagnostics);
        displayBackAction();
        content = findViewById(R.id.yka_diagnostics_content);
        View refresh = findViewById(R.id.yka_diagnostics_refresh);
        View copy = findViewById(R.id.yka_diagnostics_copy);
        View share = findViewById(R.id.yka_diagnostics_share);
        View clear = findViewById(R.id.yka_diagnostics_clear);
        renewUpload = findViewById(R.id.yka_diagnostics_renew_upload);
        actions = new View[]{refresh, copy, share, clear, renewUpload};
        refresh.setOnClickListener(v -> render());
        copy.setOnClickListener(v -> copy());
        share.setOnClickListener(v -> chooseShare());
        clear.setOnClickListener(v -> clear());
        render();
    }

    private YkaDiagnosticRepository repository() {
        return YkaDiagnosticRepository.shared(getApplicationContext());
    }

    private String diagnosticsJson() throws IOException {
        StringWriter writer = new StringWriter();
        writeDiagnostics(writer);
        return writer.toString();
    }

    private void writeDiagnostics(Writer writer) throws IOException {
        writeDiagnostics(writer, repository().snapshot(), Prefs.YKA_REMOTE_COLLECTOR_HOST,
                getString(R.string.yka_official_diagnostic_service));
    }

    static void writeDiagnostics(Writer writer, Iterable<YkaDiagnosticSession> sessions,
                                 @Nullable String officialHost, String officialServiceName)
            throws IOException {
        // Match decoded fields so JSON escaping of newlines and punctuation cannot hide a host.
        JsonWriter publicJson = new JsonWriter(writer) {
            @Override
            public JsonWriter name(String name) throws IOException {
                return super.name(replaceOfficialHosts(name, officialHost, officialServiceName));
            }

            @Override
            public JsonWriter value(String value) throws IOException {
                return super.value(value == null ? null
                        : replaceOfficialHosts(value, officialHost, officialServiceName));
            }
        };
        publicJson.setIndent("  ");
        publicJson.beginArray();
        for (YkaDiagnosticSession session : sessions) {
            GSON.toJson(session.toMap(), Map.class, publicJson);
        }
        publicJson.endArray();
    }

    private static String replaceOfficialHosts(String value, @Nullable String officialHost,
                                               String officialServiceName) {
        Matcher domains = DOMAIN_NAME.matcher(value);
        StringBuilder result = null;
        int end = 0;
        while (domains.find()) {
            String host = domains.group();
            if (!host.equalsIgnoreCase(officialHost) && !YkaCollectorEndpoint.isRetiredHostname(host))
                continue;
            if (result == null) result = new StringBuilder(value.length());
            result.append(value, end, domains.start()).append(officialServiceName);
            end = domains.end();
        }
        return result == null ? value : result.append(value, end, value.length()).toString();
    }

    private void render() {
        runTask(() -> {
            String display = displayText(diagnosticsJson(),
                    getString(R.string.yka_diagnostics_truncated));
            YkaUploadService.RetainedUpload retained = YkaUploadService.nextUploadForReview(this);
            return () -> {
                content.setText(display);
                showRetainedUpload(retained);
                if(repository().persistenceFailed())
                    Utils.showToastLong(this, R.string.yka_diagnostics_write_failed);
            };
        });
    }

    private void showRetainedUpload(@Nullable YkaUploadService.RetainedUpload retained) {
        renewUpload.setVisibility(retained == null ? View.GONE : View.VISIBLE);
        if(retained == null) {
            renewUpload.setOnClickListener(null);
            return;
        }
        renewUpload.setText(retained.migrating ? R.string.yka_diagnostics_renew_upload
                : R.string.yka_diagnostics_resume_upload);
        YkaCollectorEndpoint receiver = retained.receiver;
        boolean official = receiver.hostname().equalsIgnoreCase(Prefs.YKA_REMOTE_COLLECTOR_HOST)
                && receiver.port() == Prefs.YKA_REMOTE_COLLECTOR_PORT;
        renewUpload.setOnClickListener(v -> YkaUploadDisclosureDialog.show(this,
                receiver.hostname(), receiver.port(), official,
                getString(retained.migrating ? R.string.yka_diagnostics_renew_session
                        : R.string.yka_diagnostics_resume_session, retained.sessionId),
                () -> renew(retained, System.currentTimeMillis()), () -> {}));
    }

    private void renew(YkaUploadService.RetainedUpload retained, long acceptedAt) {
        runTask(() -> {
            boolean queued = YkaUploadService.authorizeRetainedUpload(this, retained, acceptedAt);
            YkaUploadService.RetainedUpload next = YkaUploadService.nextUploadForReview(this);
            return () -> {
                showRetainedUpload(next);
                Utils.showToastLong(this, queued ? R.string.yka_diagnostics_renew_queued
                        : R.string.yka_diagnostics_renew_changed);
            };
        });
    }

    static String displayText(String json, String truncatedNotice) {
        if (json.length() <= MAX_DISPLAY_CHARS) return json;
        return json.substring(0, MAX_DISPLAY_CHARS) + "\n\n" + truncatedNotice;
    }

    private void copy() {
        runTask(() -> {
            String json = diagnosticsJson();
            return () -> {
                if(!YkaClipboard.fitsInline(json))
                    Utils.showToastLong(this, R.string.yka_copy_too_large);
                else if (YkaClipboard.writeCode(this, getString(R.string.yka_diagnostics_title), json))
                    Utils.showToast(this, R.string.yka_diagnostics_copied);
                else
                    Utils.showToastLong(this, R.string.error);
            };
        });
    }

    private void clear() {
        content.setText("[]");
        runTask(() -> {
            YkaDiagnosticRepository history = repository();
            history.clear();
            try {
                retainShareFiles(YkaShareFiles.directory(this), 0);
            } finally {
                history.flush();
            }
            return () -> content.setText("[]");
        });
    }

    private void chooseShare() {
        runTask(() -> {
            YkaDiagnosticSession latest = repository().latest();
            if(latest == null) return () -> Utils.showToast(this, R.string.no_data);
            String preview = latest.summary();
            int size = preview.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
            return () -> new AlertDialog.Builder(this)
                    .setTitle(R.string.yka_diagnostics_share)
                    .setMessage(getString(R.string.yka_diagnostics_preview, size) + "\n\n" + preview)
                    .setPositiveButton(R.string.yka_diagnostics_share_summary, (dialog, which) ->
                            share(writer -> writer.write(preview)))
                    .setNeutralButton(R.string.yka_diagnostics_share_history, (dialog, which) ->
                            share(this::writeDiagnostics))
                    .setNegativeButton(R.string.cancel_action, null)
                    .show();
        });
    }

    /** Pin the summary to the exact preview. Full history still streams directly to a file. */
    private void share(YkaShareFiles.ContentWriter contents) {
        runTask(() -> {
            Uri uri = YkaShareFiles.write(this, SHARE_PREFIX, SHARE_SUFFIX,
                    contents);
            return () -> startActivity(YkaShareFiles.chooser(uri,
                    "application/json", getString(R.string.yka_diagnostics_title)));
        });
    }

    static void retainShareFiles(File directory, int retain) throws IOException {
        YkaShareFiles.retain(directory, SHARE_PREFIX, SHARE_SUFFIX, retain);
    }

    private void runTask(Callable<Runnable> operation) {
        setActionsEnabled(false);
        WORKER.execute(() -> {
            Runnable result;
            try {
                result = operation.call();
            } catch (Exception error) {
                Log.w(TAG, "Diagnostic history operation failed: " + error);
                result = () -> Utils.showToastLong(this, R.string.error);
            }
            Runnable showResult = result;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                try {
                    showResult.run();
                } catch (RuntimeException error) {
                    Log.w(TAG, "Could not present diagnostic history: " + error);
                    Utils.showToastLong(this, R.string.error);
                } finally {
                    setActionsEnabled(true);
                }
            });
        });
    }

    private void setActionsEnabled(boolean enabled) {
        for (View action : actions) action.setEnabled(enabled);
    }
}
