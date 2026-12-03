package com.emanuelef.remote_capture.yka.diagnostics;

import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.annotation.Nullable;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;
import com.emanuelef.remote_capture.yka.export.YkaShareFiles;
import com.emanuelef.remote_capture.yka.upload.YkaUploadDisclosureDialog;
import com.emanuelef.remote_capture.yka.upload.YkaUploadService;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Viewer for the bounded, user-copyable YKA diagnostic history. */
public final class YkaDiagnosticsActivity extends BaseActivity {
    private static final String TAG = "YkaDiagnosticsActivity";
    // Five sessions with full log tails reach ~1.6 MB; a TextView that large stalls the UI.
    static final int MAX_DISPLAY_CHARS = 200_000;
    private static final String SHARE_PREFIX = "YKAPhone-diagnostics-";
    private static final String SHARE_SUFFIX = ".json";
    // Serialize viewer operations even when Android recreates the activity during a clear.
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-diagnostics-viewer");
        thread.setDaemon(true);
        return thread;
    });

    private TextView content;
    private View renewUpload;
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
        share.setOnClickListener(v -> share());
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
        writer.write("[");
        boolean first = true;
        for (YkaDiagnosticSession session : repository().snapshot()) {
            writer.write(first ? "\n" : ",\n");
            writer.write(session.toJson());
            first = false;
        }
        writer.write(first ? "]" : "\n]");
    }

    private void render() {
        runTask(() -> {
            String display = displayText(diagnosticsJson(),
                    getString(R.string.yka_diagnostics_truncated));
            YkaUploadService.RetainedUpload retained = YkaUploadService.nextRetiredUpload(this);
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
        renewUpload.setOnClickListener(v -> YkaUploadDisclosureDialog.show(this,
                Prefs.YKA_REMOTE_COLLECTOR_HOST, Prefs.YKA_REMOTE_COLLECTOR_PORT,
                getString(R.string.yka_diagnostics_renew_session, retained.sessionId),
                () -> renew(retained, System.currentTimeMillis()), () -> {}));
    }

    private void renew(YkaUploadService.RetainedUpload retained, long acceptedAt) {
        runTask(() -> {
            boolean queued = YkaUploadService.authorizeRetiredUpload(this, retained, acceptedAt);
            YkaUploadService.RetainedUpload next = YkaUploadService.nextRetiredUpload(this);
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

    /** Shares the history as a file: as EXTRA_TEXT it exceeds the 1 MB binder limit. */
    private void share() {
        runTask(() -> {
            Uri uri = YkaShareFiles.write(this, SHARE_PREFIX, SHARE_SUFFIX,
                    this::writeDiagnostics);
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
