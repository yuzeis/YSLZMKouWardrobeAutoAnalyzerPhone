package com.emanuelef.remote_capture.yka.diagnostics;

import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.annotation.Nullable;
import androidx.core.content.FileProvider;

import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Viewer for the bounded, user-copyable YKA diagnostic history. */
public final class YkaDiagnosticsActivity extends BaseActivity {
    private static final String TAG = "YkaDiagnosticsActivity";
    // Five sessions with full log tails reach ~1.6 MB; a TextView that large stalls the UI.
    static final int MAX_DISPLAY_CHARS = 200_000;
    private static final int MAX_SHARE_FILES = 5;
    private static final String SHARE_PREFIX = "YKAPhone-diagnostics-";
    private static final String SHARE_SUFFIX = ".json";
    // Serialize viewer operations even when Android recreates the activity during a clear.
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-diagnostics-viewer");
        thread.setDaemon(true);
        return thread;
    });

    private TextView content;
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
        actions = new View[]{refresh, copy, share, clear};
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
            return () -> content.setText(display);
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
                if (YkaClipboard.writeCode(this, getString(R.string.yka_diagnostics_title), json))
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
                retainShareFiles(shareDirectory(), 0);
            } finally {
                history.flush();
            }
            return () -> content.setText("[]");
        });
    }

    /** Shares the history as a file: as EXTRA_TEXT it exceeds the 1 MB binder limit. */
    private void share() {
        runTask(() -> {
            File directory = shareDirectory();
            if (!directory.isDirectory() && !directory.mkdirs())
                throw new IOException("cannot create diagnostics share directory");
            retainShareFiles(directory, MAX_SHARE_FILES - 1);
            File file = File.createTempFile(SHARE_PREFIX, SHARE_SUFFIX, directory);
            try (Writer writer = new OutputStreamWriter(
                    new FileOutputStream(file), StandardCharsets.UTF_8)) {
                writeDiagnostics(writer);
            } catch (IOException | RuntimeException error) {
                if (!file.delete())
                    Log.w(TAG, "Could not remove incomplete diagnostics share");
                throw error;
            }
            Uri uri = FileProvider.getUriForFile(this,
                    BuildConfig.APPLICATION_ID + ".fileprovider", file);
            return () -> showShareChooser(uri);
        });
    }

    private File shareDirectory() {
        return new File(getCacheDir(), "yka-share");
    }

    static void retainShareFiles(File directory, int retain) throws IOException {
        if (!directory.exists()) return;
        File[] files = directory.listFiles(file -> file.isFile()
                && file.getName().startsWith(SHARE_PREFIX)
                && file.getName().endsWith(SHARE_SUFFIX));
        if (files == null)
            throw new IOException("cannot list diagnostics share directory");
        Arrays.sort(files, Comparator.comparingLong(File::lastModified)
                .thenComparing(File::getName).reversed());
        for (int index = retain; index < files.length; index++) {
            if (!files[index].delete())
                throw new IOException("cannot remove old diagnostics share");
        }
    }

    private void showShareChooser(Uri uri) {
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("application/json");
        intent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.yka_diagnostics_title));
        intent.putExtra(Intent.EXTRA_STREAM, uri);
        intent.setClipData(ClipData.newRawUri(getString(R.string.yka_diagnostics_title), uri));
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(intent, getString(R.string.share)));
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
