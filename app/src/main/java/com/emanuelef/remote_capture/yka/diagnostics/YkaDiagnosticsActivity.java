package com.emanuelef.remote_capture.yka.diagnostics;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.TextView;

import androidx.annotation.Nullable;
import androidx.core.content.FileProvider;

import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;

/** Read-only viewer for the bounded, user-copyable YKA diagnostic history. */
public final class YkaDiagnosticsActivity extends BaseActivity {
    private static final String TAG = "YkaDiagnosticsActivity";
    // Five sessions with full log tails reach ~1.6 MB; a TextView that large stalls the UI.
    static final int MAX_DISPLAY_CHARS = 200_000;

    private YkaDiagnosticRepository repository;
    private TextView content;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_yka_diagnostics);
        displayBackAction();
        // Same process-wide instance the recorder writes to, so "clear" really clears.
        repository = YkaDiagnosticRepository.shared(this);
        content = findViewById(R.id.yka_diagnostics_content);
        findViewById(R.id.yka_diagnostics_refresh).setOnClickListener(v -> render());
        findViewById(R.id.yka_diagnostics_copy).setOnClickListener(v -> {
            if(copyToClipboard(diagnosticsJson()))
                Utils.showToast(this, R.string.yka_diagnostics_copied);
            else
                Utils.showToastLong(this, R.string.error);
        });
        findViewById(R.id.yka_diagnostics_share).setOnClickListener(v -> share());
        findViewById(R.id.yka_diagnostics_clear).setOnClickListener(v -> {
            repository.clear();
            render();
        });
        render();
    }

    private String diagnosticsJson() {
        StringBuilder result = new StringBuilder();
        boolean first = true;
        for (YkaDiagnosticSession session : repository.snapshot()) {
            if (!first) result.append(",\n");
            result.append(session.toJson());
            first = false;
        }
        return result.length() == 0 ? "[]" : "[\n" + result + "\n]";
    }

    private void render() {
        if (content == null) return;
        content.setText(displayText(diagnosticsJson(),
                getString(R.string.yka_diagnostics_truncated)));
    }

    static String displayText(String json, String truncatedNotice) {
        if (json.length() <= MAX_DISPLAY_CHARS) return json;
        return json.substring(0, MAX_DISPLAY_CHARS) + "\n\n" + truncatedNotice;
    }

    private boolean copyToClipboard(String text) {
        try {
            ClipboardManager clipboard =
                    (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText(
                    getString(R.string.yka_diagnostics_title), text));
            return true;
        } catch (RuntimeException error) {
            // Large histories exceed the binder transaction limit; sharing a file works.
            Log.w(TAG, "Could not copy diagnostics: " + error);
            return false;
        }
    }

    /** Shares the history as a file: as EXTRA_TEXT it exceeds the 1 MB binder limit. */
    private void share() {
        try {
            File directory = new File(getCacheDir(), "yka-share");
            if (!directory.isDirectory() && !directory.mkdirs())
                throw new IOException("cannot create diagnostics share directory");
            File file = new File(directory,
                    "YKAPhone-diagnostics-" + System.currentTimeMillis() + ".json");
            try (Writer writer = new OutputStreamWriter(
                    new FileOutputStream(file, false), StandardCharsets.UTF_8)) {
                writer.write(diagnosticsJson());
            }
            Uri uri = FileProvider.getUriForFile(this,
                    BuildConfig.APPLICATION_ID + ".fileprovider", file);
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("application/json");
            intent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.yka_diagnostics_title));
            intent.putExtra(Intent.EXTRA_STREAM, uri);
            intent.setClipData(ClipData.newRawUri(getString(R.string.yka_diagnostics_title), uri));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, getString(R.string.share)));
        } catch (IOException | RuntimeException error) {
            Log.w(TAG, "Could not share diagnostics: " + error);
            Utils.showToastLong(this, R.string.error);
        }
    }
}
