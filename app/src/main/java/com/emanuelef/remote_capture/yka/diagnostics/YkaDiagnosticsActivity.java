package com.emanuelef.remote_capture.yka.diagnostics;

import android.os.Bundle;
import android.widget.Button;
import android.widget.TextView;

import androidx.annotation.Nullable;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;

/** Read-only viewer for the bounded, user-copyable YKA diagnostic history. */
public final class YkaDiagnosticsActivity extends BaseActivity {
    private YkaDiagnosticRepository repository;
    private TextView content;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_yka_diagnostics);
        displayBackAction();
        repository = new YkaDiagnosticRepository(this);
        content = findViewById(R.id.yka_diagnostics_content);
        findViewById(R.id.yka_diagnostics_refresh).setOnClickListener(v -> render());
        findViewById(R.id.yka_diagnostics_copy).setOnClickListener(v -> {
            Utils.copyToClipboard(this, diagnosticsJson());
            Utils.showToast(this, R.string.yka_diagnostics_copied);
        });
        findViewById(R.id.yka_diagnostics_share).setOnClickListener(v ->
                Utils.shareText(this, getString(R.string.yka_diagnostics_title), diagnosticsJson()));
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
        content.setText(diagnosticsJson());
    }
}
