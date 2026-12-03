package com.emanuelef.remote_capture.yka.upload;

import android.app.Activity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.TextView;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;

import com.emanuelef.remote_capture.R;

/** Displays the current disclosure for one diagnostic upload to one receiver. */
public final class YkaUploadDisclosureDialog {
    private YkaUploadDisclosureDialog() { }

    public static void show(Activity activity, String host, int port, boolean officialReceiver,
                            @Nullable String sessionLabel, Runnable onAccept, Runnable onCancel) {
        View content = activity.getLayoutInflater().inflate(R.layout.yka_upload_disclosure, null);
        TextView target = content.findViewById(R.id.yka_upload_disclosure_target);
        String receiver = officialReceiver
                ? activity.getString(R.string.yka_upload_disclosure_receiver,
                        activity.getString(R.string.yka_official_diagnostic_service))
                : activity.getString(R.string.yka_upload_disclosure_manual_receiver,
                        host, Integer.toString(port));
        target.setText(sessionLabel == null ? receiver : receiver + "\n\n" + sessionLabel);

        if (officialReceiver) {
            Button detailsToggle = content.findViewById(R.id.yka_upload_disclosure_details_toggle);
            TextView details = content.findViewById(R.id.yka_upload_disclosure_details);
            detailsToggle.setVisibility(View.VISIBLE);
            detailsToggle.setOnClickListener(button -> {
                boolean expanded = details.getVisibility() == View.VISIBLE;
                details.setText(expanded ? null
                        : activity.getString(R.string.yka_upload_disclosure_destination,
                                host, Integer.toString(port)));
                details.setVisibility(expanded ? View.GONE : View.VISIBLE);
                detailsToggle.setText(expanded ? R.string.yka_upload_disclosure_show_details
                        : R.string.yka_upload_disclosure_hide_details);
            });
        }

        CheckBox consent = content.findViewById(R.id.yka_upload_disclosure_consent);
        AlertDialog dialog = new AlertDialog.Builder(activity)
                .setTitle(R.string.yka_upload_disclosure_title)
                .setView(content)
                .setPositiveButton(R.string.yka_upload_disclosure_accept, null)
                .setNegativeButton(R.string.cancel_action, (ignored, which) -> onCancel.run())
                .setOnCancelListener(ignored -> onCancel.run())
                .create();
        dialog.setOnShowListener(ignored -> {
            View accept = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            accept.setEnabled(false);
            consent.setOnCheckedChangeListener((button, checked) -> accept.setEnabled(checked));
            accept.setOnClickListener(button -> {
                if(!consent.isChecked()) return;
                accept.setEnabled(false);
                dialog.dismiss();
                onAccept.run();
            });
        });
        dialog.show();
    }
}
