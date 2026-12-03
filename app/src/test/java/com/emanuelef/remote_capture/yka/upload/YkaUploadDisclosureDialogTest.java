package com.emanuelef.remote_capture.yka.upload;

import android.app.Activity;
import android.app.Application;
import android.os.Looper;
import android.view.View;
import android.widget.CheckBox;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.emanuelef.remote_capture.R;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;

import java.util.concurrent.atomic.AtomicInteger;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27, application = Application.class)
public class YkaUploadDisclosureDialogTest {
    @Test public void manualRecipientIsVisibleBeforeConsentCanBeGiven() {
        try(ActivityController<Activity> controller = Robolectric.buildActivity(Activity.class).setup()) {
            Activity activity = controller.get();
            activity.setTheme(R.style.AppTheme);
            AtomicInteger accepted = new AtomicInteger();
            AtomicInteger cancelled = new AtomicInteger();

            YkaUploadDisclosureDialog.show(activity, "collector.example.test", 24443, false,
                    null, accepted::incrementAndGet,
                    cancelled::incrementAndGet);
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();

            TextView target = dialog.findViewById(R.id.yka_upload_disclosure_target);
            Assert.assertTrue(target.getText().toString().contains("https://collector.example.test:24443"));
            Assert.assertEquals(View.GONE, dialog.findViewById(
                    R.id.yka_upload_disclosure_details_toggle).getVisibility());
            View accept = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            Assert.assertFalse(accept.isEnabled());
            CheckBox checkbox = dialog.findViewById(R.id.yka_upload_disclosure_consent);
            checkbox.setChecked(true);
            Assert.assertTrue(accept.isEnabled());
            accept.performClick();
            Assert.assertEquals(1, accepted.get());
            Assert.assertEquals(0, cancelled.get());
        }
    }

    @Test public void retainedOfficialUploadShowsItsIdentityAndRevealsAddressOnRequest() {
        try(ActivityController<Activity> controller = Robolectric.buildActivity(Activity.class).setup()) {
            Activity activity = controller.get();
            activity.setTheme(R.style.AppTheme);
            AtomicInteger accepted = new AtomicInteger();

            YkaUploadDisclosureDialog.show(activity, "official.example.test", 24443, true,
                    "Retained diagnostic session session-123", accepted::incrementAndGet, () -> {});
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            AlertDialog dialog = (AlertDialog) ShadowDialog.getLatestDialog();
            TextView target = dialog.findViewById(R.id.yka_upload_disclosure_target);
            TextView details = dialog.findViewById(R.id.yka_upload_disclosure_details);
            TextView detailsToggle = dialog.findViewById(R.id.yka_upload_disclosure_details_toggle);
            View accept = dialog.getButton(AlertDialog.BUTTON_POSITIVE);

            Assert.assertTrue(target.getText().toString().contains(
                    activity.getString(R.string.yka_official_diagnostic_service)));
            Assert.assertTrue(target.getText().toString().contains("session-123"));
            Assert.assertFalse(target.getText().toString().contains("official.example.test"));
            Assert.assertEquals(View.VISIBLE, detailsToggle.getVisibility());
            Assert.assertEquals(View.GONE, details.getVisibility());
            Assert.assertEquals("", details.getText().toString());
            Assert.assertFalse(accept.isEnabled());

            detailsToggle.performClick();
            Assert.assertEquals(View.VISIBLE, details.getVisibility());
            Assert.assertTrue(details.getText().toString().contains("https://official.example.test:24443"));
            Assert.assertFalse(accept.isEnabled());
            Assert.assertEquals(0, accepted.get());
            detailsToggle.performClick();
            Assert.assertEquals(View.GONE, details.getVisibility());
            Assert.assertEquals("", details.getText().toString());
            Assert.assertFalse(accept.isEnabled());

            CheckBox checkbox = dialog.findViewById(R.id.yka_upload_disclosure_consent);
            checkbox.setChecked(true);
            accept.performClick();
            Assert.assertEquals(1, accepted.get());
        }
    }
}
