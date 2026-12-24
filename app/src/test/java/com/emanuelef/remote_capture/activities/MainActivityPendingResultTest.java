package com.emanuelef.remote_capture.activities;

import android.app.Dialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.os.Looper;

import androidx.appcompat.app.AlertDialog;
import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureStore;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;
import org.robolectric.shadows.ShadowToast;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class MainActivityPendingResultTest {
    private final Context context = ApplicationProvider.getApplicationContext();
    private final SharedPreferences preferences =
            PreferenceManager.getDefaultSharedPreferences(context);
    private final File receipt = new File(context.getFilesDir(), "yka-upload-last-receipt.json");
    private final File result = new File(context.getFilesDir(), "yka-auto-result.json");
    private ActivityController<MainActivity> controller;

    @Before public void setUp() {
        OnBoardingActivity.markNoticesAccepted(preferences);
        Prefs.refreshAppVersion(preferences);
    }

    @After public void tearDown() {
        if(controller != null) controller.pause().stop().destroy();
        preferences.edit().clear().commit();
        Assert.assertTrue(!receipt.exists() || receipt.delete());
        Assert.assertTrue(!result.exists() || result.delete());
    }

    @Test public void everyUnseenUploadReceiptIsShownOneAfterAnother() throws Exception {
        String first = "YKA-0000000000000000000000A1";
        String second = "YKA-0000000000000000000000B2";
        Files.write(receipt.toPath(), ("{" + fields("second", second)
                + ",\"unread_receipts\":[{" + fields("first", first) + "}]}")
                .getBytes(StandardCharsets.UTF_8));
        open();

        confirmReceipt(first);
        confirmReceipt(second);
        Assert.assertFalse(ShadowDialog.getLatestDialog().isShowing());
    }

    @Test public void promptSurvivesAResultThatCannotBeReadRightNow() throws Exception {
        preferences.edit().putBoolean("yka_auto_capture_pending", true)
                .putString("yka_auto_capture_pending_binding", "binding").commit();
        // Opening a directory fails the way a file without read permission does.
        Assert.assertTrue(result.mkdir());
        open();
        Assert.assertTrue(YkaAutoCaptureStore.isPending(context));
        Assert.assertNull(ShadowToast.getLatestToast());

        controller.pause();
        Assert.assertTrue(result.delete());
        Files.write(result.toPath(), new byte[] { '{' });
        controller.resume();
        settle();
        Assert.assertFalse(YkaAutoCaptureStore.isPending(context));
        Assert.assertEquals(context.getString(R.string.yka_auto_capture_failure_message),
                ShadowToast.getTextOfLatestToast());
    }

    private void open() throws Exception {
        controller = Robolectric.buildActivity(MainActivity.class).setup();
        settle();
    }

    private void settle() throws Exception {
        Field field = MainActivity.class.getDeclaredField("mYkaStatusExecutor");
        field.setAccessible(true);
        ExecutorService worker = (ExecutorService) field.get(controller.get());
        worker.submit(() -> { }).get(20, TimeUnit.SECONDS);
        Shadows.shadowOf(Looper.getMainLooper()).idle();
    }

    private void confirmReceipt(String caseCode) {
        Dialog dialog = ShadowDialog.getLatestDialog();
        Assert.assertNotNull(dialog);
        Assert.assertTrue(dialog.isShowing());
        CharSequence message = ((android.widget.TextView) dialog.findViewById(
                android.R.id.message)).getText();
        Assert.assertTrue(message.toString(), message.toString().contains(caseCode));
        ((AlertDialog) dialog).getButton(DialogInterface.BUTTON_POSITIVE).performClick();
        Shadows.shadowOf(Looper.getMainLooper()).idle();
    }

    private static String fields(String sessionId, String caseCode) {
        return "\"status\":\"complete\",\"session_id\":\"" + sessionId + "\",\"case_code\":\""
                + caseCode + "\",\"archive_sha256\":\"" + "0123456789abcdef".repeat(4) + "\"";
    }
}
