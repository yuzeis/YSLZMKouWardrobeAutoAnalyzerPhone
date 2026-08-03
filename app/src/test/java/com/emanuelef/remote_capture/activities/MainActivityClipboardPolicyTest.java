package com.emanuelef.remote_capture.activities;

import org.junit.Assert;
import org.junit.Test;

public class MainActivityClipboardPolicyTest {
    @Test public void cancelKeepsPendingCaptureUntilClipboardIsConfirmed() {
        Assert.assertFalse(MainActivity.shouldAcknowledgeYkaDialogOnCancel(
                false));
        Assert.assertTrue(MainActivity.shouldAcknowledgeYkaDialogOnCancel(
                true));
    }

    @Test public void automaticCopyWaitsForTheDialogWindowToGainFocus() {
        Assert.assertFalse(MainActivity.shouldAttemptYkaClipboardCopy(
                true, false, false));
        Assert.assertFalse(MainActivity.shouldAttemptYkaClipboardCopy(
                false, false, true));
        Assert.assertFalse(MainActivity.shouldAttemptYkaClipboardCopy(
                true, true, true));
        Assert.assertTrue(MainActivity.shouldAttemptYkaClipboardCopy(
                true, false, true));
    }

    @Test public void uploadCaseCopyResumesOnlyAfterARequestedDialogRegainsFocus() {
        Assert.assertFalse(MainActivity.shouldAttemptYkaUploadCaseCodeCopy(
                false, true, true));
        Assert.assertFalse(MainActivity.shouldAttemptYkaUploadCaseCodeCopy(
                true, false, true));
        Assert.assertFalse(MainActivity.shouldAttemptYkaUploadCaseCodeCopy(
                true, true, false));
        Assert.assertTrue(MainActivity.shouldAttemptYkaUploadCaseCodeCopy(
                true, true, true));
    }

    @Test public void foregroundClipboardRetriesAreBoundedBelowFiveSeconds() {
        Assert.assertEquals(5, MainActivity.ykaClipboardMaxAttempts());
        Assert.assertEquals(150L,
                MainActivity.ykaClipboardRetryDelayMillis(0));
        Assert.assertEquals(350L,
                MainActivity.ykaClipboardRetryDelayMillis(1));
        Assert.assertEquals(750L,
                MainActivity.ykaClipboardRetryDelayMillis(2));
        Assert.assertEquals(1500L,
                MainActivity.ykaClipboardRetryDelayMillis(3));
        Assert.assertEquals(-1L,
                MainActivity.ykaClipboardRetryDelayMillis(4));

        long maximumHandoffMillis = 0L;
        for(int attempt = 0;
            attempt < MainActivity.ykaClipboardMaxAttempts(); attempt++) {
            maximumHandoffMillis +=
                    MainActivity.ykaClipboardVerifyDelayMillis();
            long retryDelay = MainActivity.ykaClipboardRetryDelayMillis(attempt);
            if(retryDelay >= 0L)
                maximumHandoffMillis += retryDelay;
        }
        Assert.assertTrue(maximumHandoffMillis < 5_000L);
    }

    @Test public void android13SystemConfirmationReplacesSuccessToast() {
        Assert.assertTrue(MainActivity.shouldShowYkaClipboardSuccessToast(
                true, 32));
        Assert.assertFalse(MainActivity.shouldShowYkaClipboardSuccessToast(
                true, 33));
        Assert.assertFalse(MainActivity.shouldShowYkaClipboardSuccessToast(
                false, 32));
    }
}
