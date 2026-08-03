package com.emanuelef.remote_capture;

import android.content.Context;
import android.content.res.Configuration;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureController;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.lang.reflect.Method;
import java.util.Locale;

@RunWith(RobolectricTestRunner.class)
public class CaptureServiceIdentityFailurePolicyTest {
    @Test
    public void identityReasonsSelectDedicatedMessages() throws Exception {
        Assert.assertEquals(R.string.yka_auto_capture_identity_missing_message,
                failureMessage(YkaAutoCaptureController.FAILURE_ACCOUNT_IDENTITY_MISSING
                        + ": no client identity frame"));
        Assert.assertEquals(R.string.yka_auto_capture_identity_conflict_message,
                failureMessage(YkaAutoCaptureController.FAILURE_ACCOUNT_IDENTITY_CONFLICT
                        + ": multiple accounts"));
    }

    @Test
    public void ordinaryReasonsUseGenericMessage() throws Exception {
        Assert.assertEquals(R.string.yka_auto_capture_failure_message,
                failureMessage("automatic analysis failed"));
        Assert.assertEquals(R.string.yka_auto_capture_failure_message, failureMessage(null));
    }

    @Test
    public void identityMessagesExistInEnglishAndChineseResources() {
        Context base = ApplicationProvider.getApplicationContext();
        assertMessagesNonEmpty(localized(base, Locale.ENGLISH));
        assertMessagesNonEmpty(localized(base, Locale.SIMPLIFIED_CHINESE));
    }

    private static int failureMessage(String reason) throws Exception {
        Method method = CaptureService.class.getDeclaredMethod("ykaCaptureFailureMessage",
                String.class);
        method.setAccessible(true);
        return (Integer) method.invoke(null, reason);
    }

    private static Context localized(Context base, Locale locale) {
        Configuration configuration = new Configuration(base.getResources().getConfiguration());
        configuration.setLocale(locale);
        return base.createConfigurationContext(configuration);
    }

    private static void assertMessagesNonEmpty(Context context) {
        Assert.assertFalse(context.getString(R.string.yka_auto_capture_identity_missing_message)
                .trim().isEmpty());
        Assert.assertFalse(context.getString(R.string.yka_auto_capture_identity_conflict_message)
                .trim().isEmpty());
        Assert.assertTrue(context.getString(
                R.string.yka_auto_capture_consistency_unbound,
                "sha256").contains("sha256"));
    }
}
