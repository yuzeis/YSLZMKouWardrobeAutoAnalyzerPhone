package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class YkaUploadConsentTest {
    @Test public void sessionConsentInvalidatesWhenEndpointOrSchemaChanges() {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));
        settings.dump_mode = Prefs.DumpMode.TCP_EXPORTER;
        settings.collector_address = "m5.ctymc.cn";
        settings.collector_port = 23406;
        YkaUploadConsent.bind(settings, 123L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));

        settings.collector_address = "changed.ctymc.cn";
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.collector_address = "m5.ctymc.cn";
        settings.yka_upload_disclosure_version++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void bindDoesNotGrantAStaleOrMismatchedRoute() {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));
        settings.dump_mode = Prefs.DumpMode.TCP_EXPORTER;
        settings.collector_address = "m5.ctymc.cn";
        settings.collector_port = 23406;
        YkaUploadConsent.bind(settings, 123L,
                "old.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertFalse(settings.yka_upload_consented);
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }
}
