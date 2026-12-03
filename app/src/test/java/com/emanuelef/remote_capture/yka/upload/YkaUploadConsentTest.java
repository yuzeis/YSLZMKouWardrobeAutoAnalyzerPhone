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
    private static final String PRIMARY_HOST = Prefs.YKA_REMOTE_COLLECTOR_HOST;
    private static final int PORT = Prefs.YKA_REMOTE_COLLECTOR_PORT;
    private static final long ACCEPTED_AT = 123L;

    @Test public void uploadModeAloneDoesNotImplyConsent() {
        CaptureSettings settings = uploadSettings();
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        bindOfficialRoute(settings, 0L);
        Assert.assertFalse(settings.yka_upload_consented);
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void currentSessionAcceptanceEnablesOnlyUploadMode() {
        CaptureSettings settings = uploadSettings();
        bindOfficialRoute(settings, ACCEPTED_AT);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));
        Assert.assertEquals("", settings.yka_upload_consented_fallback_host);
        Assert.assertEquals(0, settings.yka_upload_consented_fallback_port);

        for(Prefs.DumpMode mode : new Prefs.DumpMode[]{Prefs.DumpMode.NONE, Prefs.DumpMode.PCAP_FILE}) {
            settings.dump_mode = mode;
            bindOfficialRoute(settings, ACCEPTED_AT);
            Assert.assertFalse(settings.yka_upload_consented);
            Assert.assertFalse(YkaUploadConsent.isValid(settings));
        }
    }

    @Test public void sessionConsentInvalidatesWhenEndpointOrSchemaChanges() {
        CaptureSettings settings = uploadSettings();
        bindOfficialRoute(settings, ACCEPTED_AT);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));

        settings.collector_address = "changed.ctymc.cn";
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.collector_address = PRIMARY_HOST;
        settings.yka_upload_consented_fallback_port++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.yka_upload_consented_fallback_port = 0;
        settings.collector_port++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.collector_port = PORT;
        settings.yka_upload_disclosure_version++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void bindRejectsMismatchedPrimaryOrAnyFallbackRoute() {
        CaptureSettings settings = uploadSettings();
        YkaUploadConsent.bind(settings, ACCEPTED_AT,
                "wrong.example.test", PORT, "", 0, YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertFalse(settings.yka_upload_consented);

        YkaUploadConsent.bind(settings, ACCEPTED_AT,
                PRIMARY_HOST, PORT, "by.ctymc.cn", 23406, YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertFalse(settings.yka_upload_consented);
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void retiredV4GrantCannotUploadToEitherTheOldOrOfficialReceiver() {
        CaptureSettings settings = uploadSettings();
        settings.collector_address = "m5.ctymc.cn";
        settings.collector_port = 23406;
        settings.yka_upload_consented = true;
        settings.yka_upload_consented_at = ACCEPTED_AT;
        settings.yka_upload_consented_host = "m5.ctymc.cn";
        settings.yka_upload_consented_port = 23406;
        settings.yka_upload_consented_fallback_host = "by.ctymc.cn";
        settings.yka_upload_consented_fallback_port = 23406;
        settings.yka_upload_disclosure_version = 4;

        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.yka_upload_consented_fallback_host = "";
        settings.yka_upload_consented_fallback_port = 0;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.collector_address = PRIMARY_HOST;
        settings.collector_port = PORT;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));

        bindOfficialRoute(settings, ACCEPTED_AT + 1);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));
    }

    @Test public void explicitSingleCustomReceiverStillUsesItsOwnGrant() {
        CaptureSettings settings = uploadSettings();
        settings.collector_address = "collector.example.test";
        settings.collector_port = 24443;
        YkaUploadConsent.bind(settings, ACCEPTED_AT,
                settings.collector_address, settings.collector_port, "", 0,
                YkaUploadConsent.DISCLOSURE_VERSION);

        Assert.assertTrue(YkaUploadConsent.isValid(settings));
        settings.collector_address = PRIMARY_HOST;
        settings.collector_port = PORT;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    private static CaptureSettings uploadSettings() {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));
        settings.dump_mode = Prefs.DumpMode.TCP_EXPORTER;
        settings.collector_address = PRIMARY_HOST;
        settings.collector_port = PORT;
        return settings;
    }

    private static void bindOfficialRoute(CaptureSettings settings, long acceptedAt) {
        YkaUploadConsent.bind(settings, acceptedAt, PRIMARY_HOST, PORT, "", 0,
                YkaUploadConsent.DISCLOSURE_VERSION);
    }
}
