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
    private static final String PRIMARY_HOST = Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST;
    private static final String FALLBACK_HOST = Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST;
    private static final int PORT = Prefs.YKA_REMOTE_COLLECTOR_PORT;
    private static final long ACCEPTED_AT = 123L;

    @Test public void uploadModeAloneDoesNotImplyConsent() {
        CaptureSettings settings = uploadSettings();
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        bindBuiltInRoutes(settings, 0L);
        Assert.assertFalse(settings.yka_upload_consented);
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void currentSessionAcceptanceEnablesOnlyUploadMode() {
        CaptureSettings settings = uploadSettings();
        bindBuiltInRoutes(settings, ACCEPTED_AT);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));

        for(Prefs.DumpMode mode : new Prefs.DumpMode[]{Prefs.DumpMode.NONE, Prefs.DumpMode.PCAP_FILE}) {
            settings.dump_mode = mode;
            bindBuiltInRoutes(settings, ACCEPTED_AT);
            Assert.assertFalse(settings.yka_upload_consented);
            Assert.assertFalse(YkaUploadConsent.isValid(settings));
        }
    }

    @Test public void sessionConsentInvalidatesWhenEndpointOrSchemaChanges() {
        CaptureSettings settings = uploadSettings();
        bindBuiltInRoutes(settings, ACCEPTED_AT);
        Assert.assertTrue(YkaUploadConsent.isValid(settings));

        settings.collector_address = "changed.ctymc.cn";
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.collector_address = PRIMARY_HOST;
        settings.yka_upload_consented_fallback_port++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
        settings.yka_upload_consented_fallback_port = PORT;
        settings.yka_upload_disclosure_version++;
        Assert.assertFalse(YkaUploadConsent.isValid(settings));
    }

    @Test public void bindDoesNotGrantAMismatchedPrimaryOrFallbackRoute() {
        CaptureSettings settings = uploadSettings();
        YkaUploadConsent.bind(settings, ACCEPTED_AT,
                "old.ctymc.cn", PORT, FALLBACK_HOST, PORT, YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertFalse(settings.yka_upload_consented);

        YkaUploadConsent.bind(settings, ACCEPTED_AT,
                PRIMARY_HOST, PORT, FALLBACK_HOST, PORT + 1, YkaUploadConsent.DISCLOSURE_VERSION);
        Assert.assertFalse(settings.yka_upload_consented);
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

    private static void bindBuiltInRoutes(CaptureSettings settings, long acceptedAt) {
        YkaUploadConsent.bind(settings, acceptedAt, PRIMARY_HOST, PORT, FALLBACK_HOST, PORT,
                YkaUploadConsent.DISCLOSURE_VERSION);
    }
}
