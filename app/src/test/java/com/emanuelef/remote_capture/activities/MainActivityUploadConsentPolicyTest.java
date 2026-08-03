package com.emanuelef.remote_capture.activities;

import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.upload.YkaUploadConsent;

import org.junit.Assert;
import org.junit.Test;

public class MainActivityUploadConsentPolicyTest {
    @Test
    public void uploadModeAloneDoesNotImplyConsent() {
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.TCP_EXPORTER, 0L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
    }

    @Test
    public void currentSessionAcceptanceEnablesOnlyUploadMode() {
        Assert.assertTrue(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.TCP_EXPORTER, 1L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.NONE, 1L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.PCAP_FILE, 1L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
    }

    @Test
    public void consentIsBoundToBothRoutesPortAndDisclosureSchema() {
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.TCP_EXPORTER, 1L,
                "old.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.TCP_EXPORTER, 1L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23407,
                YkaUploadConsent.DISCLOSURE_VERSION,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
        Assert.assertFalse(MainActivity.isYkaUploadConsentValid(
                Prefs.DumpMode.TCP_EXPORTER, 1L,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION + 1,
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406));
    }
}
