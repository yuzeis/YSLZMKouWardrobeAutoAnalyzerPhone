package com.emanuelef.remote_capture;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.shadows.ShadowLooper;

import java.lang.reflect.Method;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
public class CaptureServiceClipboardPolicyTest {
    @Test public void backgroundClipboardWritesAreRepeatedBeforeVpnStops() {
        Assert.assertEquals(4,
                CaptureService.ykaBackgroundClipboardMaxAttempts());
        Assert.assertEquals(150L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(0));
        Assert.assertEquals(350L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(1));
        Assert.assertEquals(750L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(2));
        Assert.assertEquals(-1L,
                CaptureService.ykaBackgroundClipboardRetryDelayMillis(3));
        Assert.assertTrue(
                CaptureService.ykaBackgroundClipboardStopGraceMillis()
                        > CaptureService.ykaBackgroundClipboardRetryDelayMillis(2));
        Assert.assertTrue(
                CaptureService.ykaBackgroundClipboardStopGraceMillis()
                        < 1_000L);
    }

    @Test public void repeatedWritesStopOnceTheUserCopiesSomethingElse() throws Exception {
        CaptureService service = Robolectric.buildService(CaptureService.class).get();
        ClipboardManager clipboard = (ClipboardManager) service.getSystemService(
                Context.CLIPBOARD_SERVICE);
        Method handoff = CaptureService.class.getDeclaredMethod(
                "startYkaBackgroundClipboardHandoff", String.class);
        handoff.setAccessible(true);
        Whitebox.setInternalState(service, "mHandler", new Handler(Looper.getMainLooper()));

        handoff.invoke(service, "import code");
        clipboard.setPrimaryClip(ClipData.newPlainText("note", "copied by the user"));
        ShadowLooper.idleMainLooper(1, TimeUnit.SECONDS);
        Assert.assertEquals("copied by the user", text(clipboard));

        handoff.invoke(service, "next import code");
        ShadowLooper.idleMainLooper(1, TimeUnit.SECONDS);
        Assert.assertEquals("next import code", text(clipboard));
    }

    private static String text(ClipboardManager clipboard) {
        return clipboard.getPrimaryClip().getItemAt(0).getText().toString();
    }
}
