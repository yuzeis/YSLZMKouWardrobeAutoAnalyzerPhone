package com.emanuelef.remote_capture.yka.capture;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.CancellationException;

/** Contract tests for the automatic-capture terminal state helpers. */
public class YkaAutoCaptureProcessorStateTest {
    @Test
    public void identityFailureRecognizesMissingAndConflictSeparately() throws Exception {
        Throwable missing = identityFailure(report("observed_absent", "account_identity_missing"));
        Assert.assertNotNull(missing);
        Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityMissing(missing));
        Assert.assertFalse(YkaAutoCaptureProcessor.isAccountIdentityConflicted(missing));

        Throwable conflict = identityFailure(report("conflict", "account_identity_conflicted"));
        Assert.assertNotNull(conflict);
        Assert.assertFalse(YkaAutoCaptureProcessor.isAccountIdentityMissing(conflict));
        Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityConflicted(conflict));
    }

    @Test
    public void incompleteContentCannotClearAConfirmedIdentityConflict() throws Exception {
        Assert.assertNull(identityFailure(report("observed_absent",
                "account_identity_missing", "content_incomplete")));
        Throwable conflict = identityFailure(report("conflict",
                "account_identity_conflicted", "content_incomplete"));
        Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityConflicted(conflict));
    }

    @Test
    public void legacyCombinedBlockerIsCompatibleButConflictNeverBecomesMissing() throws Exception {
        Throwable legacyMissing = identityFailure(report("observed_absent",
                "account_identity_missing_or_conflicted"));
        Assert.assertNotNull(legacyMissing);
        Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityMissing(legacyMissing));
        Assert.assertFalse(YkaAutoCaptureProcessor.isAccountIdentityConflicted(legacyMissing));

        Throwable legacyConflict = identityFailure(report("conflict",
                "account_identity_missing_or_conflicted"));
        Assert.assertNotNull(legacyConflict);
        Assert.assertFalse(YkaAutoCaptureProcessor.isAccountIdentityMissing(legacyConflict));
        Assert.assertTrue(YkaAutoCaptureProcessor.isAccountIdentityConflicted(legacyConflict));
    }

    @Test
    public void checkCancelledCancelsWithoutSwallowingInterruptState() throws Exception {
        Method method = YkaAutoCaptureProcessor.class.getDeclaredMethod("checkCancelled");
        method.setAccessible(true);

        Thread.currentThread().interrupt();
        try {
            try {
                method.invoke(null);
                Assert.fail("an interrupted worker must be cancelled");
            } catch(InvocationTargetException e) {
                Assert.assertTrue(e.getCause() instanceof CancellationException);
            }
            Assert.assertTrue("cancellation must preserve the interrupt for outer worker cleanup",
                    Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }

        method.invoke(null);
        Assert.assertFalse(Thread.currentThread().isInterrupted());
    }

    private static Throwable identityFailure(JsonObject report) throws Exception {
        Method method = YkaAutoCaptureProcessor.class.getDeclaredMethod(
                "identityFailure", JsonObject.class);
        method.setAccessible(true);
        return (Throwable) method.invoke(null, report);
    }

    private static JsonObject report(String identityStatus, String... blockers) {
        JsonObject report = new JsonObject();
        JsonObject identity = new JsonObject();
        identity.addProperty("status", identityStatus);
        report.add("account_identity", identity);
        JsonObject verdict = new JsonObject();
        JsonArray values = new JsonArray();
        for(String blocker : blockers)
            values.add(blocker);
        verdict.add("blockers", values);
        report.add("verdict", verdict);
        return report;
    }
}
