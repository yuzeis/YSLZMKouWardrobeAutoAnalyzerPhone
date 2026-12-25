package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;
import android.util.AtomicFile;

import androidx.test.core.app.ApplicationProvider;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

@RunWith(RobolectricTestRunner.class)
public class YkaUploadReceiptStoreTest {
    private static final String CASE_CODE = "YKA-0123456789ABCDEF01234567";
    private static final String ARCHIVE_SHA256 =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test public void completedReceiptRemainsVisibleUntilAcknowledged() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File result = resultFile(context);
        try {
            JsonObject value = completeResult("receipt-visible-" + System.nanoTime());
            value.addProperty("archive_size_bytes", 3L * 1024L * 1024L);
            value.addProperty("completed_at_epoch_ms", 1_786_000_000_000L);
            value.addProperty("remaining_daily_uploads", 2L);
            writeResult(result, value);

            YkaUploadReceiptStore.Receipt first =
                    YkaUploadReceiptStore.readPending(context);
            Assert.assertNotNull(first);
            Assert.assertEquals(CASE_CODE, first.caseCode);
            Assert.assertEquals(3L * 1024L * 1024L, first.archiveSizeBytes);
            Assert.assertEquals(1_786_000_000_000L,
                    first.completedAtEpochMillis);
            Assert.assertEquals(2L, first.remainingDailyUploads);
            Assert.assertNotNull(YkaUploadReceiptStore.readPending(context));

            YkaUploadReceiptStore.acknowledge(context, first);
            Assert.assertNull(YkaUploadReceiptStore.readPending(context));
        } finally {
            cleanup(context);
        }
    }

    @Test public void legacyCompletedReceiptStillShowsCaseCodeAndHash() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File result = legacyResultFile(context);
        try {
            writeResult(result, completeResult("legacy-receipt-" + System.nanoTime()));

            YkaUploadReceiptStore.Receipt receipt =
                    YkaUploadReceiptStore.readPending(context);
            Assert.assertNotNull(receipt);
            Assert.assertEquals(CASE_CODE, receipt.caseCode);
            Assert.assertEquals(ARCHIVE_SHA256, receipt.archiveSha256);
            Assert.assertEquals(-1L, receipt.archiveSizeBytes);
            Assert.assertTrue(receipt.completedAtEpochMillis > 0L);
        } finally {
            cleanup(context);
        }
    }

    @Test public void invalidCaseCodeIsRejectedInsteadOfShown() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File result = resultFile(context);
        try {
            JsonObject value = completeResult("invalid-code-" + System.nanoTime());
            value.addProperty("case_code", "YKA-not-a-server-code");
            writeResult(result, value);

            try {
                YkaUploadReceiptStore.readPending(context);
                Assert.fail("invalid case code should fail closed");
            } catch(java.io.IOException expected) {
                Assert.assertTrue(expected.getMessage().contains("case code"));
            }
        } finally {
            cleanup(context);
        }
    }

    @Test public void incompleteResultNeverProducesSuccessReceipt() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File result = resultFile(context);
        try {
            JsonObject value = completeResult("failed-receipt-" + System.nanoTime());
            value.addProperty("status", "failed");
            writeResult(result, value);
            Assert.assertNull(YkaUploadReceiptStore.readPending(context));
        } finally {
            cleanup(context);
        }
    }

    @Test public void completedReceiptSurvivesLaterUploadStatusOverwrite()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        try {
            JsonObject completed = completeResult(
                    "receipt-separated-" + System.nanoTime());
            YkaUploadReceiptStore.writeCompleted(context, completed);

            JsonObject laterStatus = new JsonObject();
            laterStatus.addProperty("status", "uploading");
            laterStatus.addProperty("session_id", "later-session");
            writeResult(legacyResultFile(context), laterStatus);

            YkaUploadReceiptStore.Receipt receipt =
                    YkaUploadReceiptStore.readPending(context);
            Assert.assertNotNull(receipt);
            Assert.assertEquals(CASE_CODE, receipt.caseCode);
        } finally {
            cleanup(context);
        }
    }

    @Test public void receiptsCompletedBeforeTheFirstIsReadAreShownInTurn() throws Exception {
        needsReplacingRename();
        Context context = ApplicationProvider.getApplicationContext();
        try {
            String[] codes = { "YKA-0000000000000000000000A1", "YKA-0000000000000000000000B2",
                    "YKA-0000000000000000000000C3" };
            for(String code : codes)
                YkaUploadReceiptStore.writeCompleted(context, completeResult("queued", code));
            // The same case reported again by a resumed upload is not a new receipt.
            YkaUploadReceiptStore.writeCompleted(context, completeResult("queued", codes[2]));

            for(String code : codes) {
                YkaUploadReceiptStore.Receipt receipt = YkaUploadReceiptStore.readPending(context);
                Assert.assertNotNull(receipt);
                Assert.assertEquals(code, receipt.caseCode);
                YkaUploadReceiptStore.acknowledge(context, receipt);
            }
            Assert.assertNull(YkaUploadReceiptStore.readPending(context));

            YkaUploadReceiptStore.writeCompleted(context, completeResult("later", CASE_CODE));
            YkaUploadReceiptStore.Receipt later = YkaUploadReceiptStore.readPending(context);
            Assert.assertNotNull(later);
            Assert.assertEquals(CASE_CODE, later.caseCode);
        } finally {
            cleanup(context);
        }
    }

    @Test public void damagedOldReceiptDoesNotBlockTheNewOne() throws Exception {
        needsReplacingRename();
        Context context = ApplicationProvider.getApplicationContext();
        try {
            java.nio.file.Files.write(resultFile(context).toPath(), new byte[] { '{' });
            YkaUploadReceiptStore.writeCompleted(context, completeResult("new", CASE_CODE));
            YkaUploadReceiptStore.Receipt receipt = YkaUploadReceiptStore.readPending(context);
            Assert.assertNotNull(receipt);
            Assert.assertEquals("new", receipt.sessionId);
        } finally {
            cleanup(context);
        }
    }

    /**
     * AtomicFile renames the new file over the old one. Android and Linux allow that; on
     * Windows File.renameTo does not replace a file, so a second write never arrives.
     */
    private static void needsReplacingRename() {
        org.junit.Assume.assumeTrue(File.separatorChar == '/');
    }

    @Test public void protocolRejectsNonServerCaseCode() {
        Assert.assertTrue(YkaUploadProtocol.isValidCaseCode(CASE_CODE));
        Assert.assertFalse(YkaUploadProtocol.isValidCaseCode("YKA-abcdef"));
        Assert.assertFalse(YkaUploadProtocol.isValidCaseCode(
                "YKA-0123456789abcdef01234567"));
        try {
            new YkaUploadProtocol.FinalizeResponse("CASE-1", ARCHIVE_SHA256, 0L);
            Assert.fail("invalid finalize case code should be rejected");
        } catch(IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("case code"));
        }
    }

    private static JsonObject completeResult(String sessionId) {
        return completeResult(sessionId, CASE_CODE);
    }

    private static JsonObject completeResult(String sessionId, String caseCode) {
        JsonObject value = new JsonObject();
        value.addProperty("status", "complete");
        value.addProperty("session_id", sessionId);
        value.addProperty("case_code", caseCode);
        value.addProperty("archive_sha256", ARCHIVE_SHA256);
        return value;
    }

    private static File resultFile(Context context) {
        return new File(context.getFilesDir(),
                YkaUploadReceiptStore.RECEIPT_FILE_NAME);
    }

    private static File legacyResultFile(Context context) {
        return new File(context.getFilesDir(),
                YkaUploadReceiptStore.LEGACY_RESULT_FILE_NAME);
    }

    private static void cleanup(Context context) {
        new AtomicFile(resultFile(context)).delete();
        new AtomicFile(legacyResultFile(context)).delete();
    }

    private static void writeResult(File destination, JsonObject value) throws Exception {
        AtomicFile atomic = new AtomicFile(destination);
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(new Gson().toJson(value).getBytes(StandardCharsets.UTF_8));
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(Exception error) {
            if(output != null) atomic.failWrite(output);
            throw error;
        }
    }
}
