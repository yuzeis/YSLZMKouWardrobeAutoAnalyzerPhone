package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.AtomicFile;

import androidx.annotation.Nullable;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Reads and acknowledges the last durable server upload receipt. */
public final class YkaUploadReceiptStore {
    static final String RECEIPT_FILE_NAME = "yka-upload-last-receipt.json";
    static final String LEGACY_RESULT_FILE_NAME = "yka-upload-last-result.json";
    private static final String PREFS_NAME = "yka_upload_receipts";
    private static final String PREF_ACKNOWLEDGED = "acknowledged_receipt";
    private static final int MAX_RESULT_BYTES = 64 * 1024;
    private static final java.util.regex.Pattern SHA256 =
            java.util.regex.Pattern.compile("^[A-Fa-f0-9]{64}$");
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    private YkaUploadReceiptStore() { }

    /** Returns an unacknowledged completed receipt, or null for non-complete/no-new state. */
    @Nullable
    public static Receipt readPending(Context context) throws IOException {
        File resultFile = new File(context.getFilesDir(), RECEIPT_FILE_NAME);
        if(!resultFile.isFile())
            resultFile = new File(context.getFilesDir(), LEGACY_RESULT_FILE_NAME);
        if(!resultFile.isFile()) return null;

        JsonObject value = readObject(resultFile);
        JsonElement status = value.get("status");
        if(status == null || !status.isJsonPrimitive()
                || !"complete".equals(status.getAsString())) return null;

        String sessionId = requiredText(value, "session_id", 256);
        String caseCode = requiredText(value, "case_code", 128);
        if(!YkaUploadProtocol.isValidCaseCode(caseCode))
            throw new IOException("invalid upload receipt case code");
        String archiveSha256 = requiredText(value, "archive_sha256", 64);
        if(!SHA256.matcher(archiveSha256).matches())
            throw new IOException("invalid upload receipt archive hash");

        long archiveSizeBytes = optionalLong(value, "archive_size_bytes", -1L);
        if(archiveSizeBytes < -1L
                || archiveSizeBytes > YkaUploadBundleBuilder.DEFAULT_MAX_ARCHIVE_BYTES)
            throw new IOException("invalid upload receipt archive size");
        long completedAtEpochMillis = optionalLong(value,
                "completed_at_epoch_ms", resultFile.lastModified());
        if(completedAtEpochMillis < 0L)
            throw new IOException("invalid upload receipt completion time");
        long remainingDailyUploads = optionalLong(value,
                "remaining_daily_uploads", -1L);
        if(remainingDailyUploads < -1L)
            throw new IOException("invalid upload receipt remaining count");

        Receipt receipt = new Receipt(sessionId, caseCode, archiveSha256,
                archiveSizeBytes, completedAtEpochMillis, remainingDailyUploads);
        SharedPreferences preferences = context.getSharedPreferences(
                PREFS_NAME, Context.MODE_PRIVATE);
        return receipt.receiptId().equals(preferences.getString(
                PREF_ACKNOWLEDGED, "")) ? null : receipt;
    }

    static void writeCompleted(Context context, JsonObject value) throws IOException {
        JsonElement status = value.get("status");
        if(status == null || !status.isJsonPrimitive()
                || !"complete".equals(status.getAsString()))
            throw new IOException("only completed uploads can create a receipt");
        AtomicFile atomic = new AtomicFile(new File(context.getFilesDir(),
                RECEIPT_FILE_NAME));
        byte[] encoded = GSON.toJson(value).getBytes(StandardCharsets.UTF_8);
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(encoded);
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            if(output != null) atomic.failWrite(output);
            throw error;
        }
    }

    /** Marks a receipt as shown without deleting the durable result details. */
    public static void acknowledge(Context context, Receipt receipt) throws IOException {
        boolean committed = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putString(PREF_ACKNOWLEDGED, receipt.receiptId()).commit();
        if(!committed) throw new IOException("could not acknowledge upload receipt");
    }

    private static JsonObject readObject(File file) throws IOException {
        AtomicFile atomic = new AtomicFile(file);
        try(FileInputStream input = atomic.openRead();
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            for(int read; (read = input.read(buffer)) >= 0;) {
                if(read == 0) continue;
                total += read;
                if(total > MAX_RESULT_BYTES)
                    throw new IOException("upload result is too large");
                output.write(buffer, 0, read);
            }
            if(total == 0) throw new IOException("upload result is empty");
            try {
                JsonElement parsed = JsonParser.parseString(
                        new String(output.toByteArray(), StandardCharsets.UTF_8));
                if(!parsed.isJsonObject())
                    throw new IOException("upload result must be a JSON object");
                return parsed.getAsJsonObject();
            } catch(RuntimeException error) {
                throw new IOException("upload result is invalid JSON", error);
            }
        }
    }

    private static String requiredText(JsonObject value, String name, int maxLength)
            throws IOException {
        JsonElement field = value.get(name);
        if(field == null || !field.isJsonPrimitive())
            throw new IOException("upload result is missing " + name);
        final String text;
        try { text = field.getAsString(); }
        catch(RuntimeException error) {
            throw new IOException("upload result has invalid " + name, error);
        }
        if(text.isEmpty() || text.length() > maxLength)
            throw new IOException("upload result has invalid " + name);
        for(int i = 0; i < text.length(); i++)
            if(text.charAt(i) < 0x20 || text.charAt(i) == 0x7f)
                throw new IOException("upload result has invalid " + name);
        return text;
    }

    private static long optionalLong(JsonObject value, String name, long fallback)
            throws IOException {
        JsonElement field = value.get(name);
        if(field == null || field.isJsonNull()) return fallback;
        try { return field.getAsLong(); }
        catch(RuntimeException error) {
            throw new IOException("upload result has invalid " + name, error);
        }
    }

    public static final class Receipt {
        public final String sessionId;
        public final String caseCode;
        public final String archiveSha256;
        public final long archiveSizeBytes;
        public final long completedAtEpochMillis;
        public final long remainingDailyUploads;

        Receipt(String sessionId, String caseCode, String archiveSha256,
                long archiveSizeBytes, long completedAtEpochMillis,
                long remainingDailyUploads) {
            this.sessionId = sessionId;
            this.caseCode = caseCode;
            this.archiveSha256 = archiveSha256;
            this.archiveSizeBytes = archiveSizeBytes;
            this.completedAtEpochMillis = completedAtEpochMillis;
            this.remainingDailyUploads = remainingDailyUploads;
        }

        private String receiptId() { return sessionId + "\n" + caseCode; }
    }
}
