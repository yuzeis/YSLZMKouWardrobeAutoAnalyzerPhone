package com.emanuelef.remote_capture.yka.diagnostics;

import android.content.Context;

import com.emanuelef.remote_capture.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The part of the application log that belongs to one capture session: from the moment the
 * session starts until the next one does. The log file itself covers the whole process, and
 * consent to upload covers a single session, so nothing outside that part may leave the app.
 */
public final class YkaSessionLog {
    // The log file is recreated by every process, so its offsets live as long as this map.
    private static final Map<String, Long> STARTS = new LinkedHashMap<>();

    private YkaSessionLog() { }

    static void begin(Context context, String sessionId) {
        synchronized(STARTS) {
            STARTS.put(sessionId, logFile(context).length());
        }
    }

    /** Writes the whole session part. Writes nothing for a session of an earlier process. */
    public static void copyTo(Context context, String sessionId, OutputStream output)
            throws IOException {
        copyTo(context, sessionId, output, Long.MAX_VALUE);
    }

    /** The end of the session part, or null for a session of an earlier process. */
    static String tail(Context context, String sessionId, int maxBytes) {
        if(range(context, sessionId) == null) return null;
        try(ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            copyTo(context, sessionId, output, maxBytes);
            return output.toString(StandardCharsets.UTF_8.name());
        } catch(IOException error) {
            return "log read failed: " + error.getMessage();
        }
    }

    private static void copyTo(Context context, String sessionId, OutputStream output,
                               long maxBytes) throws IOException {
        long[] range = range(context, sessionId);
        if(range == null || range[1] <= range[0]) return;
        long remaining = Math.min(maxBytes, range[1] - range[0]);
        try(RandomAccessFile input = new RandomAccessFile(logFile(context), "r")) {
            input.seek(range[1] - remaining);
            byte[] buffer = new byte[64 * 1024];
            while(remaining > 0) {
                int read = input.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if(read < 0) return;
                output.write(buffer, 0, read);
                remaining -= read;
            }
        }
    }

    private static long[] range(Context context, String sessionId) {
        long length = logFile(context).length();
        synchronized(STARTS) {
            Long start = STARTS.get(sessionId);
            if(start == null) return null;
            boolean passed = false;
            for(Map.Entry<String, Long> entry : STARTS.entrySet()) {
                if(passed) return new long[] { start, Math.min(length, entry.getValue()) };
                passed = entry.getKey().equals(sessionId);
            }
            return new long[] { start, length };
        }
    }

    private static File logFile(Context context) {
        return new File(context.getCacheDir(), Log.DEFAULT_LOGGER_PATH);
    }
}
