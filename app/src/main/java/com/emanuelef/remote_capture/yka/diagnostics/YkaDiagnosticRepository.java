package com.emanuelef.remote_capture.yka.diagnostics;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

/**
 * Thread-safe bounded history of completed or failed diagnostics.
 *
 * <p>Callers include the VPN packet thread (traffic stats every 2 s) and the main thread,
 * so persistence never runs on the caller: {@link #add}/{@link #update}/{@link #clear}
 * only mark the history dirty and a single background writer serializes and rewrites the
 * file after a short coalescing delay.</p>
 */
public final class YkaDiagnosticRepository {
    public static final int DEFAULT_LIMIT = 5;
    static final long WRITE_DELAY_MS = 1_000L;
    private static final String FILE_NAME = "yka-diagnostics.json";
    /** One writer for every repository instance, so writes to the same file never interleave. */
    private static final ExecutorService WRITER = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-diagnostics-writer");
        thread.setDaemon(true);
        return thread;
    });
    private static YkaDiagnosticRepository shared;

    private final int limit;
    private final Deque<YkaDiagnosticSession> sessions = new ArrayDeque<>();
    private final File persistenceFile;
    private final long writeDelayMillis;
    private final Gson gson = new Gson();
    private boolean writeScheduled;
    private Future<?> lastWrite;
    private volatile boolean persistenceFailed;

    public YkaDiagnosticRepository() {
        this(DEFAULT_LIMIT, (File) null, 0L);
    }

    public YkaDiagnosticRepository(int limit) {
        this(limit, (File) null, 0L);
    }

    public YkaDiagnosticRepository(Context context) {
        this(DEFAULT_LIMIT, context);
    }

    public YkaDiagnosticRepository(int limit, Context context) {
        this(limit, context == null ? null
                : new File(context.getApplicationContext().getFilesDir(), FILE_NAME),
                WRITE_DELAY_MS);
    }

    YkaDiagnosticRepository(int limit, File persistenceFile, long writeDelayMillis) {
        if (limit < 1) throw new IllegalArgumentException("limit must be positive");
        this.limit = limit;
        this.persistenceFile = persistenceFile;
        this.writeDelayMillis = Math.max(0L, writeDelayMillis);
        load();
    }

    /**
     * The process-wide history. The recorder and the viewer must share it: a second
     * instance would keep its own copy and overwrite the other's changes (for example a
     * "clear" would be undone by the next write).
     */
    public static synchronized YkaDiagnosticRepository shared(Context context) {
        if (shared == null) shared = new YkaDiagnosticRepository(context);
        return shared;
    }

    public synchronized void add(YkaDiagnosticSession session) {
        if (session == null) throw new IllegalArgumentException("session must not be null");
        sessions.remove(session);
        sessions.addFirst(session);
        while (sessions.size() > limit) sessions.removeLast();
        persist();
    }

    /** Persists a retained session without restoring cleared or evicted history. */
    public synchronized void update(YkaDiagnosticSession session) {
        if(session == null) throw new IllegalArgumentException("session must not be null");
        if(sessions.contains(session)) persist();
    }

    public synchronized YkaDiagnosticSession latest() {
        return sessions.peekFirst();
    }

    public synchronized List<YkaDiagnosticSession> snapshot() {
        return Collections.unmodifiableList(new ArrayList<>(sessions));
    }

    public synchronized void clear() {
        sessions.clear();
        persist();
    }

    boolean persistenceFailed() {
        return persistenceFailed;
    }

    /** Blocks until every write requested so far has reached the file. */
    void flush() throws Exception {
        Future<?> pending;
        synchronized (this) {
            pending = lastWrite;
        }
        if (pending != null) pending.get(10, TimeUnit.SECONDS);
        WRITER.submit(() -> { }).get(10, TimeUnit.SECONDS);
    }

    private void load() {
        if (persistenceFile == null || !persistenceFile.isFile()) return;
        try (Reader reader = new InputStreamReader(new java.io.FileInputStream(persistenceFile), StandardCharsets.UTF_8)) {
            List<String> json = gson.fromJson(reader, new TypeToken<List<String>>() { }.getType());
            if (json == null) return;
            for (String value : json) {
                if (value == null) continue;
                try {
                    YkaDiagnosticSession session = YkaDiagnosticSession.fromJson(value);
                    if (session != null) sessions.addLast(session);
                } catch (RuntimeException ignored) { }
                if (sessions.size() >= limit) break;
            }
        } catch (Exception ignored) { }
    }

    /** Called with this repository's monitor held; only schedules the write. */
    private void persist() {
        if (persistenceFile == null || writeScheduled) return;
        writeScheduled = true;
        try {
            lastWrite = WRITER.submit(() -> {
                if (writeDelayMillis > 0) {
                    try {
                        Thread.sleep(writeDelayMillis);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                try {
                    writeNow();
                    persistenceFailed = false;
                } catch (IOException | RuntimeException error) {
                    persistenceFailed = true;
                    throw error;
                }
                return null;
            });
        } catch (RuntimeException rejected) {
            writeScheduled = false;
            persistenceFailed = true;
        }
    }

    private void writeNow() throws IOException {
        List<YkaDiagnosticSession> copy;
        synchronized (this) {
            writeScheduled = false;
            copy = new ArrayList<>(sessions);
        }
        // Serialize outside the repository monitor; each session guards its own state.
        List<String> json = new ArrayList<>(copy.size());
        for (YkaDiagnosticSession session : copy) json.add(session.toJson());
        File tmp = new File(persistenceFile.getParentFile(), persistenceFile.getName() + ".tmp");
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            gson.toJson(json, writer);
        }
        // Windows JVM tests may need to remove the old pathname before replacing it.
        if (!tmp.renameTo(persistenceFile)
                && !(persistenceFile.delete() && tmp.renameTo(persistenceFile)))
            throw new IOException("cannot replace diagnostic history");
    }
}
