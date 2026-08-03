package com.emanuelef.remote_capture.yka.diagnostics;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

/** Thread-safe bounded history of completed or failed diagnostics. */
public final class YkaDiagnosticRepository {
    public static final int DEFAULT_LIMIT = 5;
    private final int limit;
    private final Deque<YkaDiagnosticSession> sessions = new ArrayDeque<>();
    private final File persistenceFile;
    private final Gson gson = new Gson();

    public YkaDiagnosticRepository() {
        this(DEFAULT_LIMIT, null);
    }

    public YkaDiagnosticRepository(int limit) {
        this(limit, null);
    }

    public YkaDiagnosticRepository(Context context) {
        this(DEFAULT_LIMIT, context);
    }

    public YkaDiagnosticRepository(int limit, Context context) {
        if (limit < 1) throw new IllegalArgumentException("limit must be positive");
        this.limit = limit;
        this.persistenceFile = context == null ? null : new File(context.getApplicationContext().getFilesDir(), "yka-diagnostics.json");
        load();
    }

    public synchronized void add(YkaDiagnosticSession session) {
        if (session == null) throw new IllegalArgumentException("session must not be null");
        sessions.remove(session);
        sessions.addFirst(session);
        while (sessions.size() > limit) sessions.removeLast();
        persist();
    }

    /** Persists an existing session without making an older async callback look newest. */
    public synchronized void update(YkaDiagnosticSession session) {
        if(session == null) throw new IllegalArgumentException("session must not be null");
        if(!sessions.contains(session)) {
            add(session);
            return;
        }
        persist();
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

    private void persist() {
        if (persistenceFile == null) return;
        File tmp = new File(persistenceFile.getParentFile(), persistenceFile.getName() + ".tmp");
        List<String> json = new ArrayList<>();
        for (YkaDiagnosticSession session : sessions) json.add(session.toJson());
        try (Writer writer = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            gson.toJson(json, writer);
        } catch (Exception ignored) {
            // Diagnostics must never affect capture; retain the in-memory copy.
            return;
        }
        if (!tmp.renameTo(persistenceFile)) {
            // Windows/Android can reject replace when the target exists.
            if (persistenceFile.delete()) tmp.renameTo(persistenceFile);
        }
    }
}
