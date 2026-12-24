/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;

import com.emanuelef.remote_capture.PCAPdroid;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.Locale;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/** Best-effort Gitee updater. It never blocks app startup or capture start. */
public final class YkaConfigUpdater {
    private static final String TAG = "YkaConfigUpdater";
    private static final String SOURCE_ASSET = "yka/YKAUpdateSource.json";
    private static final Executor EXECUTOR = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-config-update");
        thread.setDaemon(true);
        return thread;
    });

    /** Minimum spacing between foreground-triggered update checks. */
    static final long MIN_CHECK_INTERVAL_MS = 10L * 60L * 1000L;
    private static final AtomicLong LAST_CHECK = new AtomicLong(0L);
    private static final AtomicLong FINISHED_CHECKS = new AtomicLong(0L);
    private static volatile Listener sListener;

    /** Notified on the main thread after every finished check, successful or not. */
    public interface Listener {
        void onConfigUpdateFinished();
    }

    private YkaConfigUpdater() {}

    public static void setListener(Listener listener) {
        sListener = listener;
    }

    public static void clearListener(Listener listener) {
        if(sListener == listener)
            sListener = null;
    }

    /** Count of finished checks, so a resumed screen can tell whether it missed one. */
    public static long finishedChecks() {
        return FINISHED_CHECKS.get();
    }

    /** Unconditional check; used at process start. */
    public static void schedule(Context context) {
        // Unit tests start the real application class and must not depend on the network.
        if(PCAPdroid.isUnderTest())
            return;
        Context app = context.getApplicationContext();
        LAST_CHECK.set(SystemClock.elapsedRealtime());
        schedule(app, EXECUTOR, target -> {
            try {
                updateOnce(target);
            } finally {
                FINISHED_CHECKS.incrementAndGet();
                notifyListener();
            }
        });
    }

    /** Throttled check for foreground entry and capture start. */
    public static void scheduleIfDue(Context context) {
        long now = SystemClock.elapsedRealtime();
        long last = LAST_CHECK.get();
        if(last != 0L && now - last < MIN_CHECK_INTERVAL_MS)
            return;
        if(LAST_CHECK.compareAndSet(last, now))
            schedule(context);
    }

    private static void notifyListener() {
        Listener listener = sListener;
        if(listener != null)
            new Handler(Looper.getMainLooper()).post(() -> {
                Listener current = sListener;
                if(current != null)
                    current.onConfigUpdateFinished();
            });
    }

    static void schedule(Context context, Executor executor, UpdateAction action) {
        executor.execute(() -> runQuietly(context, action));
    }

    static void runQuietly(Context context, UpdateAction action) {
        try {
            action.run(context);
        } catch(Exception error) {
            Log.d(TAG, "Configuration update skipped", error);
        } catch(StackOverflowError | OutOfMemoryError | LinkageError resourceError) {
            Log.w(TAG, "Configuration update skipped: runtime resource unavailable");
        }
    }

    static void updateOnce(Context context) throws IOException {
        Source source = Source.load(context);
        if(!source.enabled) return;
        updateOnce(source, YkaConfigStore.open(context),
                YkaConfigDictionaryPairStore.open(context),
                url -> (HttpURLConnection)url.openConnection());
    }

    static void updateOnce(Source source, YkaConfigStore store,
                           YkaConfigDictionaryPairStore pairStore, ConnectionFactory factory)
            throws IOException {
        URL url = parseAllowedUrl(source.url);
        // Conditional requests are only safe when a committed pair manifest can answer
        // a 304. That manifest may name the built-in config (no current.json).
        String etag = pairStore.hasCommittedManifest() ? store.storedEtag() : null;
        for(int redirects = 0; redirects <= 5; redirects++) {
            HttpURLConnection connection = open(source, factory, url, etag);
            try {
                int status = connection.getResponseCode();
                if(isRedirect(status)) {
                    String location = connection.getHeaderField("Location");
                    if(location == null || redirects == 5)
                        throw new IOException("invalid configuration redirect");
                    url = parseAllowedUrl(new URL(url, location).toString());
                    continue;
                }
                boolean unchanged = status == HttpURLConnection.HTTP_NOT_MODIFIED;
                if(!unchanged && status != HttpURLConnection.HTTP_OK)
                    throw new IOException("configuration request returned " + status);
                try {
                    byte[] document;
                    if(unchanged) {
                        validateNotModified(etag, connection.getHeaderField("ETag"));
                        try {
                            document = pairStore.activeManifestConfigDocumentBytes();
                        } catch(RuntimeException error) {
                            throw new IOException(
                                    "active configuration/dictionary manifest is unavailable",
                                    error);
                        }
                    } else {
                        document = readDocument(connection, YkaConfigVerifier.MAX_BUNDLE_BYTES,
                                "configuration response size is invalid");
                    }
                    DictionaryDownload dictionary = downloadDictionary(source, pairStore, factory);
                    // Discard the previous config validator before replacing the committed pair.
                    if(!unchanged)
                        store.clearEtag();
                    activateDownloadedPair(pairStore, status, document, dictionary.document);
                    if(!unchanged)
                        store.saveEtag(connection.getHeaderField("ETag"));
                    if(dictionary.resourceUrl != null) {
                        try {
                            pairStore.saveDictionaryValidator(source.dictionaryUrl,
                                    dictionary.resourceUrl, dictionary.etag, dictionary.document);
                        } catch(IllegalStateException error) {
                            Log.d(TAG, "Could not save the dictionary validator", error);
                        }
                    }
                } catch(IOException error) {
                    // Recheck the full configuration next time if a 304 failed.
                    if(unchanged)
                        store.clearEtag();
                    throw error;
                }
                return;
            } finally {
                connection.disconnect();
            }
        }
    }

    /** Package-private seam for deterministic response-order tests. */
    static boolean activateDownloadedPair(YkaConfigDictionaryPairStore pairStore,
                                         int configStatus, byte[] configBytes,
                                         byte[] dictionaryBytes) throws IOException {
        if(configStatus != HttpURLConnection.HTTP_OK
                && configStatus != HttpURLConnection.HTTP_NOT_MODIFIED)
            throw new IOException("configuration request returned " + configStatus);
        if(pairStore == null || configBytes == null || dictionaryBytes == null)
            throw new IOException("configuration/dictionary candidate is unavailable");
        try {
            if(configStatus == HttpURLConnection.HTTP_NOT_MODIFIED
                    && !pairStore.hasCommittedManifest())
                throw new IOException(
                        "304 requires a committed configuration/dictionary manifest");
            boolean accepted = pairStore.activateRemotePair(configBytes, dictionaryBytes);
            pairStore.recordSuccessfulUpdate();
            return accepted;
        } catch(RuntimeException error) {
            throw new IOException("configuration/dictionary pair was rejected", error);
        }
    }

    private static DictionaryDownload downloadDictionary(Source source,
                                                          YkaConfigDictionaryPairStore pairStore,
                                                          ConnectionFactory factory)
            throws IOException {
        if(source.dictionaryUrl == null || source.dictionaryUrl.isEmpty())
            throw new IOException("C1 dictionary URL is unavailable");
        URL url = parseAllowedUrl(source.dictionaryUrl);
        YkaConfigDictionaryPairStore.DictionaryValidator validator =
                pairStore.dictionaryValidator(source.dictionaryUrl);
        for(int redirects = 0; redirects <= 5; redirects++) {
            String resource = url.toExternalForm();
            String etag = validator != null && resource.equals(validator.resourceUrl)
                    ? validator.etag : null;
            HttpURLConnection connection = open(source, factory, url, etag);
            try {
                int status = connection.getResponseCode();
                String responseEtag = connection.getHeaderField("ETag");
                if(status == HttpURLConnection.HTTP_NOT_MODIFIED) {
                    try {
                        validateNotModified(etag, responseEtag);
                        byte[] bytes = pairStore.dictionaryDocumentForNotModified(validator);
                        if(bytes == null)
                            throw new IOException("verified dictionary for 304 is unavailable");
                        return new DictionaryDownload(bytes, null, null);
                    } catch(IOException error) {
                        if(etag != null)
                            pairStore.forgetDictionaryValidator(validator);
                        throw error;
                    }
                }
                if(isRedirect(status)) {
                    String location = connection.getHeaderField("Location");
                    if(location == null || redirects == 5)
                        throw new IOException("invalid dictionary redirect");
                    url = parseAllowedUrl(new URL(url, location).toString());
                    continue;
                }
                if(status != HttpURLConnection.HTTP_OK)
                    throw new IOException("dictionary request returned " + status);
                byte[] bytes = readDocument(connection, YkaC1Dictionary.MAX_DICTIONARY_BYTES,
                        "C1 dictionary response size is invalid");
                return new DictionaryDownload(bytes, resource, responseEtag);
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException("invalid dictionary redirect");
    }

    private static HttpURLConnection open(Source source, ConnectionFactory factory, URL url,
                                          String etag) throws IOException {
        HttpURLConnection connection = factory.open(url);
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(source.connectTimeoutMs);
        connection.setReadTimeout(source.readTimeoutMs);
        connection.setUseCaches(false);
        connection.setRequestProperty("Accept", "application/json");
        connection.setRequestProperty("Accept-Encoding", "identity");
        connection.setRequestProperty("User-Agent", "YKAPhone-config/1");
        if(etag != null)
            connection.setRequestProperty("If-None-Match", etag);
        return connection;
    }

    private static byte[] readDocument(HttpURLConnection connection, int maximum,
                                       String sizeError) throws IOException {
        if(connection.getContentLength() > maximum)
            throw new IOException(sizeError);
        return YkaConfigFiles.readBounded(connection.getInputStream(), maximum);
    }

    private static final class DictionaryDownload {
        final byte[] document;
        final String resourceUrl;
        final String etag;

        DictionaryDownload(byte[] document, String resourceUrl, String etag) {
            this.document = document;
            this.resourceUrl = resourceUrl;
            this.etag = etag;
        }
    }

    static boolean isAllowedUrl(String value) {
        try {
            parseAllowedUrl(value);
            return true;
        } catch(IOException error) {
            return false;
        }
    }

    static void validateNotModified(String requestEtag, String responseEtag)
            throws IOException {
        String requested = YkaConfigStore.normalizeEtag(requestEtag);
        String returned = YkaConfigStore.normalizeEtag(responseEtag);
        if(requested == null || returned == null || !requested.equals(returned))
            throw new IOException(
                    "not-modified response has no matching verified ETag");
    }

    private static URL parseAllowedUrl(String value) throws IOException {
        final URL url;
        try {
            url = new URL(value);
        } catch(MalformedURLException error) {
            throw new IOException("configuration URL is invalid", error);
        }
        String host = url.getHost().toLowerCase(Locale.ROOT);
        int port = url.getPort();
        if(!"https".equalsIgnoreCase(url.getProtocol())
                || (!"gitee.com".equals(host)
                && !"raw.giteeusercontent.com".equals(host))
                || (port != -1 && port != 443)
                || url.getUserInfo() != null)
            throw new IOException("configuration URL is not allowed");
        return url;
    }

    private static boolean isRedirect(int status) {
        return status == HttpURLConnection.HTTP_MOVED_PERM
                || status == HttpURLConnection.HTTP_MOVED_TEMP
                || status == HttpURLConnection.HTTP_SEE_OTHER
                || status == 307 || status == 308;
    }

    static final class Source {
        final boolean enabled;
        final String url;
        final String dictionaryUrl;
        final int connectTimeoutMs;
        final int readTimeoutMs;

        Source(boolean enabled, String url, String dictionaryUrl,
               int connectTimeoutMs, int readTimeoutMs) {
            this.enabled = enabled;
            this.url = url;
            this.dictionaryUrl = dictionaryUrl;
            this.connectTimeoutMs = connectTimeoutMs;
            this.readTimeoutMs = readTimeoutMs;
        }

        static Source load(Context context) throws IOException {
            byte[] bytes = YkaConfigFiles.readBounded(
                    context.getAssets().open(SOURCE_ASSET), 16 * 1024);
            JsonElement parsed;
            try {
                parsed = JsonParser.parseString(new String(bytes,
                        java.nio.charset.StandardCharsets.UTF_8));
            } catch(RuntimeException error) {
                throw new IOException("configuration update source is invalid", error);
            }
            if(!parsed.isJsonObject())
                throw new IOException("configuration update source root is invalid");
            JsonObject root = parsed.getAsJsonObject();
            if(integer(root, "schema_version", 0) != 1)
                throw new IOException("configuration update source schema is invalid");
            boolean enabled = bool(root, "enabled");
            String url = string(root, "url");
            String dictionaryUrl = string(root, "dictionary_url");
            int connect = integer(root, "connect_timeout_ms", 1500);
            int read = integer(root, "read_timeout_ms", 2500);
            if(connect < 250 || connect > 30_000 || read < 250 || read > 60_000)
                throw new IOException("configuration update timeout is invalid");
            if(enabled && (url == null || url.isEmpty()))
                throw new IOException("enabled configuration source has no URL");
            return new Source(enabled, url == null ? "" : url,
                    dictionaryUrl == null ? "" : dictionaryUrl, connect, read);
        }

        private static int integer(JsonObject source, String key, int fallback) {
            JsonElement value = source.get(key);
            if(value == null || !value.isJsonPrimitive()
                    || !value.getAsJsonPrimitive().isNumber())
                return fallback;
            try {
                String text = value.getAsString();
                return text.matches("(?:0|[1-9][0-9]*)")
                        ? Integer.parseInt(text) : fallback;
            } catch(RuntimeException error) {
                return fallback;
            }
        }

        private static boolean bool(JsonObject source, String key) {
            JsonElement value = source.get(key);
            return value != null && value.isJsonPrimitive()
                    && value.getAsJsonPrimitive().isBoolean()
                    && value.getAsBoolean();
        }

        private static String string(JsonObject source, String key) {
            JsonElement value = source.get(key);
            return value != null && value.isJsonPrimitive()
                    && value.getAsJsonPrimitive().isString()
                    ? value.getAsString() : null;
        }
    }

    interface UpdateAction {
        void run(Context context) throws Exception;
    }

    interface ConnectionFactory {
        HttpURLConnection open(URL url) throws IOException;
    }
}
