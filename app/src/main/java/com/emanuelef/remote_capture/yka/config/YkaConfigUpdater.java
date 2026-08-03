/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.Log;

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

/** Best-effort Gitee updater. It never blocks app startup or capture start. */
public final class YkaConfigUpdater {
    private static final String TAG = "YkaConfigUpdater";
    private static final String SOURCE_ASSET = "yka/YKAUpdateSource.json";
    private static final Executor EXECUTOR = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "yka-config-update");
        thread.setDaemon(true);
        return thread;
    });

    private YkaConfigUpdater() {}

    public static void schedule(Context context) {
        Context app = context.getApplicationContext();
        schedule(app, EXECUTOR, YkaConfigUpdater::updateOnce);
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
        URL url = parseAllowedUrl(source.url);
        YkaConfigStore store = YkaConfigStore.open(context);
        YkaConfigDictionaryPairStore pairStore =
                YkaConfigDictionaryPairStore.open(context);
        String etag = store.etag();
        for(int redirects = 0; redirects <= 5; redirects++) {
            HttpURLConnection connection = (HttpURLConnection)url.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(source.connectTimeoutMs);
            connection.setReadTimeout(source.readTimeoutMs);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("User-Agent", "YKAPhone-config/1");
            if(etag != null && !etag.isEmpty())
                connection.setRequestProperty("If-None-Match", etag);
            try {
                int status = connection.getResponseCode();
                if(status == HttpURLConnection.HTTP_NOT_MODIFIED) {
                    validateNotModified(etag, connection.getHeaderField("ETag"));
                    if(source.dictionaryUrl == null || source.dictionaryUrl.isEmpty())
                        throw new IOException("C1 dictionary URL is unavailable");
                    byte[] dictionary = download(source.dictionaryUrl, source);
                    byte[] currentConfig;
                    try {
                        currentConfig =
                                pairStore.activeManifestConfigDocumentBytes();
                    } catch(RuntimeException error) {
                        throw new IOException(
                                "active configuration/dictionary manifest is unavailable",
                                error);
                    }
                    activateDownloadedPair(pairStore, HttpURLConnection.HTTP_NOT_MODIFIED,
                            currentConfig, dictionary);
                    return;
                }
                if(isRedirect(status)) {
                    String location = connection.getHeaderField("Location");
                    if(location == null || redirects == 5)
                        throw new IOException("invalid configuration redirect");
                    url = parseAllowedUrl(new URL(url, location).toString());
                    continue;
                }
                if(status != HttpURLConnection.HTTP_OK)
                    throw new IOException("configuration request returned " + status);
                int declaredLength = connection.getContentLength();
                if(declaredLength > YkaConfigVerifier.MAX_BUNDLE_BYTES)
                    throw new IOException("configuration response size is invalid");
                byte[] document;
                try(InputStream input = connection.getInputStream()) {
                    document = YkaConfigStore.readBounded(input,
                            YkaConfigVerifier.MAX_BUNDLE_BYTES);
                }
                if(source.dictionaryUrl == null || source.dictionaryUrl.isEmpty())
                    throw new IOException("C1 dictionary URL is unavailable");
                byte[] dictionary = download(source.dictionaryUrl, source);
                activateDownloadedPair(pairStore, HttpURLConnection.HTTP_OK,
                        document, dictionary);
                String responseEtag = connection.getHeaderField("ETag");
                if(responseEtag != null) store.saveEtag(responseEtag);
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
            return pairStore.activateRemotePair(configBytes, dictionaryBytes);
        } catch(RuntimeException error) {
            throw new IOException("configuration/dictionary pair was rejected", error);
        }
    }

    private static byte[] download(String value, Source source) throws IOException {
        URL url = parseAllowedUrl(value);
        for(int redirects = 0; redirects <= 5; redirects++) {
            HttpURLConnection connection = (HttpURLConnection)url.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(source.connectTimeoutMs);
            connection.setReadTimeout(source.readTimeoutMs);
            connection.setUseCaches(false);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("User-Agent", "YKAPhone-config/1");
            try {
                int status = connection.getResponseCode();
                if(isRedirect(status)) {
                    String location = connection.getHeaderField("Location");
                    if(location == null || redirects == 5)
                        throw new IOException("invalid dictionary redirect");
                    url = parseAllowedUrl(new URL(url, location).toString());
                    continue;
                }
                if(status != HttpURLConnection.HTTP_OK)
                    throw new IOException("dictionary request returned " + status);
                int declaredLength = connection.getContentLength();
                if(declaredLength > YkaC1Dictionary.MAX_DICTIONARY_BYTES)
                    throw new IOException("C1 dictionary response size is invalid");
                try(InputStream input = connection.getInputStream()) {
                    return YkaConfigStore.readBounded(input,
                            YkaC1Dictionary.MAX_DICTIONARY_BYTES);
                }
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException("invalid dictionary redirect");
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

    private static final class Source {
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
            byte[] bytes = YkaConfigStore.readBounded(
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
}
