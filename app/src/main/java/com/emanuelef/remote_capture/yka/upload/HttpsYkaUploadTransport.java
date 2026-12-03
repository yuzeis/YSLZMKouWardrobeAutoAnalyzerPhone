package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;

import com.emanuelef.remote_capture.R;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.HttpURLConnection;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Objects;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * HTTPS-only collector transport. It pins the bundled collector CA for every API level and
 * retains Android's Network Security Config as a second declarative boundary on API 24+.
 */
public final class HttpsYkaUploadTransport implements YkaUploadTransport {
    public interface ConnectionFactory {
        HttpsURLConnection open(URL url) throws IOException;
    }

    private static final int TIMEOUT_MS = 30_000;
    private static final int WRITE_BLOCK_BYTES = 16 * 1024;
    private static final ScheduledThreadPoolExecutor WRITE_TIMER = new ScheduledThreadPoolExecutor(1, job -> {
        Thread thread = new Thread(job, "YkaUploadWriteTimeout");
        thread.setDaemon(true);
        return thread;
    });
    static { WRITE_TIMER.setRemoveOnCancelPolicy(true); }
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private final ConnectionFactory connections;
    private final SSLSocketFactory socketFactory;
    private final String installationToken;

    public HttpsYkaUploadTransport(Context context, String installationToken) throws IOException {
        this(url -> {
            if (!"https".equalsIgnoreCase(url.getProtocol())) throw new IOException("HTTPS is required");
            return (HttpsURLConnection) url.openConnection();
        }, createPinnedSocketFactory(context), installationToken);
    }

    /** Test seam: callers must inject an HTTPS connection and no production trust material. */
    HttpsYkaUploadTransport(ConnectionFactory connections, String installationToken) {
        this(connections, null, installationToken);
    }

    HttpsYkaUploadTransport(Context context, ConnectionFactory connections,
                            String installationToken) throws IOException {
        this(connections, createPinnedSocketFactory(context), installationToken);
    }

    private HttpsYkaUploadTransport(ConnectionFactory connections,
                                    SSLSocketFactory socketFactory,
                                    String installationToken) {
        this.connections = Objects.requireNonNull(connections, "connections");
        this.socketFactory = socketFactory;
        this.installationToken = requireInstallationToken(installationToken);
    }

    static X509TrustManager createPinnedTrustManager(Context context) throws IOException {
        Objects.requireNonNull(context, "context");
        try {
            X509Certificate ca;
            try(InputStream input = context.getResources().openRawResource(R.raw.yka_collector_ca)) {
                Collection<? extends Certificate> certificates = CertificateFactory
                        .getInstance("X.509").generateCertificates(input);
                if(certificates.size() != 1 || !(certificates.iterator().next() instanceof X509Certificate))
                    throw new IOException("collector CA resource must contain exactly one X.509 certificate");
                ca = (X509Certificate) certificates.iterator().next();
            }
            ca.checkValidity();
            if(ca.getBasicConstraints() < 0)
                throw new IOException("collector trust anchor is not a CA certificate");

            KeyStore pinned = KeyStore.getInstance(KeyStore.getDefaultType());
            pinned.load(null, null);
            pinned.setCertificateEntry("yka-collector-ca", ca);
            TrustManagerFactory factory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            factory.init(pinned);
            X509TrustManager selected = null;
            for(TrustManager manager : factory.getTrustManagers()) {
                if(manager instanceof X509TrustManager) {
                    if(selected != null)
                        throw new IOException("multiple collector X.509 trust managers");
                    selected = (X509TrustManager) manager;
                }
            }
            if(selected == null) throw new IOException("collector X.509 trust manager unavailable");
            return selected;
        } catch(GeneralSecurityException securityFailure) {
            throw new IOException("could not initialize collector CA pin", securityFailure);
        }
    }

    private static SSLSocketFactory createPinnedSocketFactory(Context context) throws IOException {
        try {
            X509TrustManager trustManager = createPinnedTrustManager(context);
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, new TrustManager[]{trustManager}, null);
            return ssl.getSocketFactory();
        } catch(GeneralSecurityException securityFailure) {
            throw new IOException("could not initialize collector TLS context", securityFailure);
        }
    }

    @Override public YkaUploadProtocol.InitializeResponse initialize(YkaCollectorEndpoint endpoint,
                                                                       YkaUploadProtocol.InitializeRequest request) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("idempotency_key", request.idempotencyKey);
        body.addProperty("session_id", request.sessionId);
        body.addProperty("archive_size_bytes", request.archiveSizeBytes);
        body.addProperty("archive_sha256", request.archiveSha256);
        body.addProperty("manifest_sha256", request.manifestSha256);
        JsonObject response = jsonRequest(endpoint, "POST", "/v1/uploads/init", body.toString().getBytes(StandardCharsets.UTF_8),
                "application/json", request.idempotencyKey, true);
        YkaUploadProtocol.FinalizeResponse commitAck = completedAck(response);
        try {
            String uploadId = required(response, "upload_id");
            int chunkSize = requiredInt(response, "chunk_size_bytes");
            long remaining = optionalLong(response, "remaining_daily_uploads", -1);
            boolean hasReceivedBytes = response.has("received_bytes");
            if(hasReceivedBytes != response.has("next_part"))
                throw new IOException("collector initialize response has an incomplete resume position");
            YkaUploadProtocol.InitializeResponse initialized = hasReceivedBytes
                    ? new YkaUploadProtocol.InitializeResponse(uploadId, chunkSize, remaining,
                            commitAck != null, commitAck, optionalLong(response, "received_bytes", 0),
                            requiredInt(response, "next_part"))
                    : new YkaUploadProtocol.InitializeResponse(uploadId, chunkSize, remaining,
                            commitAck != null, commitAck);
            initialized.requireResumePositionForArchive(request.archiveSizeBytes);
            return initialized;
        } catch(IllegalArgumentException malformed) {
            throw new IOException("collector initialize response is invalid", malformed);
        }
    }

    @Override public void uploadChunk(YkaCollectorEndpoint endpoint, YkaUploadProtocol.ChunkRequest request) throws IOException {
        HttpsURLConnection connection = open(endpoint, "/v1/uploads/" + request.uploadId + "/chunks/" + request.partIndex,
                "PUT", "application/octet-stream");
        connection.setRequestProperty("X-YKA-Chunk-SHA256", request.sha256);
        connection.setRequestProperty("X-YKA-Chunk-Offset", Long.toString(request.offsetBytes));
        connection.setFixedLengthStreamingMode(request.bytes.length);
        try {
            writeChunkBody(connection, request.bytes, TIMEOUT_MS);
            readSuccessful(connection);
        } finally {
            connection.disconnect();
        }
    }

    // HttpsURLConnection has connect and read timeouts, but no write timeout.
    // Close this request if the body stops advancing while the network changes.
    static void writeChunkBody(HttpsURLConnection connection, byte[] bytes, long idleMillis)
            throws IOException {
        long idleNanos = TimeUnit.MILLISECONDS.toNanos(idleMillis);
        AtomicLong lastWrite = new AtomicLong(System.nanoTime());
        AtomicBoolean active = new AtomicBoolean(true);
        ScheduledFuture<?> timeout = WRITE_TIMER.scheduleWithFixedDelay(() -> {
            if(System.nanoTime() - lastWrite.get() >= idleNanos && active.compareAndSet(true, false))
                connection.disconnect();
        }, idleMillis, idleMillis, TimeUnit.MILLISECONDS);
        IOException failure = null;
        boolean timedOut;
        try(OutputStream output = connection.getOutputStream()) {
            for(int offset = 0; offset < bytes.length; offset += WRITE_BLOCK_BYTES) {
                int size = Math.min(WRITE_BLOCK_BYTES, bytes.length - offset);
                output.write(bytes, offset, size);
                lastWrite.set(System.nanoTime());
            }
        } catch(IOException error) {
            failure = error;
        } finally {
            timedOut = !active.getAndSet(false);
            timeout.cancel(false);
        }
        if(timedOut) {
            SocketTimeoutException error = new SocketTimeoutException("Diagnostic upload write timed out");
            if(failure != null) error.initCause(failure);
            throw error;
        }
        if(failure != null) throw failure;
    }

    @Override public YkaUploadProtocol.FinalizeResponse finalizeUpload(YkaCollectorEndpoint endpoint,
                                                                        YkaUploadProtocol.FinalizeRequest request) throws IOException {
        JsonObject body = new JsonObject();
        body.addProperty("archive_sha256", request.archiveSha256);
        body.addProperty("manifest_sha256", request.manifestSha256);
        JsonObject response = jsonRequest(endpoint, "POST", "/v1/uploads/" + request.uploadId + "/finalize",
                body.toString().getBytes(StandardCharsets.UTF_8), "application/json", null, false);
        YkaUploadProtocol.FinalizeResponse ack = completedAck(response);
        if(ack == null) throw new IOException("collector finalize response missing commit ACK");
        return ack;
    }

    private static YkaUploadProtocol.FinalizeResponse completedAck(JsonObject response) throws IOException {
        JsonObject ack = response;
        boolean nestedAck = response.has("commit_ack");
        if(nestedAck) {
            JsonElement value = response.get("commit_ack");
            if(value == null || !value.isJsonObject())
                throw new IOException("collector commit_ack must be an object");
            ack = value.getAsJsonObject();
        }
        boolean completed = optionalBoolean(response, "completed", false);
        if(!completed && !nestedAck && !response.has("case_code"))
            return null;
        try {
            return new YkaUploadProtocol.FinalizeResponse(required(ack, "case_code"),
                    required(ack, "archive_sha256"),
                    optionalLong(ack, "expires_at_epoch_ms", 0));
        } catch(IllegalArgumentException malformed) {
            throw new IOException("collector commit ACK is invalid", malformed);
        }
    }

    private JsonObject jsonRequest(YkaCollectorEndpoint endpoint, String method, String path, byte[] bytes,
                                    String contentType, String idempotencyKey,
                                    boolean allowEndpointFallback) throws IOException {
        HttpsURLConnection connection;
        try {
            connection = open(endpoint, path, method, contentType);
        } catch(IOException failure) {
            throw classifyPreBodyFailure(endpoint, failure, allowEndpointFallback);
        }
        if (idempotencyKey != null) connection.setRequestProperty("Idempotency-Key", idempotencyKey);
        connection.setFixedLengthStreamingMode(bytes.length);
        OutputStream requestBody;
        try {
            requestBody = connection.getOutputStream();
        } catch(IOException failure) {
            connection.disconnect();
            throw classifyPreBodyFailure(endpoint, failure, allowEndpointFallback);
        }
        try(OutputStream output = requestBody) {
            // Once the stream is obtained, any failure is ambiguous and must never switch hosts.
            output.write(bytes);
        } catch(IOException ambiguousFailure) {
            connection.disconnect();
            throw ambiguousFailure;
        }
        try {
            return parseObject(readSuccessful(connection));
        } finally {
            connection.disconnect();
        }
    }

    private static IOException classifyPreBodyFailure(YkaCollectorEndpoint endpoint,
                                                       IOException failure,
                                                       boolean allowEndpointFallback) {
        if(allowEndpointFallback && isExplicitEndpointFailure(failure))
            return new YkaUploadEndpointUnavailableException(
                    "collector unavailable before request body submission: " + endpoint.hostname(), failure);
        return failure;
    }

    static boolean isExplicitEndpointFailure(Throwable failure) {
        for(Throwable current = failure; current != null; current = current.getCause()) {
            if(current instanceof UnknownHostException
                    || current instanceof ConnectException
                    || current instanceof NoRouteToHostException
                    || current instanceof SocketTimeoutException
                    || current instanceof SSLException)
                return true;
        }
        return false;
    }

    private HttpsURLConnection open(YkaCollectorEndpoint endpoint, String path, String method, String contentType)
            throws IOException {
        if(YkaCollectorEndpoint.isRetiredHostname(endpoint.hostname()))
            throw new IOException("collector hostname is retired");
        URL url = endpoint.httpsUrl(path);
        HttpsURLConnection connection = connections.open(url);
        if (connection == null || !"https".equalsIgnoreCase(connection.getURL().getProtocol()))
            throw new IOException("collector connection is not HTTPS");
        if (!endpoint.hostname().equalsIgnoreCase(connection.getURL().getHost()))
            throw new IOException("collector host changed before TLS validation");
        connection.setConnectTimeout(TIMEOUT_MS);
        connection.setReadTimeout(TIMEOUT_MS);
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setDoInput(true);
        connection.setDoOutput(true);
        connection.setRequestMethod(method);
        connection.setRequestProperty("Content-Type", contentType);
        connection.setRequestProperty("Accept", "application/json");
        connection.setRequestProperty("X-YKA-Install-Token", installationToken);
        if(socketFactory != null) connection.setSSLSocketFactory(socketFactory);
        HostnameVerifier platform = HttpsURLConnection.getDefaultHostnameVerifier();
        connection.setHostnameVerifier(new StrictHostnameVerifier(endpoint.hostname(), platform));
        return connection;
    }

    private static String requireInstallationToken(String value) {
        if(value == null || value.length() < 32 || value.length() > 256)
            throw new IllegalArgumentException("installation token must contain 32-256 ASCII characters");
        for(int i = 0; i < value.length(); i++) {
            char current = value.charAt(i);
            if(current < 0x21 || current > 0x7e)
                throw new IllegalArgumentException("installation token must contain 32-256 ASCII characters");
        }
        return value;
    }

    private static String readSuccessful(HttpsURLConnection connection) throws IOException {
        int code = connection.getResponseCode();
        if (code == 429) throw rateLimit(connection);
        if (code < 200 || code >= 300) {
            String detail;
            try {
                detail = read(connection.getErrorStream());
            } catch(IOException unreadableBody) {
                YkaUploadHttpException failure = new YkaUploadHttpException(
                        code, unreadableBody.getMessage());
                failure.addSuppressed(unreadableBody);
                throw failure;
            }
            throw new YkaUploadHttpException(code, detail);
        }
        return read(connection.getInputStream());
    }

    private static YkaUploadRateLimitException rateLimit(HttpsURLConnection connection) {
        long retry = parseLong(connection.getHeaderField("Retry-After"), -1);
        if(retry < 0) {
            long date = connection.getHeaderFieldDate("Retry-After", -1L);
            if(date >= 0) {
                long delay = Math.max(0L, date - System.currentTimeMillis());
                retry = delay / 1000 + (delay % 1000 == 0 ? 0 : 1);
            }
        }
        long remaining = -1;
        try {
            JsonObject response = parseObject(read(connection.getErrorStream()));
            retry = Math.max(retry, optionalLong(response, "retry_after_seconds", -1));
            remaining = optionalLong(response, "remaining_daily_uploads", -1);
        } catch (IOException ignored) { }
        return new YkaUploadRateLimitException(new YkaUploadProtocol.DailyLimit(retry, remaining));
    }

    private static JsonObject parseObject(String json) throws IOException {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if (!parsed.isJsonObject()) throw new IOException("collector response must be JSON object");
            return parsed.getAsJsonObject();
        } catch (RuntimeException badJson) {
            throw new IOException("invalid collector JSON response", badJson);
        }
    }

    private static String required(JsonObject object, String key) throws IOException {
        JsonElement value = object.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString())
            throw new IOException("collector response missing or invalid " + key);
        String text = value.getAsString();
        if(text.trim().isEmpty())
            throw new IOException("collector response missing " + key);
        return text;
    }

    private static int requiredInt(JsonObject object, String key) throws IOException {
        JsonPrimitive value = numericPrimitive(object, key, false);
        try {
            return value.getAsBigDecimal().intValueExact();
        } catch(ArithmeticException | NumberFormatException badValue) {
            throw new IOException("collector response has invalid " + key, badValue);
        }
    }

    private static long optionalLong(JsonObject object, String key, long fallback)
            throws IOException {
        if(!object.has(key))
            return fallback;
        JsonPrimitive value = numericPrimitive(object, key, true);
        try {
            return value.getAsBigDecimal().longValueExact();
        } catch(ArithmeticException | NumberFormatException badValue) {
            throw new IOException("collector response has invalid " + key, badValue);
        }
    }

    private static boolean optionalBoolean(JsonObject object, String key,
                                           boolean fallback) throws IOException {
        if(!object.has(key))
            return fallback;
        JsonElement value = object.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isBoolean())
            throw new IOException("collector response has invalid " + key);
        return value.getAsBoolean();
    }

    private static JsonPrimitive numericPrimitive(JsonObject object, String key,
                                                  boolean optional) throws IOException {
        JsonElement value = object.get(key);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isNumber()) {
            throw new IOException("collector response "
                    + (optional ? "has invalid " : "missing or invalid ") + key);
        }
        return value.getAsJsonPrimitive();
    }

    private static long parseLong(String value, long fallback) {
        try { return value == null ? fallback : Long.parseLong(value.trim()); }
        catch (NumberFormatException ignored) { return fallback; }
    }

    private static String read(InputStream input) throws IOException {
        if (input == null) return "";
        try (InputStream in = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            for (int read; (read = in.read(buffer)) >= 0;) {
                total = Math.addExact(total, read);
                if(total > MAX_RESPONSE_BYTES)
                    throw new IOException("collector response exceeds 1 MiB limit");
                output.write(buffer, 0, read);
            }
            return output.toString(StandardCharsets.UTF_8.name());
        }
    }

    static final class StrictHostnameVerifier implements HostnameVerifier {
        private final String expectedHost;
        private final HostnameVerifier delegate;

        StrictHostnameVerifier(String expectedHost, HostnameVerifier delegate) {
            this.expectedHost = expectedHost;
            this.delegate = delegate;
        }

        @Override public boolean verify(String hostname, SSLSession session) {
            return expectedHost.equalsIgnoreCase(hostname) && delegate.verify(expectedHost, session);
        }
    }
}
