package com.emanuelef.remote_capture.yka.upload;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.URL;
import java.security.Principal;
import java.security.cert.Certificate;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;

public class HttpsYkaUploadTransportTest {
    private static final String TOKEN =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test public void dnsFailureBeforeBodyIsExplicitlyFallbackEligible() throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.preBodyFailure = new UnknownHostException("dns unavailable");
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(
                ignored -> connection, TOKEN);

        try {
            transport.initialize(endpoint(), request());
            Assert.fail("expected endpoint-unavailable failure");
        } catch(YkaUploadEndpointUnavailableException expected) {
            Assert.assertTrue(expected.getCause() instanceof UnknownHostException);
        }
    }

    @Test public void responseTimeoutAfterBodyIsAmbiguousAndCannotTriggerFallback() throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseFailure = new SocketTimeoutException("ACK lost");
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(
                ignored -> connection, TOKEN);

        try {
            transport.initialize(endpoint(), request());
            Assert.fail("expected ambiguous response failure");
        } catch(SocketTimeoutException expected) {
            Assert.assertEquals("ACK lost", expected.getMessage());
        } catch(YkaUploadEndpointUnavailableException wrong) {
            Assert.fail("post-body failure was incorrectly marked fallback-eligible");
        }
        Assert.assertTrue(connection.requestBody.size() > 0);
        Assert.assertTrue(connection.disconnected);
    }

    @Test public void oversizedResponseIsRejectedAfterBodySubmission() throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseBody = new byte[1024 * 1024 + 1];
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(
                ignored -> connection, TOKEN);

        try {
            transport.initialize(endpoint(), request());
            Assert.fail("expected oversized response failure");
        } catch(IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("1 MiB"));
        }
        Assert.assertTrue(connection.requestBody.size() > 0);
        Assert.assertTrue(connection.disconnected);
    }

    @Test public void oversizedErrorBodyIsAlsoRejected() throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseCode = 500;
        connection.errorBody = new byte[1024 * 1024 + 1];
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(
                ignored -> connection, TOKEN);

        try {
            transport.initialize(endpoint(), request());
            Assert.fail("expected oversized error response failure");
        } catch(YkaUploadHttpException expected) {
            Assert.assertEquals(500, expected.status);
            Assert.assertTrue(expected.canRetry());
            Assert.assertTrue(expected.getMessage().contains("1 MiB"));
        }
        Assert.assertTrue(connection.disconnected);
    }

    @Test public void rateLimitUsesServerDelayEvenWhenBodyIsUnavailable() throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseCode = 429;
        connection.retryAfter = "120";
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(ignored -> connection, TOKEN);

        try {
            transport.initialize(endpoint(), request());
            Assert.fail("expected rate-limit response");
        } catch(YkaUploadRateLimitException expected) {
            Assert.assertEquals(120, expected.limit().retryAfterSeconds);
        }
        Assert.assertTrue(connection.disconnected);
    }

    @Test public void initializeJsonEnforcesChunkSizeBounds() throws Exception {
        int[] accepted = {YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES,
                YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES};
        for (int chunkSize : accepted) {
            FakeConnection connection = connectionWithChunkSize(chunkSize);
            YkaUploadProtocol.InitializeResponse response = new HttpsYkaUploadTransport(
                    ignored -> connection, TOKEN).initialize(endpoint(), request());
            Assert.assertEquals(chunkSize, response.chunkSizeBytes);
        }

        int[] rejected = {0, YkaUploadProtocol.MIN_CHUNK_SIZE_BYTES - 1,
                YkaUploadProtocol.MAX_CHUNK_SIZE_BYTES + 1};
        for (int chunkSize : rejected) {
            FakeConnection connection = connectionWithChunkSize(chunkSize);
            try {
                new HttpsYkaUploadTransport(ignored -> connection, TOKEN)
                        .initialize(endpoint(), request());
                Assert.fail("expected unsafe chunk size rejection: " + chunkSize);
            } catch (IOException expected) {
                Assert.assertTrue(expected.getMessage().contains("initialize response"));
                Assert.assertTrue(expected.getCause() instanceof IllegalArgumentException);
            }
            Assert.assertTrue(connection.requestBody.size() > 0);
            Assert.assertTrue(connection.disconnected);
        }
    }

    @Test public void malformedCollectorFieldTypesAreNormalizedToIoFailures()
            throws Exception {
        String[] malformed = {
                "{\"upload_id\":{},\"chunk_size_bytes\":16384}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":[]}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":1.5}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":16384,"
                        + "\"remaining_daily_uploads\":\"2\"}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":16384,"
                        + "\"completed\":{}}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":16384,"
                        + "\"commit_ack\":[]}",
                "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":16384,"
                        + "\"commit_ack\":{\"case_code\":\"CASE\","
                        + "\"archive_sha256\":\"abcd\","
                        + "\"expires_at_epoch_ms\":\"bad\"}}"
        };
        for(String json : malformed)
            assertInitializeResponseRejected(json);
    }

    @Test public void initializeParsesPairedDurableResumePosition() throws Exception {
        FakeConnection connection = connectionWithChunkSize(16384);
        connection.responseBody = initializeWithResumeFields("\"received_bytes\":21,\"next_part\":5")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        YkaUploadProtocol.InitializeResponse initialized = new HttpsYkaUploadTransport(
                ignored -> connection, TOKEN).initialize(endpoint(), request());
        Assert.assertEquals(21L, initialized.receivedBytes);
        Assert.assertEquals(5, initialized.nextPart);
    }

    @Test public void initializeRejectsMalformedOrInconsistentResumePositions() throws Exception {
        String[] malformed = {
                "\"received_bytes\":5",
                "\"next_part\":1",
                "\"received_bytes\":null,\"next_part\":1",
                "\"received_bytes\":\"5\",\"next_part\":1",
                "\"received_bytes\":5.5,\"next_part\":1",
                "\"received_bytes\":5,\"next_part\":1.5",
                "\"received_bytes\":5,\"next_part\":true",
                "\"received_bytes\":5,\"next_part\":2147483648",
                "\"received_bytes\":9223372036854775808,\"next_part\":1",
                "\"received_bytes\":-1,\"next_part\":0",
                "\"received_bytes\":0,\"next_part\":1",
                "\"received_bytes\":5,\"next_part\":0",
                "\"received_bytes\":5,\"next_part\":6",
                "\"received_bytes\":1048576,\"next_part\":1",
                "\"received_bytes\":5,\"next_part\":1,\"completed\":true"
        };
        for(String fields : malformed) assertInitializeResponseRejected(initializeWithResumeFields(fields));
    }

    private static String initializeWithResumeFields(String fields) {
        return "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":16384," + fields + "}";
    }

    private static void assertInitializeResponseRejected(String json) throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseBody = json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        try {
            new HttpsYkaUploadTransport(ignored -> connection, TOKEN)
                    .initialize(endpoint(), request());
            Assert.fail("expected malformed collector response rejection: " + json);
        } catch(YkaUploadEndpointUnavailableException wrong) {
            Assert.fail("malformed post-body response was marked fallback-eligible");
        } catch(IOException expected) {
            Assert.assertNotNull(expected.getMessage());
        }
        Assert.assertTrue(connection.requestBody.size() > 0);
        Assert.assertTrue(connection.disconnected);
    }

    private static FakeConnection connectionWithChunkSize(int chunkSize) throws Exception {
        FakeConnection connection = new FakeConnection(
                new URL("https://official-collector.example.test:443/v1/uploads/init"));
        connection.responseBody = ("{\"upload_id\":\"UP-1\","
                + "\"chunk_size_bytes\":" + chunkSize
                + ",\"remaining_daily_uploads\":2}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return connection;
    }

    private static YkaCollectorEndpoint endpoint() {
        return new YkaCollectorEndpoint("official-collector.example.test", 443, false);
    }

    private static YkaUploadProtocol.InitializeRequest request() throws Exception {
        java.io.File root = java.nio.file.Files.createTempDirectory("https-yka-upload").toFile();
        YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder("session_https", 1,
                new YkaPrivateUploadStore(root));
        for(String path : YkaUploadBundleBuilder.REQUIRED_PATHS) {
            java.io.File source = new java.io.File(root, path.replace('/', '_'));
            try(java.io.FileOutputStream output = new java.io.FileOutputStream(source)) {
                output.write(path.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            builder.add(path, source);
        }
        return new YkaUploadProtocol.InitializeRequest("idem_https_12345678", builder.build());
    }

    @Test public void stalledChunkWriteDisconnectsAndCanBeRetried() throws Exception {
        CountDownLatch connectionClosed = new CountDownLatch(1);
        FakeConnection connection = new FakeConnection(new URL("https://collector.example.test/")) {
            @Override public OutputStream getOutputStream() {
                return new OutputStream() {
                    @Override public void write(int value) throws IOException {
                        try {
                            Assert.assertTrue(connectionClosed.await(3, TimeUnit.SECONDS));
                        } catch(InterruptedException error) {
                            Thread.currentThread().interrupt();
                            throw new IOException(error);
                        }
                        throw new IOException("connection closed");
                    }
                };
            }
            @Override public void disconnect() {
                connectionClosed.countDown();
            }
        };
        Assert.assertThrows(SocketTimeoutException.class,
                () -> HttpsYkaUploadTransport.writeChunkBody(connection, new byte[]{1}, 25));
    }

    private static class FakeConnection extends HttpsURLConnection {
        final ByteArrayOutputStream requestBody = new ByteArrayOutputStream();
        IOException preBodyFailure;
        IOException responseFailure;
        int responseCode = 200;
        byte[] responseBody = ("{\"upload_id\":\"UP-1\","
                + "\"chunk_size_bytes\":16384,\"remaining_daily_uploads\":2}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] errorBody = new byte[0];
        String retryAfter;
        boolean disconnected;

        FakeConnection(URL url) { super(url); }

        @Override public OutputStream getOutputStream() throws IOException {
            if(preBodyFailure != null) throw preBodyFailure;
            return requestBody;
        }

        @Override public int getResponseCode() throws IOException {
            if(responseFailure != null) throw responseFailure;
            return responseCode;
        }

        @Override public InputStream getInputStream() {
            return new ByteArrayInputStream(responseBody);
        }

        @Override public InputStream getErrorStream() {
            return new ByteArrayInputStream(errorBody);
        }

        @Override public String getHeaderField(String name) {
            return "Retry-After".equalsIgnoreCase(name) ? retryAfter : null;
        }

        @Override public void disconnect() { disconnected = true; }
        @Override public boolean usingProxy() { return false; }
        @Override public void connect() { }
        @Override public String getCipherSuite() { return "TLS_FAKE"; }
        @Override public Certificate[] getLocalCertificates() { return null; }
        @Override public Certificate[] getServerCertificates() throws SSLPeerUnverifiedException {
            throw new SSLPeerUnverifiedException("not used");
        }
        @Override public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
            throw new SSLPeerUnverifiedException("not used");
        }
        @Override public Principal getLocalPrincipal() { return null; }
    }
}
