package com.emanuelef.remote_capture.yka.upload;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocketFactory;

public class HttpsYkaUploadSecurityTest {
    private static final String TOKEN =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test public void testFactoryUsesExactHttpsHostWithoutInventingTlsOverride() throws Exception {
        AtomicReference<FakeHttpsConnection> opened = new AtomicReference<>();
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(url -> {
            FakeHttpsConnection connection = new FakeHttpsConnection(url, 201,
                    "{\"upload_id\":\"UP-1\",\"chunk_size_bytes\":65536}");
            opened.set(connection);
            return connection;
        }, TOKEN);

        YkaCollectorEndpoint endpoint = new YkaCollectorEndpoint("official-collector.example.test", 443, false);
        YkaUploadProtocol.InitializeResponse response = transport.initialize(endpoint,
                initializeRequest("idem-1", "session-1"));

        FakeHttpsConnection connection = opened.get();
        Assert.assertEquals("UP-1", response.uploadId);
        Assert.assertEquals("https://official-collector.example.test:443/v1/uploads/init", connection.getURL().toString());
        Assert.assertEquals("POST", connection.getRequestMethod());
        Assert.assertFalse(connection.getInstanceFollowRedirects());
        Assert.assertEquals(TOKEN, connection.getRequestProperty("X-YKA-Install-Token"));
        Assert.assertEquals("application/json", connection.getRequestProperty("Content-Type"));
        Assert.assertFalse("test seam must not invent production trust material",
                connection.socketFactoryOverridden);
        Assert.assertTrue(connection.requestBody.toString(StandardCharsets.UTF_8.name())
                .contains("\"session_id\":\"session-1\""));
        Assert.assertTrue(connection.disconnected);
    }

    @Test public void rejectsFactoryThatChangesSchemeOrHostnameBeforeTls() throws Exception {
        YkaCollectorEndpoint endpoint = new YkaCollectorEndpoint("official-collector.example.test", 443, false);
        YkaUploadProtocol.InitializeRequest request = initializeRequest("idem-2", "session-2");

        assertIOException(() -> new HttpsYkaUploadTransport(
                ignored -> new FakeHttpsConnection(new URL("https://evil.example/v1/uploads/init"), 200, "{}"),
                TOKEN).initialize(endpoint, request), "host changed");
        assertIOException(() -> new HttpsYkaUploadTransport(
                ignored -> new FakeHttpsConnection(new URL("http://official-collector.example.test/v1/uploads/init"), 200, "{}"),
                TOKEN).initialize(endpoint, request), "not HTTPS");
    }

    @Test public void redirectResponseIsRejectedInsteadOfFollowed() throws Exception {
        YkaCollectorEndpoint endpoint = new YkaCollectorEndpoint("collector.example.test", 24443, false);
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(
                url -> new FakeHttpsConnection(url, 307, "redirected"), TOKEN);

        assertIOException(() -> transport.initialize(endpoint,
                initializeRequest("idem-3", "session-3")), "HTTP 307");
    }

    @Test public void retiredCollectorsAreRejectedBeforeAnyConnectionOpens() throws Exception {
        HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(url -> {
            throw new AssertionError("connection opened to retired collector: " + url);
        }, TOKEN);
        YkaUploadProtocol.InitializeRequest request = initializeRequest("idem-4", "session-4");
        for(String host : new String[]{"m5.ctymc.cn", "BY.CTYMC.CN"}) {
            YkaCollectorEndpoint endpoint = new YkaCollectorEndpoint(host, 23406, false);
            assertIOException(() -> transport.initialize(endpoint, request), "hostname is retired");
        }
    }

    @Test public void strictVerifierRejectsAnyHostnameOtherThanEndpoint() {
        HostnameVerifier delegate = (hostname, session) -> "official-collector.example.test".equals(hostname);
        HostnameVerifier verifier = new HttpsYkaUploadTransport.StrictHostnameVerifier(
                "official-collector.example.test", delegate);

        Assert.assertTrue(verifier.verify("official-collector.example.test", null));
        Assert.assertFalse(verifier.verify("by.ctymc.cn", null));
        Assert.assertFalse(verifier.verify("child.official-collector.example.test", null));
        Assert.assertFalse(verifier.verify("evil.example", null));
    }

    private static YkaUploadProtocol.InitializeRequest initializeRequest(String idempotencyKey,
                                                                          String sessionId) throws IOException {
        File archive = File.createTempFile("yka-https-security", ".zip");
        archive.deleteOnExit();
        try (FileOutputStream output = new FileOutputStream(archive)) {
            output.write(new byte[]{1, 2, 3});
        }
        YkaUploadManifest manifest = new YkaUploadManifest(sessionId, 123,
                Collections.emptyList());
        YkaUploadBundle bundle = new YkaUploadBundle(archive, manifest, repeat('a', 64));
        return new YkaUploadProtocol.InitializeRequest(idempotencyKey, bundle);
    }

    private static String repeat(char value, int count) {
        StringBuilder out = new StringBuilder(count);
        for (int i = 0; i < count; i++) out.append(value);
        return out.toString();
    }

    private static void assertIOException(ThrowingRunnable task, String expectedText) {
        try {
            task.run();
            Assert.fail("expected IOException");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage(), expected.getMessage().contains(expectedText));
        } catch (Exception other) {
            throw new AssertionError(other);
        }
    }

    private interface ThrowingRunnable { void run() throws Exception; }

    private static final class FakeHttpsConnection extends HttpsURLConnection {
        private final int responseCode;
        private final byte[] response;
        final ByteArrayOutputStream requestBody = new ByteArrayOutputStream();
        boolean socketFactoryOverridden;
        boolean disconnected;

        FakeHttpsConnection(URL url, int responseCode, String response) {
            super(url);
            this.responseCode = responseCode;
            this.response = response.getBytes(StandardCharsets.UTF_8);
        }

        @Override public void setSSLSocketFactory(SSLSocketFactory socketFactory) {
            socketFactoryOverridden = true;
            super.setSSLSocketFactory(socketFactory);
        }

        @Override public OutputStream getOutputStream() { return requestBody; }
        @Override public int getResponseCode() { return responseCode; }
        @Override public InputStream getInputStream() { return new ByteArrayInputStream(response); }
        @Override public InputStream getErrorStream() {
            return responseCode >= 300 ? new ByteArrayInputStream(response) : null;
        }
        @Override public String getCipherSuite() { return "TLS_FAKE"; }
        @Override public Certificate[] getLocalCertificates() { return null; }
        @Override public Certificate[] getServerCertificates() throws SSLPeerUnverifiedException { return null; }
        @Override public Principal getPeerPrincipal() throws SSLPeerUnverifiedException { return null; }
        @Override public Principal getLocalPrincipal() { return null; }
        @Override public void disconnect() { disconnected = true; }
        @Override public boolean usingProxy() { return false; }
        @Override public void connect() { }
    }
}
