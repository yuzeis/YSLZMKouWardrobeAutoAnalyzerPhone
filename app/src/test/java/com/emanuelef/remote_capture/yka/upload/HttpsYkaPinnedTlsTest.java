package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = {23, 35})
public class HttpsYkaPinnedTlsTest {
    private static final String TOKEN =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String COLLECTOR_CA_SHA256 =
            "8B0D75570464722B53B13BA236242A77A183E7D5DEC0AFC3B9A63A2824328E00";

    @Test public void pinnedTrustManagerContainsOnlyBundledCollectorCa() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        X509TrustManager pinned = HttpsYkaUploadTransport.createPinnedTrustManager(context);

        X509Certificate[] issuers = pinned.getAcceptedIssuers();
        Assert.assertEquals(1, issuers.length);
        Assert.assertEquals(COLLECTOR_CA_SHA256,
                hex(MessageDigest.getInstance("SHA-256").digest(issuers[0].getEncoded())));
    }

    @Test public void pinnedTrustManagerDoesNotFallBackToSystemCaStore() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        X509TrustManager pinned = HttpsYkaUploadTransport.createPinnedTrustManager(context);
        X509TrustManager system = defaultSystemTrustManager();
        X509Certificate unrelated = null;
        for(X509Certificate candidate : system.getAcceptedIssuers()) {
            if("RSA".equalsIgnoreCase(candidate.getPublicKey().getAlgorithm())) {
                unrelated = candidate;
                break;
            }
        }
        Assert.assertNotNull("system CA store did not expose an RSA root", unrelated);

        try {
            pinned.checkServerTrusted(new X509Certificate[]{unrelated}, "RSA");
            Assert.fail("collector trust manager accepted an unrelated system CA");
        } catch(CertificateException expected) {
            // Only the bundled collector CA is a trust anchor.
        }
    }

    @Test public void contextTransportInstallsPinnedSocketFactory() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaCollectorEndpoint official = new YkaCollectorEndpoint("official-collector.example.test", 443, false);
        YkaCollectorEndpoint custom = new YkaCollectorEndpoint("collector.example.test", 24443, false);
        for(YkaCollectorEndpoint endpoint : new YkaCollectorEndpoint[]{official, custom}) {
            RecordingConnection connection = new RecordingConnection(endpoint.httpsUrl("/v1/uploads/init"));
            HttpsYkaUploadTransport transport = new HttpsYkaUploadTransport(context,
                    ignored -> connection, TOKEN);

            YkaUploadProtocol.InitializeResponse response = transport.initialize(endpoint, request());

            Assert.assertEquals("UP-1", response.uploadId);
            Assert.assertTrue("production transport must install the pinned TLS factory",
                    connection.socketFactoryOverridden);
            Assert.assertFalse(connection.getInstanceFollowRedirects());
            Assert.assertTrue(connection.disconnected);
        }
    }

    private static X509TrustManager defaultSystemTrustManager() throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        for(TrustManager manager : factory.getTrustManagers())
            if(manager instanceof X509TrustManager) return (X509TrustManager) manager;
        throw new AssertionError("system X.509 trust manager unavailable");
    }

    private static YkaUploadProtocol.InitializeRequest request() throws Exception {
        File archive = File.createTempFile("yka-pinned-tls", ".zip");
        archive.deleteOnExit();
        try(FileOutputStream output = new FileOutputStream(archive)) {
            output.write(1);
        }
        YkaUploadManifest manifest = new YkaUploadManifest("session-pinned", 1,
                Collections.emptyList());
        return new YkaUploadProtocol.InitializeRequest("idem-pinned",
                new YkaUploadBundle(archive, manifest, repeat('a', 64)));
    }

    private static String repeat(char value, int count) {
        StringBuilder out = new StringBuilder(count);
        for(int i = 0; i < count; i++) out.append(value);
        return out.toString();
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for(byte value : bytes)
            out.append(String.format(java.util.Locale.ROOT, "%02X", value & 0xff));
        return out.toString();
    }

    private static final class RecordingConnection extends HttpsURLConnection {
        final ByteArrayOutputStream requestBody = new ByteArrayOutputStream();
        boolean socketFactoryOverridden;
        boolean disconnected;

        RecordingConnection(URL url) { super(url); }

        @Override public void setSSLSocketFactory(SSLSocketFactory socketFactory) {
            socketFactoryOverridden = true;
            super.setSSLSocketFactory(socketFactory);
        }
        @Override public OutputStream getOutputStream() { return requestBody; }
        @Override public int getResponseCode() { return 200; }
        @Override public InputStream getInputStream() {
            return new ByteArrayInputStream(("{\"upload_id\":\"UP-1\","
                    + "\"chunk_size_bytes\":16384}").getBytes(StandardCharsets.UTF_8));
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
