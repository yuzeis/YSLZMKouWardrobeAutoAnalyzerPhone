package com.emanuelef.remote_capture.yka.assets;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.zip.GZIPInputStream;

import javax.net.ssl.HttpsURLConnection;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28)
public class YkaAssetSyncClientTest {
    private static final String BASE = "https://assets.example.test/yka/";
    private static final String LEGACY = "https://57.180.65.9/yka/";
    private static final String PUBLIC = "https://yslzm.nyarot.com/yka/";
    private static final String ID = "000000000000000000000A";
    private static final String OWNER = "account:example";
    private static final String SNAPSHOTS = BASE + "v1/assets/snapshots";

    @Rule public TemporaryFolder files = new TemporaryFolder();
    private final ArrayDeque<Response> requests = new ArrayDeque<>();
    private FakeConnection last;

    @Test
    public void createResponseLossReplaysStoredWireRequestBeforePublishingNewDraft() throws Exception {
        JsonObject oldDraft = snapshot("First");
        JsonObject newDraft = snapshot("Second");
        YkaAssetSyncClient original = client();
        requests.add(connection -> {
            assertEquals("POST", connection.getRequestMethod());
            assertEquals(SNAPSHOTS, connection.getURL().toString());
            assertTrue(original.getRecord(OWNER).isPending());
            assertEquals(oldDraft, readDraft(connection));
            assertFalse(connection.getInstanceFollowRedirects());
            throw new SocketTimeoutException("test ACK lost");
        });
        assertThrows(SocketTimeoutException.class, () -> original.publish(OWNER, oldDraft));
        FakeConnection first = last;
        String bearer = first.getRequestProperty("Authorization");
        String key = first.getRequestProperty("Idempotency-Key");
        assertTrue(bearer.matches("Bearer [A-Za-z0-9_-]{43}"));
        assertTrue(key.matches("[A-Za-z0-9_-]{22}"));

        YkaAssetSyncClient reopened = client();
        assertEquals(Collections.singletonList(OWNER), reopened.owners());
        assertNull(reopened.getRecord(OWNER).shareUrl);
        requests.add(connection -> {
            assertEquals("POST", connection.getRequestMethod());
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            assertEquals(key, connection.getRequestProperty("Idempotency-Key"));
            assertArrayEquals(first.body.toByteArray(), connection.body.toByteArray());
            return connection.receipt(200, 1);
        });
        requests.add(connection -> {
            assertEquals("PUT", connection.getRequestMethod());
            assertEquals("\"1\"", connection.getRequestProperty("If-Match"));
            assertNull(connection.getRequestProperty("Idempotency-Key"));
            assertEquals(newDraft, readDraft(connection));
            return connection.receipt(200, 2);
        });
        YkaAssetSyncClient.Record record = reopened.publish(OWNER, newDraft);
        assertEquals(2, record.revision);
        assertEquals(BASE + "s/" + ID, record.shareUrl);
        assertFalse(record.shareUrl.contains(bearer));
        assertNull(reopened.getRecord("account:other"));
        assertTrue(requests.isEmpty());
    }

    @Test
    public void staleWriteRefreshesRevisionWithoutOverwritingAnotherDevice() throws Exception {
        YkaAssetSyncClient client = client();
        JsonObject draft = snapshot("This device");
        create(client, snapshot("Original"));
        requests.add(connection -> {
            assertEquals("\"1\"", connection.getRequestProperty("If-Match"));
            return 412;
        });
        requests.add(connection -> publicView(connection, 2, snapshot("Other device")));
        assertEquals(412, assertThrows(YkaAssetSyncClient.SyncException.class,
                () -> client.publish(OWNER, draft)).statusCode());
        assertEquals(2, client.getRecord(OWNER).revision);
        assertTrue(requests.isEmpty());

        requests.add(connection -> {
            assertEquals("\"2\"", connection.getRequestProperty("If-Match"));
            return connection.receipt(200, 3);
        });
        assertEquals(3, client.publish(OWNER, draft).revision);
    }

    @Test
    public void lossOfSuccessfulUpdateResponseRecoversWithoutSecondUpdate() throws Exception {
        YkaAssetSyncClient client = client();
        JsonObject draft = snapshot("Replacement");
        create(client, snapshot("Initial"));
        requests.add(connection -> {
            assertEquals(draft, readDraft(connection));
            throw new SocketTimeoutException("test ACK lost");
        });
        assertThrows(SocketTimeoutException.class, () -> client.publish(OWNER, draft));
        assertEquals(1, client.getRecord(OWNER).revision);

        requests.add(connection -> 412);
        requests.add(connection -> publicView(connection, 2, draft));
        assertEquals(2, client().publish(OWNER, draft).revision);
        assertTrue(requests.isEmpty());
    }

    @Test
    public void lostDeleteResponseRetainsManagementUntilServerAcknowledgesAgain() throws Exception {
        YkaAssetSyncClient first = client();
        create(first, snapshot("To delete"));
        String bearer = last.getRequestProperty("Authorization");
        requests.add(connection -> {
            assertEquals("DELETE", connection.getRequestMethod());
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            throw new SocketTimeoutException("test ACK lost");
        });
        assertThrows(SocketTimeoutException.class, () -> first.delete(OWNER));
        YkaAssetSyncClient reopened = client();
        assertEquals(ID, reopened.getRecord(OWNER).shareId);
        requests.add(connection -> 404);
        assertEquals(404, assertThrows(YkaAssetSyncClient.SyncException.class,
                () -> reopened.delete(OWNER)).statusCode());
        assertEquals(ID, reopened.getRecord(OWNER).shareId);
        requests.add(connection -> {
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            return 204;
        });
        reopened.delete(OWNER);
        assertNull(first.getRecord(OWNER));
        assertTrue(reopened.owners().isEmpty());
    }

    @Test
    public void transferIsEndpointBoundAndNeverSendsManagementKeyOnPublicRead() throws Exception {
        YkaAssetSyncClient source = client();
        JsonObject draft = snapshot("Source");
        create(source, draft);
        String credentials = source.exportCredentials(OWNER);
        String token = last.getRequestProperty("Authorization").substring("Bearer ".length());
        assertTrue(credentials.contains(token));
        assertThrows(IOException.class, () -> source.importCredentials("account:other", credentials));
        assertThrows(IOException.class, () -> new YkaAssetSyncClient(files.getRoot(),
                "https://unrelated.example.test/yka/", this::connect)
                .importCredentials(OWNER, credentials));
        assertTrue(requests.isEmpty());

        YkaAssetSyncClient otherDevice = new YkaAssetSyncClient(files.newFolder(), BASE, this::connect);
        requests.add(connection -> publicView(connection, 3, draft));
        assertEquals(3, otherDevice.importCredentials(OWNER, credentials).revision);
        assertThrows(IOException.class, () -> otherDevice.importCredentials(OWNER, credentials));
        assertFalse(otherDevice.getRecord(OWNER).shareUrl.contains(token));
        assertTrue(requests.isEmpty());
    }

    @Test
    public void oversizedBodyAndUnsafeConfiguredEndpointAreRejectedBeforeNetwork() throws Exception {
        JsonObject oversized = new JsonObject();
        char[] chars = new char[2 * 1024 * 1024];
        Arrays.fill(chars, 'x');
        oversized.addProperty("display_label", new String(chars));
        YkaAssetSyncClient client = client();
        assertEquals(413, assertThrows(YkaAssetSyncClient.SyncException.class,
                () -> client.publish(OWNER, oversized)).statusCode());
        assertNull(client.getRecord(OWNER));
        for(String endpoint : Arrays.asList("http://assets.example.test/yka/",
                "https://name@assets.example.test/yka/", BASE + "?x=1",
                "https://assets.example.test/%79ka/")) {
            assertThrows(IllegalArgumentException.class, () -> new YkaAssetSyncClient(
                    files.getRoot(), endpoint, this::connect));
        }
        assertNull(last);
    }

    @Test
    public void creationDoesNotReachServerWhenLocalRecoveryCannotBeStored() throws Exception {
        assertTrue(new File(files.getRoot(), "yka-asset-shares").createNewFile());
        YkaAssetSyncClient client = client();
        assertThrows(IOException.class, () -> client.publish(OWNER, snapshot("Uncommitted")));
        assertNull(last);
    }

    @Test
    public void domainUpgradeReusesPendingCreateAndKeepsManagingTheSameShare() throws Exception {
        YkaAssetSyncClient original = new YkaAssetSyncClient(files.getRoot(), LEGACY, this::connect);
        JsonObject draft = snapshot("Before changing the service address");
        requests.add(connection -> {
            assertEquals(LEGACY + "v1/assets/snapshots", connection.getURL().toString());
            throw new SocketTimeoutException("test ACK lost");
        });
        assertThrows(SocketTimeoutException.class, () -> original.publish(OWNER, draft));
        FakeConnection originalRequest = last;
        String bearer = originalRequest.getRequestProperty("Authorization");
        String idempotencyKey = originalRequest.getRequestProperty("Idempotency-Key");

        YkaAssetSyncClient upgraded = new YkaAssetSyncClient(files.getRoot(), PUBLIC, this::connect);
        assertEquals(Collections.singletonList(OWNER), upgraded.owners());
        assertTrue(upgraded.getRecord(OWNER).isPending());
        requests.add(connection -> {
            assertEquals("POST", connection.getRequestMethod());
            assertEquals(PUBLIC + "v1/assets/snapshots", connection.getURL().toString());
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            assertEquals(idempotencyKey, connection.getRequestProperty("Idempotency-Key"));
            assertArrayEquals(originalRequest.body.toByteArray(), connection.body.toByteArray());
            assertFalse(connection.getInstanceFollowRedirects());
            return connection.receipt(200, 1);
        });
        assertEquals(PUBLIC + "s/" + ID, upgraded.publish(OWNER, draft).shareUrl);
        assertEquals(PUBLIC + "s/" + ID, upgraded.getRecord(OWNER).shareUrl);

        String publicSnapshot = PUBLIC + "v1/assets/snapshots/" + ID;
        requests.add(connection -> {
            assertEquals("PUT", connection.getRequestMethod());
            assertEquals(publicSnapshot, connection.getURL().toString());
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            assertEquals("\"1\"", connection.getRequestProperty("If-Match"));
            return connection.receipt(200, 2);
        });
        assertEquals(2, upgraded.publish(OWNER, snapshot("After changing the service address")).revision);
        requests.add(connection -> {
            assertEquals("DELETE", connection.getRequestMethod());
            assertEquals(publicSnapshot, connection.getURL().toString());
            assertEquals(bearer, connection.getRequestProperty("Authorization"));
            return 204;
        });
        upgraded.delete(OWNER);
        assertNull(original.getRecord(OWNER));
        assertTrue(requests.isEmpty());
    }

    @Test
    public void domainUpgradeImportsExactLegacyBackupAndRejectsLookalikesBeforeNetwork() throws Exception {
        YkaAssetSyncClient original = new YkaAssetSyncClient(files.getRoot(), LEGACY, this::connect);
        JsonObject draft = snapshot("Made on the old origin");
        create(original, draft);
        String legacyBackup = original.exportCredentials(OWNER);
        FakeConnection previous = last;
        YkaAssetSyncClient upgraded = new YkaAssetSyncClient(files.newFolder(), PUBLIC, this::connect);
        JsonObject credentials = JsonParser.parseString(legacyBackup).getAsJsonObject();
        for(String lookalike : Arrays.asList("https://yslzm.nyarot.com.example.test/yka/",
                "https://yslzm.nyarot.com@unrelated.example.test/yka/",
                "https://57.180.65.9.example.test/yka/")) {
            credentials.addProperty("endpoint", lookalike);
            assertThrows(IOException.class, () -> upgraded.importCredentials(OWNER, credentials.toString()));
        }
        assertNull(upgraded.getRecord(OWNER));
        assertEquals(previous, last);

        YkaAssetSyncClient unrelated = new YkaAssetSyncClient(files.getRoot(),
                "https://yslzm.nyarot.com.example.test/yka/", this::connect);
        assertNull(unrelated.getRecord(OWNER));
        assertThrows(IOException.class, () -> unrelated.importCredentials(OWNER, legacyBackup));
        assertEquals(previous, last);

        requests.add(connection -> {
            assertEquals(PUBLIC + "v1/assets/snapshots/" + ID, connection.getURL().toString());
            return publicView(connection, 3, draft);
        });
        assertEquals(PUBLIC + "s/" + ID, upgraded.importCredentials(OWNER, legacyBackup).shareUrl);
        JsonObject exported = JsonParser.parseString(upgraded.exportCredentials(OWNER)).getAsJsonObject();
        assertEquals(PUBLIC, exported.get("endpoint").getAsString());
        assertEquals(credentials.get("manage_token"), exported.get("manage_token"));
        assertTrue(requests.isEmpty());
    }

    @Test
    public void displayCatalogFetchUsesOnlyPublicSameOriginGetsAndSkipsMatchingVersion() throws Exception {
        YkaAssetSyncClient client = client();
        String installedVersion = "1".repeat(64);
        String latestVersion = "2".repeat(64);
        YkaAssetCatalog installed = YkaAssetCatalog.verify(
                YkaAssetCatalogTest.catalogBytes(installedVersion), null, null);
        YkaAssetCatalog latest = YkaAssetCatalog.verify(
                YkaAssetCatalogTest.catalogBytes(latestVersion), null, null);
        String expectedSha256 = "50af10ff8cfa5d23c8e7cbd26a304f606c86c822a2facc8b4d6ce21bb000b41a";
        requests.add(connection -> catalogHealth(connection, latest.version, expectedSha256));
        requests.add(connection -> {
            assertCatalogGet(connection, "catalogs/" + latestVersion + ".json");
            connection.response = new String(latest.bytes, StandardCharsets.UTF_8);
            return 200;
        });
        YkaAssetCatalog fetched = client.fetchCatalog(installed);
        assertEquals(latestVersion, fetched.version);
        assertArrayEquals(latest.bytes, fetched.bytes);
        requests.add(connection -> catalogHealth(connection, latest.version, expectedSha256));
        assertSame(fetched, client.fetchCatalog(fetched));
        assertTrue(requests.isEmpty());
    }

    @Test
    public void displayCatalogRejectsInvalidMetadataRedirectsAndUnexpectedVersion() throws Exception {
        YkaAssetSyncClient client = client();
        YkaAssetCatalog installed = YkaAssetCatalog.verify(
                YkaAssetCatalogTest.catalogBytes("1".repeat(64)), null, null);
        requests.add(connection -> catalogHealth(connection, "../unrelated.example.test", installed.sha256));
        assertThrows(IOException.class, () -> client.fetchCatalog(installed));
        assertTrue(requests.isEmpty());

        String latest = "2".repeat(64);
        requests.add(connection -> catalogHealth(connection, latest, installed.sha256));
        requests.add(connection -> {
            assertCatalogGet(connection, "catalogs/" + latest + ".json");
            return 302;
        });
        assertEquals(302, assertThrows(YkaAssetSyncClient.SyncException.class,
                () -> client.fetchCatalog(installed)).statusCode());
        requests.add(connection -> catalogHealth(connection, latest, installed.sha256));
        requests.add(connection -> {
            assertCatalogGet(connection, "catalogs/" + latest + ".json");
            connection.response = new String(installed.bytes, StandardCharsets.UTF_8);
            return 200;
        });
        assertThrows(IOException.class, () -> client.fetchCatalog(installed));
        assertTrue(requests.isEmpty());
    }

    private static int catalogHealth(FakeConnection connection, String version, String sha256) {
        assertCatalogGet(connection, "healthz");
        JsonObject health = new JsonObject();
        health.addProperty("assets_catalog_version", version);
        health.addProperty("assets_catalog_sha256", sha256);
        connection.response = health.toString();
        return 200;
    }

    private static void assertCatalogGet(FakeConnection connection, String path) {
        assertEquals(BASE + path, connection.getURL().toString());
        assertEquals("GET", connection.getRequestMethod());
        assertNull(connection.getRequestProperty("Authorization"));
        assertNull(connection.getRequestProperty("Idempotency-Key"));
        assertNull(connection.getRequestProperty("If-Match"));
        assertFalse(connection.getInstanceFollowRedirects());
    }

    private YkaAssetSyncClient client() {
        return new YkaAssetSyncClient(files.getRoot(), BASE, this::connect);
    }

    private void create(YkaAssetSyncClient client, JsonObject snapshot) throws IOException {
        requests.add(connection -> connection.receipt(201, 1));
        assertEquals(ID, client.publish(OWNER, snapshot).shareId);
    }

    private FakeConnection connect(URL url) {
        assertFalse("unexpected network request", requests.isEmpty());
        last = new FakeConnection(url, requests.remove());
        return last;
    }

    private static JsonObject snapshot(String label) {
        JsonObject snapshot = new JsonObject();
        snapshot.addProperty("schema_version", 1);
        snapshot.addProperty("display_label", label);
        return snapshot;
    }

    private static int publicView(FakeConnection connection, long revision, JsonObject snapshot) {
        assertEquals("GET", connection.getRequestMethod());
        assertNull(connection.getRequestProperty("Authorization"));
        assertNull(connection.getRequestProperty("If-Match"));
        JsonObject response = new JsonObject();
        response.addProperty("revision", revision);
        response.add("snapshot", snapshot);
        connection.response = response.toString();
        return 200;
    }

    private static JsonObject readDraft(FakeConnection connection) throws IOException {
        assertEquals("gzip", connection.getRequestProperty("Content-Encoding"));
        try(InputStream input = new GZIPInputStream(new ByteArrayInputStream(
                connection.body.toByteArray()))) {
            byte[] bytes = YkaAssetSyncStore.readBounded(input, 2 * 1024 * 1024);
            return JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
        }
    }

    private interface Response {
        int handle(FakeConnection connection) throws IOException;
    }

    private static final class FakeConnection extends HttpsURLConnection {
        final Response responsePlan;
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        String response = "{}";

        FakeConnection(URL url, Response responsePlan) {
            super(url);
            this.responsePlan = responsePlan;
        }

        int receipt(int status, long revision) {
            JsonObject json = new JsonObject();
            json.addProperty("share_id", ID);
            json.addProperty("share_url", "https://unrelated.example.test/other");
            json.addProperty("revision", revision);
            response = json.toString();
            return status;
        }

        @Override public int getResponseCode() throws IOException { return responsePlan.handle(this); }
        @Override public OutputStream getOutputStream() { return body; }
        @Override public InputStream getInputStream() {
            return new ByteArrayInputStream(response.getBytes(StandardCharsets.UTF_8));
        }
        @Override public void disconnect() { }
        @Override public boolean usingProxy() { return false; }
        @Override public void connect() { }
        @Override public String getCipherSuite() { return null; }
        @Override public Certificate[] getLocalCertificates() { return null; }
        @Override public Certificate[] getServerCertificates() { return null; }
    }
}
