/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.emanuelef.remote_capture.yka.assets;

import android.content.Context;
import android.os.Build;
import android.util.Base64;

import androidx.annotation.Nullable;

import com.emanuelef.remote_capture.R;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPOutputStream;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** User-initiated native writes to the application's configured asset-sharing endpoint. */
public final class YkaAssetSyncClient {
    private static final String LEGACY_ENDPOINT = "https://57.180.65.9/yka/";
    private static final String PUBLIC_ENDPOINT = "https://yslzm.nyarot.com/yka/";
    private static final String SNAPSHOTS = "v1/assets/snapshots";
    private static final int MAX_JSON_BYTES = 2 * 1024 * 1024;
    private static final int MAX_RECEIPT_BYTES = 8192;
    public static final int MAX_CREDENTIAL_CHARS = 512;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final String endpoint;
    private final YkaAssetSyncStore store;
    private final ConnectionFactory connections;

    /** publicBaseUrl is the trusted HTTPS endpoint from app configuration. */
    public YkaAssetSyncClient(Context context, String publicBaseUrl) throws IOException {
        this(context.getNoBackupFilesDir(), publicBaseUrl, assetConnections(context));
    }

    YkaAssetSyncClient(File noBackupDirectory, String publicBaseUrl, ConnectionFactory connections) {
        endpoint = trustedEndpoint(publicBaseUrl);
        // The IP and public domain serve the same shares. Keep their existing private records.
        store = new YkaAssetSyncStore(noBackupDirectory,
                PUBLIC_ENDPOINT.equals(endpoint) ? LEGACY_ENDPOINT : endpoint);
        this.connections = connections;
    }

    private static ConnectionFactory assetConnections(Context context) throws IOException {
        SSLSocketFactory legacy = Build.VERSION.SDK_INT <= Build.VERSION_CODES.N_MR1
                ? legacyAssetSockets(context) : null;
        return url -> {
            HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
            if(legacy != null) connection.setSSLSocketFactory(legacy);
            return connection;
        };
    }

    // Stock Lollipop predates ISRG Root X1. Augment only this client's HTTPS connections.
    private static SSLSocketFactory legacyAssetSockets(Context context) throws IOException {
        try(InputStream input = context.getResources().openRawResource(R.raw.yka_assets_isrg_root_x1)) {
            Certificate root = CertificateFactory.getInstance("X.509").generateCertificate(input);
            TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trust.init((KeyStore)null);
            KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
            anchors.load(null, null);
            int count = 0;
            for(TrustManager manager : trust.getTrustManagers()) {
                if(manager instanceof X509TrustManager) {
                    for(X509Certificate issuer : ((X509TrustManager)manager).getAcceptedIssuers()) {
                        if(root.equals(issuer)) return HttpsURLConnection.getDefaultSSLSocketFactory();
                        anchors.setCertificateEntry("platform-" + count++, issuer);
                    }
                }
            }
            if(count == 0) throw new IOException("No platform HTTPS trust anchors");
            anchors.setCertificateEntry("isrg-root-x1", root);
            trust.init(anchors);
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, trust.getTrustManagers(), null);
            return ssl.getSocketFactory();
        } catch(GeneralSecurityException error) {
            throw new IOException("Could not initialize asset sharing TLS", error);
        }
    }

    private static String trustedEndpoint(String value) {
        final URI uri;
        try {
            uri = URI.create(value);
        } catch(IllegalArgumentException invalid) {
            throw new IllegalArgumentException("invalid asset-sharing endpoint");
        }
        if(!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || !"/yka/".equals(uri.getRawPath())
                || (uri.getPort() != -1 && uri.getPort() != 443))
            throw new IllegalArgumentException("asset-sharing requires the configured HTTPS origin");
        return "https://" + uri.getHost().toLowerCase(Locale.ROOT) + "/yka/";
    }

    @Nullable
    public Record getRecord(String owner) throws IOException {
        synchronized(YkaAssetSyncStore.LOCK) {
            YkaAssetSyncStore.Entry entry = store.read(owner);
            return entry == null ? null : record(entry);
        }
    }

    /** Lists local management profiles without contacting the share server. */
    public List<String> owners() throws IOException {
        synchronized(YkaAssetSyncStore.LOCK) {
            return store.owners();
        }
    }

    /** Creates or conditionally updates the selected local profile. Call off the UI thread. */
    public Record publish(String owner, JsonObject snapshot) throws IOException {
        byte[] json = snapshot.toString().getBytes(StandardCharsets.UTF_8);
        byte[] gzip = compress(json);
        synchronized(YkaAssetSyncStore.LOCK) {
            YkaAssetSyncStore.Entry entry = store.read(owner);
            if(entry == null) {
                entry = YkaAssetSyncStore.Entry.pending(owner, random(32), random(16), gzip);
                store.write(entry);
            }
            if(entry.isPending()) {
                boolean sameBody = Arrays.equals(entry.pendingBody, gzip);
                entry = completeCreate(entry);
                if(sameBody) return record(entry);
            }
            return record(update(entry, json, gzip));
        }
    }

    /** Resolves an ambiguous creation before revoking it, retaining credentials on failure. */
    public void delete(String owner) throws IOException {
        synchronized(YkaAssetSyncStore.LOCK) {
            YkaAssetSyncStore.Entry entry = store.read(owner);
            if(entry == null) return;
            if(entry.isPending()) entry = completeCreate(entry);
            request("DELETE", resource(entry.shareId), entry.token, null, null, null, 204, 200, 0);
            store.remove(owner);
        }
    }

    /** Forgets management credentials locally. The share may still be live. */
    public void forget(String owner) throws IOException {
        synchronized(YkaAssetSyncStore.LOCK) {
            store.remove(owner);
        }
    }

    /** Returns sensitive transfer text for an explicit native file export. */
    public String exportCredentials(String owner) throws IOException {
        synchronized(YkaAssetSyncStore.LOCK) {
            YkaAssetSyncStore.Entry entry = store.read(owner);
            if(entry == null || entry.isPending())
                throw new IOException("no completed asset share to transfer");
            JsonObject data = new JsonObject();
            data.addProperty("version", 1);
            data.addProperty("endpoint", endpoint);
            data.addProperty("share_id", entry.shareId);
            data.addProperty("manage_token", entry.token);
            return data.toString();
        }
    }

    /** Imports an explicitly selected credential into a vacant native profile. */
    public Record importCredentials(String owner, String credentials) throws IOException {
        if(credentials.length() > MAX_CREDENTIAL_CHARS)
            throw new IOException("asset management file is too large");
        JsonObject data = YkaAssetSyncStore.parseObject(credentials.getBytes(StandardCharsets.UTF_8));
        JsonElement version = data.get("version");
        if(data.size() != 4 || version == null || !version.isJsonPrimitive()
                || !version.getAsJsonPrimitive().isNumber() || !"1".equals(version.getAsString())
                || !acceptsCredentialEndpoint(YkaAssetSyncStore.text(data, "endpoint")))
            throw new IOException("asset management file belongs to a different endpoint or version");
        String id = YkaAssetSyncStore.shareId(YkaAssetSyncStore.text(data, "share_id"));
        String token = YkaAssetSyncStore.requireToken(YkaAssetSyncStore.text(data, "manage_token"));
        synchronized(YkaAssetSyncStore.LOCK) {
            if(store.read(owner) != null)
                throw new IOException("the selected profile already manages an asset share");
            for(String existingOwner : store.owners()) {
                YkaAssetSyncStore.Entry existing = store.read(existingOwner);
                if(existing != null && id.equals(existing.shareId))
                    throw new IOException("the asset share is already managed on this device");
            }
            // The public read confirms that the share exists. Writes authenticate the transfer key.
            JsonObject remote = getRemote(id);
            YkaAssetSyncStore.Entry entry = YkaAssetSyncStore.Entry.complete(
                    owner, token, id, YkaAssetSyncStore.revision(remote));
            store.write(entry);
            return record(entry);
        }
    }

    private boolean acceptsCredentialEndpoint(String credentialEndpoint) {
        return endpoint.equals(credentialEndpoint)
                || (PUBLIC_ENDPOINT.equals(endpoint) && LEGACY_ENDPOINT.equals(credentialEndpoint));
    }

    YkaAssetCatalog fetchCatalog(YkaAssetCatalog current) throws IOException {
        JsonObject health = YkaAssetSyncStore.parseObject(publicGet("healthz", MAX_RECEIPT_BYTES));
        String version = YkaAssetSyncStore.text(health, "assets_catalog_version");
        String sha256 = YkaAssetSyncStore.text(health, "assets_catalog_sha256");
        if(!YkaAssetCatalog.validHash(version) || !YkaAssetCatalog.validHash(sha256))
            throw new IOException("invalid asset catalog metadata");
        if(current.version.equals(version) && current.sha256.equals(sha256)) return current;
        return YkaAssetCatalog.verify(publicGet("catalogs/" + version + ".json",
                YkaAssetCatalog.MAX_BYTES), version, sha256);
    }

    private YkaAssetSyncStore.Entry completeCreate(YkaAssetSyncStore.Entry pending)
            throws IOException {
        byte[] response = request("POST", SNAPSHOTS, pending.token, pending.createKey,
                null, pending.pendingBody, 201, 200, MAX_RECEIPT_BYTES);
        JsonObject receipt = YkaAssetSyncStore.parseObject(response);
        String id = YkaAssetSyncStore.shareId(YkaAssetSyncStore.text(receipt, "share_id"));
        return saveComplete(pending, id, YkaAssetSyncStore.revision(receipt));
    }

    private YkaAssetSyncStore.Entry update(YkaAssetSyncStore.Entry entry, byte[] json, byte[] body)
            throws IOException {
        try {
            byte[] response = request("PUT", resource(entry.shareId), entry.token, null,
                    "\"" + entry.revision + "\"", body, 200, 200, MAX_RECEIPT_BYTES);
            JsonObject receipt = YkaAssetSyncStore.parseObject(response);
            long revision = YkaAssetSyncStore.revision(receipt);
            if(!entry.shareId.equals(YkaAssetSyncStore.text(receipt, "share_id"))
                    || revision <= entry.revision)
                throw new IOException("invalid asset update receipt");
            return saveComplete(entry, entry.shareId, revision);
        } catch(SyncException failed) {
            if(failed.statusCode() != 412) throw failed;
            // Recover a lost successful update, or let the user decide about newer data.
            JsonObject remote = getRemote(entry.shareId);
            long revision = YkaAssetSyncStore.revision(remote);
            if(revision <= entry.revision) throw failed;
            YkaAssetSyncStore.Entry refreshed = saveComplete(entry, entry.shareId, revision);
            if(YkaAssetSyncStore.parseObject(json).equals(remote.get("snapshot")))
                return refreshed;
            throw failed;
        }
    }

    private JsonObject getRemote(String id) throws IOException {
        // Public reads never carry a management token.
        JsonObject remote = YkaAssetSyncStore.parseObject(publicGet(
                resource(id), MAX_JSON_BYTES + MAX_RECEIPT_BYTES));
        JsonElement snapshot = remote.get("snapshot");
        if(snapshot == null || !snapshot.isJsonObject())
            throw new IOException("invalid asset share response");
        return remote;
    }

    private YkaAssetSyncStore.Entry saveComplete(YkaAssetSyncStore.Entry prior, String id,
                                                  long revision) throws IOException {
        YkaAssetSyncStore.Entry next =
                YkaAssetSyncStore.Entry.complete(prior.owner, prior.token, id, revision);
        store.write(next);
        return next;
    }

    private Record record(YkaAssetSyncStore.Entry entry) {
        return new Record(entry.shareId, entry.isPending() ? null
                : endpoint + "s/" + entry.shareId, entry.revision);
    }

    private static String resource(String id) {
        return SNAPSHOTS + "/" + id;
    }

    private byte[] publicGet(String path, int maximum) throws IOException {
        return request("GET", path, null, null, null, null, 200, 200, maximum);
    }

    private byte[] request(String method, String path, @Nullable String token,
                           @Nullable String createKey, @Nullable String match, @Nullable byte[] body,
                           int accepted, int alsoAccepted, int maximum) throws IOException {
        URL url = new URL(endpoint + path);
        HttpsURLConnection connection = connections.open(url);
        try {
            if(!url.toExternalForm().equals(connection.getURL().toExternalForm()))
                throw new IOException("asset request origin changed");
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(20_000);
            connection.setRequestMethod(method);
            connection.setRequestProperty("Accept", "application/json");
            if(token != null) connection.setRequestProperty("Authorization", "Bearer " + token);
            if(createKey != null) connection.setRequestProperty("Idempotency-Key", createKey);
            if(match != null) connection.setRequestProperty("If-Match", match);
            if(body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setRequestProperty("Content-Encoding", "gzip");
                connection.setFixedLengthStreamingMode(body.length);
                try(OutputStream output = connection.getOutputStream()) {
                    output.write(body);
                }
            }
            int status = connection.getResponseCode();
            if(status != accepted && status != alsoAccepted) throw new SyncException(status);
            if("DELETE".equals(method)) return new byte[0];
            try(InputStream input = connection.getInputStream()) {
                return YkaAssetSyncStore.readBounded(input, maximum);
            }
        } finally {
            connection.disconnect();
        }
    }

    private static byte[] compress(byte[] json) throws IOException {
        if(json.length > MAX_JSON_BYTES) throw new SyncException(413);
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try(GZIPOutputStream output = new GZIPOutputStream(compressed)) {
            output.write(json);
        }
        if(compressed.size() > YkaAssetSyncStore.MAX_COMPRESSED_BYTES) throw new SyncException(413);
        return compressed.toByteArray();
    }

    private static String random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return Base64.encodeToString(bytes, YkaAssetSyncStore.BASE64_FLAGS);
    }

    @FunctionalInterface
    interface ConnectionFactory {
        HttpsURLConnection open(URL url) throws IOException;
    }

    public static final class Record {
        @Nullable public final String shareId;
        @Nullable public final String shareUrl;
        public final long revision;

        private Record(@Nullable String shareId, @Nullable String shareUrl, long revision) {
            this.shareId = shareId;
            this.shareUrl = shareUrl;
            this.revision = revision;
        }

        public boolean isPending() {
            return shareId == null;
        }
    }

    public static final class SyncException extends IOException {
        private final int statusCode;

        SyncException(int statusCode) {
            super("asset share request failed (HTTP " + statusCode + ")");
            this.statusCode = statusCode;
        }

        public int statusCode() {
            return statusCode;
        }
    }
}
