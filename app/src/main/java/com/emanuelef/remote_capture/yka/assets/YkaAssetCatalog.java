/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.emanuelef.remote_capture.yka.assets;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;

import androidx.annotation.Nullable;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.regex.Pattern;

/** One verified display catalog, independent of the parser's signed C2 dictionary. */
final class YkaAssetCatalog {
    static final int MAX_BYTES = 4 * 1024 * 1024;
    private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");
    private static final String CACHE_NAME = "yka-display-catalog";
    private static final Object WRITE_LOCK = new Object();

    final String version;
    final String sha256;
    final byte[] bytes;

    private YkaAssetCatalog(String version, String sha256, byte[] bytes) {
        this.version = version;
        this.sha256 = sha256;
        this.bytes = bytes;
    }

    static boolean validHash(String text) {
        return HASH.matcher(text).matches();
    }

    static YkaAssetCatalog load(Context context) throws IOException {
        return load(cacheFile(context), () -> context.getAssets().open(
                YkaAssetsActivity.ASSET_DIRECTORY + "catalog.json"));
    }

    static YkaAssetCatalog load(@Nullable File cache, Bundled bundled) throws IOException {
        if(cache != null) {
            try {
                return readCache(cache);
            } catch(IOException unusableCache) {
                // The bundled catalog remains available offline after a cache read failure.
            }
        }
        try(InputStream input = bundled.open()) {
            return verify(YkaAssetSyncStore.readBounded(input, MAX_BYTES), null, null);
        }
    }

    void save(Context context) throws IOException {
        File cache = cacheFile(context);
        if(cache == null) throw new IOException("private asset catalog storage is unavailable");
        save(cache);
    }

    void save(File cache) throws IOException {
        synchronized(WRITE_LOCK) {
            // Stage and verify on the same volume. Only then can a rename replace the last copy.
            File pending = new File(cache.getPath() + ".pending");
            try {
                try(FileOutputStream file = new FileOutputStream(pending);
                    DataOutputStream output = new DataOutputStream(file)) {
                    output.writeUTF(sha256);
                    output.write(bytes);
                    output.flush();
                    file.getFD().sync();
                }
                YkaAssetCatalog staged = readCache(pending);
                if(!version.equals(staged.version) || !sha256.equals(staged.sha256))
                    throw new IOException("asset catalog changed during staging");
                Os.rename(pending.getPath(), cache.getPath());
            } catch(ErrnoException error) {
                throw new IOException("could not commit verified asset catalog", error);
            } finally {
                if(pending.exists()) pending.delete();
            }
        }
    }

    @Nullable
    private static File cacheFile(Context context) {
        File directory = context.getNoBackupFilesDir();
        return directory == null ? null : new File(directory, CACHE_NAME);
    }

    private static YkaAssetCatalog readCache(File path) throws IOException {
        try(DataInputStream input = new DataInputStream(new FileInputStream(path))) {
            String expectedSha256 = input.readUTF();
            if(!validHash(expectedSha256)) throw new IOException("invalid asset catalog cache checksum");
            return verify(YkaAssetSyncStore.readBounded(input, MAX_BYTES), null, expectedSha256);
        }
    }

    static YkaAssetCatalog verify(byte[] bytes, @Nullable String expectedVersion,
                                  @Nullable String expectedSha256) throws IOException {
        if(bytes.length == 0 || bytes.length > MAX_BYTES)
            throw new IOException("invalid asset catalog size");
        String sha256 = sha256(bytes);
        if(expectedSha256 != null && !expectedSha256.equals(sha256))
            throw new IOException("asset catalog checksum does not match");
        JsonObject catalog = YkaAssetSyncStore.parseObject(bytes);
        String version = YkaAssetSyncStore.text(catalog, "version");
        if(!validHash(version) || (expectedVersion != null && !expectedVersion.equals(version)))
            throw new IOException("asset catalog version does not match");
        if(!isArray(catalog.get("fashions")) || !isArray(catalog.get("pools"))
                || !isArray(catalog.get("scenes"))
                || (catalog.has("suits") && !isArray(catalog.get("suits")))
                || (catalog.has("gifts") && !isArray(catalog.get("gifts")))
                || (catalog.has("photos") && !isArray(catalog.get("photos"))))
            throw new IOException("invalid asset catalog sections");
        return new YkaAssetCatalog(version, sha256, bytes);
    }

    private static boolean isArray(@Nullable JsonElement value) {
        return value != null && value.isJsonArray();
    }

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return String.format(Locale.ROOT, "%064x", new BigInteger(1, digest));
        } catch(NoSuchAlgorithmException error) {
            throw new IllegalStateException("SHA-256 is unavailable", error);
        }
    }

    @FunctionalInterface interface Bundled {
        InputStream open() throws IOException;
    }
}
