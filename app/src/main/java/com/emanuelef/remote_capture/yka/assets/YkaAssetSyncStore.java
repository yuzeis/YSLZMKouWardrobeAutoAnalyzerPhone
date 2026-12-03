/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.emanuelef.remote_capture.yka.assets;

import android.util.AtomicFile;
import android.util.Base64;

import androidx.annotation.Nullable;

import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;

/** App-private, endpoint-scoped state for explicitly selected, device-local asset profiles. */
final class YkaAssetSyncStore {
    static final Object LOCK = new Object();
    static final int MAX_COMPRESSED_BYTES = 512 * 1024;
    static final int BASE64_FLAGS = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    private static final int MAX_RECORD_BYTES = (MAX_COMPRESSED_BYTES + 2) / 3 * 4 + 2048;
    private static final Pattern RECORD_NAME = Pattern.compile("[0-9A-F]{64}\\.json");
    private static final Pattern OWNER = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    private static final Pattern SHARE_ID = Pattern.compile("[A-Za-z0-9_-]{21}[AQgw]");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");
    private static final Pattern CREATE_KEY = Pattern.compile("[A-Za-z0-9_-]{22,64}");
    private final File directory;

    YkaAssetSyncStore(File noBackupDirectory, String endpoint) {
        if(noBackupDirectory == null || !noBackupDirectory.isAbsolute())
            throw new IllegalStateException("private asset share storage is unavailable");
        directory = new File(new File(noBackupDirectory, "yka-asset-shares"),
                YkaExportCodec.sha256Utf8(endpoint));
    }

    @Nullable
    Entry read(String owner) throws IOException {
        Entry entry = readFile(file(owner));
        if(entry != null && !owner.equals(entry.owner))
            throw new IOException("asset share has an invalid local profile");
        return entry;
    }

    List<String> owners() throws IOException {
        if(!directory.exists()) return Collections.emptyList();
        String[] files = directory.list();
        if(files == null) throw new IOException("could not list local asset shares");
        HashSet<String> recordNames = new HashSet<>();
        for(String name : files) {
            // Android 5 restores an interrupted write from the .bak file on openRead().
            String baseName = name.endsWith(".bak") ? name.substring(0, name.length() - 4) : name;
            if(RECORD_NAME.matcher(baseName).matches()) recordNames.add(baseName);
        }
        ArrayList<String> owners = new ArrayList<>();
        for(String name : recordNames) {
            Entry entry = readFile(new File(directory, name));
            if(entry != null) {
                if(!name.equals(file(entry.owner).getName()))
                    throw new IOException("asset share has an invalid local profile");
                owners.add(entry.owner);
            }
        }
        Collections.sort(owners);
        return owners;
    }

    @Nullable
    private static Entry readFile(File file) throws IOException {
        JsonObject record;
        try(InputStream input = new AtomicFile(file).openRead()) {
            record = parseObject(readBounded(input, MAX_RECORD_BYTES));
        } catch(FileNotFoundException missing) {
            if(file.exists() || new File(file.getPath() + ".bak").exists())
                throw new IOException("could not read local asset share");
            return null;
        }
        String owner = requireOwner(text(record, "owner"));
        String token = requireToken(text(record, "token"));
        if(record.has("pending_body")) {
            if(record.has("share_id") || record.has("revision"))
                throw new IOException("invalid pending asset share");
            String key = text(record, "create_key");
            if(!CREATE_KEY.matcher(key).matches()) throw new IOException("invalid asset creation key");
            byte[] body;
            try {
                body = Base64.decode(text(record, "pending_body"), BASE64_FLAGS);
            } catch(IllegalArgumentException invalid) {
                throw new IOException("invalid pending asset snapshot");
            }
            if(body.length == 0 || body.length > MAX_COMPRESSED_BYTES)
                throw new IOException("invalid pending asset snapshot size");
            return Entry.pending(owner, token, key, body);
        }
        if(record.has("create_key")) throw new IOException("invalid completed asset share");
        return Entry.complete(owner, token, shareId(text(record, "share_id")), revision(record));
    }

    void write(Entry entry) throws IOException {
        File destination = file(entry.owner);
        if(!directory.isDirectory() && !directory.mkdirs())
            throw new IOException("could not create the asset share directory");
        JsonObject record = new JsonObject();
        record.addProperty("owner", entry.owner);
        record.addProperty("token", entry.token);
        if(entry.isPending()) {
            record.addProperty("create_key", entry.createKey);
            record.addProperty("pending_body", Base64.encodeToString(entry.pendingBody, BASE64_FLAGS));
        } else {
            record.addProperty("share_id", entry.shareId);
            record.addProperty("revision", entry.revision);
        }
        AtomicFile atomic = new AtomicFile(destination);
        FileOutputStream output = atomic.startWrite();
        try {
            output.write(record.toString().getBytes(StandardCharsets.UTF_8));
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException | RuntimeException error) {
            atomic.failWrite(output);
            throw error;
        }
        // finishWrite does not surface every failure, including a failed rename on some APIs.
        Entry written = read(entry.owner);
        if(written == null || !entry.token.equals(written.token)
                || !same(entry.shareId, written.shareId) || entry.revision != written.revision
                || !same(entry.createKey, written.createKey)
                || !Arrays.equals(entry.pendingBody, written.pendingBody))
            throw new IOException("could not durably save the asset share");
    }

    void remove(String owner) throws IOException {
        File path = file(owner);
        new AtomicFile(path).delete();
        if(path.exists() || new File(path.getPath() + ".bak").exists()
                || new File(path.getPath() + ".new").exists())
            throw new IOException("could not remove the local asset share");
    }

    private File file(String owner) throws IOException {
        return new File(directory, YkaExportCodec.sha256Utf8(requireOwner(owner)) + ".json");
    }

    private static boolean same(@Nullable String first, @Nullable String second) {
        return first == null ? second == null : first.equals(second);
    }

    private static String requireOwner(String owner) throws IOException {
        if(owner == null || !OWNER.matcher(owner).matches())
            throw new IOException("select a valid local asset profile");
        return owner;
    }

    static String requireToken(String token) throws IOException {
        if(!TOKEN.matcher(token).matches()) throw new IOException("invalid asset management key");
        return token;
    }

    static String shareId(String id) throws IOException {
        if(!SHARE_ID.matcher(id).matches()) throw new IOException("invalid asset share ID");
        return id;
    }

    static long revision(JsonObject record) throws IOException {
        JsonElement field = record.get("revision");
        if(field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isNumber()
                || !field.getAsString().matches("[1-9][0-9]{0,15}"))
            throw new IOException("invalid asset share revision");
        long revision = Long.parseLong(field.getAsString());
        if(revision > 9_007_199_254_740_991L)
            throw new IOException("asset share revision is out of range");
        return revision;
    }

    static String text(JsonObject value, String key) throws IOException {
        JsonElement field = value.get(key);
        if(field == null || !field.isJsonPrimitive() || !field.getAsJsonPrimitive().isString())
            throw new IOException("invalid asset share field");
        return field.getAsString();
    }

    static JsonObject parseObject(byte[] body) throws IOException {
        try {
            JsonElement parsed = JsonParser.parseString(new String(body, StandardCharsets.UTF_8));
            if(parsed.isJsonObject()) return parsed.getAsJsonObject();
        } catch(RuntimeException invalid) {
            // Parser error text can include parts of a private record.
        }
        throw new IOException("invalid asset share JSON");
    }

    static byte[] readBounded(InputStream input, int maximum) throws IOException {
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while((count = input.read(buffer)) != -1) {
            if(count > maximum - result.size()) throw new IOException("asset response is too large");
            result.write(buffer, 0, count);
        }
        return result.toByteArray();
    }

    static final class Entry {
        final String owner;
        final String token;
        @Nullable final String createKey;
        @Nullable final byte[] pendingBody;
        @Nullable final String shareId;
        final long revision;

        private Entry(String owner, String token, @Nullable String createKey,
                      @Nullable byte[] pendingBody, @Nullable String shareId, long revision) {
            this.owner = owner;
            this.token = token;
            this.createKey = createKey;
            this.pendingBody = pendingBody;
            this.shareId = shareId;
            this.revision = revision;
        }

        static Entry pending(String owner, String token, String key, byte[] body) {
            return new Entry(owner, token, key, body, null, 0);
        }

        static Entry complete(String owner, String token, String shareId, long revision) {
            return new Entry(owner, token, null, null, shareId, revision);
        }

        boolean isPending() {
            return pendingBody != null;
        }
    }
}
