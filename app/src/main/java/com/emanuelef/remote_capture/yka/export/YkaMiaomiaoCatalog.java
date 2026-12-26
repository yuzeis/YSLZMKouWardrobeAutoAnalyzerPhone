/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.util.AtomicFile;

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
import java.util.regex.Pattern;

/** The web catalog for the Miaomiao backup: the file the user imported, or else the bundled one. */
final class YkaMiaomiaoCatalog {
    static final int MAX_BYTES = 4 * 1024 * 1024;
    private static final String ASSET = "yka/YKAWebExportCatalog.json";
    private static final Pattern DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}.*");

    final String json;
    final boolean imported;
    /** Day of {@code generated_at}, or empty: other tools may leave it out. */
    final String date;
    /** Whether it connects items other than clothes and recharge entries to game IDs. */
    final boolean hasDecoIds, hasRechargeIds;

    private YkaMiaomiaoCatalog(String json, boolean imported) {
        JsonObject root = parse(json);
        this.json = json;
        this.imported = imported;
        this.date = dateOf(root);
        this.hasDecoIds = root.has("decoIds");
        this.hasRechargeIds = root.has("rcIds");
    }

    static File file(Context context) {
        return new File(new File(context.getFilesDir(), "yka"), "miaomiao_catalog.json");
    }

    static boolean isImported(Context context) {
        return file(context).isFile();
    }

    /** Returns null when there is neither an imported nor a bundled catalog. */
    static YkaMiaomiaoCatalog load(Context context) throws IOException {
        if(isImported(context)) {
            try(InputStream input = new AtomicFile(file(context)).openRead()) {
                return new YkaMiaomiaoCatalog(read(input), true);
            }
        }
        return bundled(context);
    }

    static YkaMiaomiaoCatalog bundled(Context context) throws IOException {
        try(InputStream input = context.getAssets().open(ASSET)) {
            return new YkaMiaomiaoCatalog(read(input), false);
        } catch(FileNotFoundException missing) {
            return null;
        }
    }

    /** The caller has converted with this catalog before; a file that does not work is not kept. */
    static void store(Context context, String json) throws IOException {
        File file = file(context);
        File directory = file.getParentFile();
        if(directory == null || (!directory.isDirectory() && !directory.mkdirs()))
            throw new IOException("cannot create the catalog directory");
        AtomicFile atomic = new AtomicFile(file);
        FileOutputStream output = atomic.startWrite();
        try {
            output.write(json.getBytes(StandardCharsets.UTF_8));
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            atomic.failWrite(output);
            throw error;
        }
    }

    static void forget(Context context) {
        new AtomicFile(file(context)).delete();
    }

    /** An unreadable catalog is reported by the conversion, not here. */
    private static JsonObject parse(String json) {
        try {
            return JsonParser.parseString(json).getAsJsonObject();
        } catch(RuntimeException unreadable) {
            return new JsonObject();
        }
    }

    private static String dateOf(JsonObject root) {
        JsonElement value = root.get("generated_at");
        String text = value == null || !value.isJsonPrimitive() ? "" : value.getAsString();
        return DATE.matcher(text).matches() ? text.substring(0, 10) : "";
    }

    private static String read(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        for(int count = input.read(buffer); count >= 0; count = input.read(buffer)) {
            if(output.size() + count > MAX_BYTES)
                throw new IOException("the catalog exceeds the size limit");
            output.write(buffer, 0, count);
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }
}
