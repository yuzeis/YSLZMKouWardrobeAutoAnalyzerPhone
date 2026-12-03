package com.emanuelef.remote_capture.yka.export;

import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;

import androidx.core.content.FileProvider;

import com.emanuelef.remote_capture.BuildConfig;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Comparator;

/** Cache-backed handoff using the app's existing, scoped FileProvider. */
public final class YkaShareFiles {
    private static final int MAX_FILES_PER_TYPE = 5;

    private YkaShareFiles() { }

    public interface ContentWriter {
        void write(Writer writer) throws IOException;
    }

    public static File directory(Context context) {
        return new File(context.getCacheDir(), "yka-share");
    }

    public static synchronized Uri write(Context context, String prefix, String suffix,
                                         ContentWriter content) throws IOException {
        File directory = directory(context);
        if(!directory.isDirectory() && !directory.mkdirs())
            throw new IOException("cannot create share directory");
        retain(directory, prefix, suffix, MAX_FILES_PER_TYPE - 1);
        File file = File.createTempFile(prefix, suffix, directory);
        boolean finished = false;
        try {
            try(Writer writer = new OutputStreamWriter(new FileOutputStream(file),
                    StandardCharsets.UTF_8)) {
                content.write(writer);
            }
            Uri uri = FileProvider.getUriForFile(context,
                    BuildConfig.APPLICATION_ID + ".fileprovider", file);
            finished = true;
            return uri;
        } finally {
            if(!finished) file.delete();
        }
    }

    public static synchronized void retain(File directory, String prefix, String suffix,
                                           int retain) throws IOException {
        if(!directory.exists()) return;
        File[] files = directory.listFiles(file -> file.isFile()
                && file.getName().startsWith(prefix) && file.getName().endsWith(suffix));
        if(files == null)
            throw new IOException("cannot list share directory");
        Arrays.sort(files, Comparator.comparingLong(File::lastModified)
                .thenComparing(File::getName).reversed());
        for(int index = retain; index < files.length; index++) {
            if(!files[index].delete() && files[index].exists())
                throw new IOException("cannot remove old share file");
        }
    }

    public static Intent chooser(Uri uri, String mimeType, String title) {
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType(mimeType);
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.setClipData(ClipData.newRawUri(title, uri));
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        return Intent.createChooser(send, title);
    }
}
