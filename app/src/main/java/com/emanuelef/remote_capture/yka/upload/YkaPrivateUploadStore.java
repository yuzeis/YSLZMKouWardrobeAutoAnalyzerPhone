package com.emanuelef.remote_capture.yka.upload;

import java.io.File;
import java.io.IOException;
import java.util.Objects;

/** Caller supplies an app-private directory; no shared-storage path is accepted or constructed here. */
public final class YkaPrivateUploadStore {
    private final File directory;

    public YkaPrivateUploadStore(File appPrivateCacheDir) throws IOException {
        directory = Objects.requireNonNull(appPrivateCacheDir, "appPrivateCacheDir").getCanonicalFile();
        if (!directory.isDirectory() && !directory.mkdirs())
            throw new IOException("could not create private upload directory");
    }

    public File createArchive(String sessionId) throws IOException {
        String clean = sessionId.replaceAll("[^A-Za-z0-9_-]", "_");
        return File.createTempFile("yka-upload-" + clean + "-", ".zip", directory);
    }

    public File directory() { return directory; }
}
