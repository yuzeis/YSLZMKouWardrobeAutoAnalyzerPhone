package com.emanuelef.remote_capture.yka.upload;

import java.io.File;
import java.util.Objects;

public final class YkaUploadBundle {
    private final File archive;
    private final YkaUploadManifest manifest;
    private final String archiveSha256;
    private final long sizeBytes;

    YkaUploadBundle(File archive, YkaUploadManifest manifest, String archiveSha256) {
        this(archive, manifest, archiveSha256,
                Objects.requireNonNull(archive, "archive").length());
    }

    YkaUploadBundle(File archive, YkaUploadManifest manifest, String archiveSha256,
                    long sizeBytes) {
        this.archive = Objects.requireNonNull(archive, "archive");
        this.manifest = Objects.requireNonNull(manifest, "manifest");
        this.archiveSha256 = Objects.requireNonNull(archiveSha256, "archiveSha256");
        if (sizeBytes < 0) throw new IllegalArgumentException("sizeBytes must not be negative");
        this.sizeBytes = sizeBytes;
    }

    public File archive() { return archive; }
    public YkaUploadManifest manifest() { return manifest; }
    public String archiveSha256() { return archiveSha256; }
    public long sizeBytes() { return sizeBytes; }
}
