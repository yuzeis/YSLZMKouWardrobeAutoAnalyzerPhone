/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.AtomicFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Durable current/previous/builtin chain for the standalone C1 dictionary.
 *
 * <p>This store deliberately has no dependency on {@link YkaConfigStore}.
 * A dictionary remains usable when the general remote configuration is
 * unavailable, invalid, or expired.</p>
 */
public final class YkaC1DictionaryStore {
    private static final Object FILE_LOCK = YkaConfigDictionaryPairStore.FILE_LOCK;
    private static final String BUILTIN_ASSET = "yka/YKAC1Dictionary.json";
    private static final String TRUST_ASSET = "yka/YKAConfigTrust.json";
    private static final int MAX_TRUST_BYTES = 64 * 1024;

    private final File directory;
    private final byte[] builtinBytes;
    private final byte[] trustBytes;

    private YkaC1DictionaryStore(File directory, byte[] builtinBytes,
                                 byte[] trustBytes) {
        this.directory = directory;
        this.builtinBytes = builtinBytes.clone();
        this.trustBytes = trustBytes.clone();
    }

    public static YkaC1DictionaryStore open(Context context) {
        Context app = context.getApplicationContext();
        try {
            return new YkaC1DictionaryStore(
                    new File(app.getFilesDir(), "yka-c1-dictionary"),
                    readBounded(app.getAssets().open(BUILTIN_ASSET),
                            YkaC1Dictionary.MAX_DICTIONARY_BYTES),
                    readBounded(app.getAssets().open(TRUST_ASSET),
                            MAX_TRUST_BYTES));
        } catch(IOException error) {
            throw new IllegalStateException(
                    "bundled C1 dictionary is unavailable", error);
        }
    }

    static YkaC1DictionaryStore forTests(File directory, byte[] builtinBytes,
                                         byte[] trustBytes) {
        return new YkaC1DictionaryStore(directory, builtinBytes, trustBytes);
    }

    /** Return the first valid dictionary in current, previous, builtin order. */
    public YkaC1Dictionary snapshot() {
        synchronized(FILE_LOCK) {
            long highest = highestKnownVersion();
            YkaC1Dictionary current = verifyFileAtOrAbove(file("current.json"),
                    highest);
            if(current != null) return current;
            YkaC1Dictionary previous = verifyFileAtOrAbove(file("previous.json"),
                    highest);
            if(previous != null) return previous;
            return verifyOrThrow(builtinBytes);
        }
    }

    YkaC1Dictionary findByIdentity(String dictionaryId, long dictionaryVersion,
                                   String payloadSha) {
        if(dictionaryId == null || payloadSha == null) return null;
        synchronized(FILE_LOCK) {
            for(String name : new String[]{"current.json", "previous.json"}) {
                YkaC1Dictionary candidate = verifyFile(file(name));
                if(sameIdentity(candidate, dictionaryId, dictionaryVersion, payloadSha))
                    return candidate;
            }
            YkaC1Dictionary builtin = verifyOrThrow(builtinBytes);
            return sameIdentity(builtin, dictionaryId, dictionaryVersion, payloadSha)
                    ? builtin : null;
        }
    }

    YkaC1Dictionary builtinSnapshot() {
        synchronized(FILE_LOCK) {
            return verifyOrThrow(builtinBytes);
        }
    }

    long rollbackFloor() {
        synchronized(FILE_LOCK) {
            return highestKnownVersion();
        }
    }

    YkaC1Dictionary verifyCandidate(byte[] candidateBytes) {
        return verifyOrThrow(candidateBytes == null ? null : candidateBytes.clone());
    }

    /**
     * Verify and atomically activate a newer signed standalone dictionary.
     *
     * @return {@code true} when the candidate was activated, or {@code false}
     *         when it is identical to the effective dictionary.
     */
    public boolean activateRemote(byte[] candidateBytes) {
        synchronized(FILE_LOCK) {
            byte[] candidateDocument = candidateBytes == null ? null
                    : candidateBytes.clone();
            YkaC1Dictionary candidate = verifyOrThrow(candidateDocument);
            ensureDirectory();

            File currentFile = file("current.json");
            byte[] currentBytes = readFileBounded(currentFile,
                    YkaC1Dictionary.MAX_DICTIONARY_BYTES);
            YkaC1Dictionary current = verifyBytes(currentBytes);
            YkaC1Dictionary previous = verifyFile(file("previous.json"));
            YkaC1Dictionary effective = current != null ? current
                    : previous != null ? previous : verifyOrThrow(builtinBytes);
            if(sameIdentity(candidate, effective))
                return false;

            long highest = highestKnownVersion();
            if(candidate.dictionaryVersion() <= highest)
                throw new IllegalArgumentException(
                        "C1 dictionary version does not advance monotonically");

            if(current != null)
                writeAtomic(file("previous.json"), currentBytes);
            writeAtomic(currentFile, candidateDocument);

            byte[] activatedBytes = readFileBounded(currentFile,
                    YkaC1Dictionary.MAX_DICTIONARY_BYTES);
            YkaC1Dictionary activated = verifyBytes(activatedBytes);
            if(activated == null
                    || !sameIdentity(candidate, activated)
                    || !Arrays.equals(candidateDocument, activatedBytes)) {
                throw new IllegalStateException(
                        "activated C1 dictionary could not be read back");
            }

            writeAtomic(file("highest-version.txt"), Long.toString(
                    candidate.dictionaryVersion()).getBytes(
                    StandardCharsets.US_ASCII));
            return true;
        }
    }

    private long highestKnownVersion() {
        long highest = verifyOrThrow(builtinBytes).dictionaryVersion();
        for(String name : new String[]{"current.json", "previous.json"}) {
            YkaC1Dictionary candidate = verifyFile(file(name));
            if(candidate != null)
                highest = Math.max(highest, candidate.dictionaryVersion());
        }

        byte[] stored = readFileBounded(file("highest-version.txt"), 64);
        if(stored != null) {
            String text = new String(stored, StandardCharsets.US_ASCII).trim();
            try {
                long version = Long.parseLong(text);
                if(version < 1)
                    throw new NumberFormatException("not positive");
                highest = Math.max(highest, version);
            } catch(NumberFormatException error) {
                throw new IllegalStateException(
                        "C1 dictionary rollback state is invalid", error);
            }
        }
        return highest;
    }

    private YkaC1Dictionary verifyFile(File source) {
        return verifyBytes(readFileBounded(source,
                YkaC1Dictionary.MAX_DICTIONARY_BYTES));
    }

    private YkaC1Dictionary verifyFileAtOrAbove(File source,
                                                 long minimumVersion) {
        YkaC1Dictionary candidate = verifyFile(source);
        return candidate != null && candidate.dictionaryVersion() >= minimumVersion
                ? candidate : null;
    }

    private YkaC1Dictionary verifyBytes(byte[] bytes) {
        if(bytes == null) return null;
        try {
            return verifyOrThrow(bytes);
        } catch(RuntimeException ignored) {
            return null;
        }
    }

    private YkaC1Dictionary verifyOrThrow(byte[] bytes) {
        return YkaC1Dictionary.load(bytes, trustBytes);
    }

    private static boolean sameIdentity(YkaC1Dictionary left,
                                        YkaC1Dictionary right) {
        return left != null && right != null && sameIdentity(left,
                right.dictionaryId(), right.dictionaryVersion(), right.payloadSha());
    }

    private static boolean sameIdentity(YkaC1Dictionary value, String dictionaryId,
                                        long dictionaryVersion, String payloadSha) {
        return value != null && value.dictionaryVersion() == dictionaryVersion
                && value.dictionaryId().equals(dictionaryId)
                && value.payloadSha().equals(payloadSha);
    }

    private File file(String name) {
        return new File(directory, name);
    }

    private void ensureDirectory() {
        if(directory.isDirectory()) return;
        if(!directory.mkdirs() && !directory.isDirectory())
            throw new IllegalStateException(
                    "C1 dictionary directory is unavailable");
    }

    private static void writeAtomic(File destination, byte[] bytes) {
        AtomicFile atomic = new AtomicFile(destination);
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(bytes);
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            if(output != null) atomic.failWrite(output);
            throw new IllegalStateException(
                    "could not atomically store C1 dictionary", error);
        }
    }

    private static byte[] readFileBounded(File source, int maximum) {
        if(!source.isFile() || source.length() <= 0
                || source.length() > maximum) {
            return null;
        }
        try(FileInputStream input = new FileInputStream(source)) {
            return readBounded(input, maximum);
        } catch(IOException error) {
            return null;
        }
    }

    private static byte[] readBounded(InputStream input, int maximum)
            throws IOException {
        try(InputStream source = input;
            ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            while(true) {
                int read = source.read(buffer);
                if(read < 0) break;
                if(read == 0) continue;
                total += read;
                if(total > maximum)
                    throw new IOException("input exceeds size limit");
                output.write(buffer, 0, read);
            }
            if(total == 0)
                throw new IOException("input is empty");
            return output.toByteArray();
        }
    }
}
