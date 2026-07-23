/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.AtomicFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Durable current/previous/builtin configuration chain with rollback protection. */
public final class YkaConfigStore {
    private static final Object FILE_LOCK = new Object();
    private static final String BUILTIN_ASSET = "yka/YKAConfigBuiltin.json";
    private static final String TRUST_ASSET = "yka/YKAConfigTrust.json";
    private static final Pattern VALID_ETAG = Pattern.compile(
            "(?:W/)?\"[\\x21\\x23-\\x7e]*\"");

    private final File directory;
    private final byte[] builtinBytes;
    private final byte[] trustBytes;
    private final int shellVersion;
    private final long installedGameVersion;
    private final LongSupplier clock;

    private YkaConfigStore(File directory, byte[] builtinBytes, byte[] trustBytes,
                           int shellVersion, long installedGameVersion,
                           LongSupplier clock) {
        this.directory = directory;
        this.builtinBytes = builtinBytes.clone();
        this.trustBytes = trustBytes.clone();
        this.shellVersion = shellVersion;
        this.installedGameVersion = installedGameVersion;
        this.clock = clock;
    }

    public static YkaConfigStore open(Context context) {
        Context app = context.getApplicationContext();
        try {
            return new YkaConfigStore(new File(app.getFilesDir(), "yka-config"),
                    readBounded(app.getAssets().open(BUILTIN_ASSET),
                            YkaConfigVerifier.MAX_BUNDLE_BYTES),
                    readBounded(app.getAssets().open(TRUST_ASSET), 64 * 1024),
                    YkaConfigVerifier.SHELL_VERSION, installedGameVersion(app),
                    System::currentTimeMillis);
        } catch(IOException error) {
            throw new IllegalStateException("bundled YKA configuration is unavailable",
                    error);
        }
    }

    static YkaConfigStore forTests(File directory, byte[] builtinBytes,
                                   byte[] trustBytes, int shellVersion,
                                   long installedGameVersion) {
        return new YkaConfigStore(directory, builtinBytes, trustBytes, shellVersion,
                installedGameVersion, System::currentTimeMillis);
    }

    static YkaConfigStore forTests(File directory, byte[] builtinBytes,
                                   byte[] trustBytes, int shellVersion,
                                   long installedGameVersion,
                                   LongSupplier clock) {
        return new YkaConfigStore(directory, builtinBytes, trustBytes, shellVersion,
                installedGameVersion, clock);
    }

    public YkaConfigBundle snapshot() {
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            YkaConfigBundle current = verifyFile(file("current.json"), now, false);
            if(current != null) return current;
            YkaConfigBundle previous = verifyFile(file("previous.json"), now, false);
            if(previous != null) return previous;
            return verifyOrThrow(builtinBytes, now, true);
        }
    }

    public YkaConfigBundle findByConfigId(String configId) {
        if(configId == null || configId.isEmpty()) return null;
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            for(String name : new String[]{"current.json", "previous.json"}) {
                YkaConfigBundle candidate = verifyFile(file(name), now, false);
                if(candidate != null && configId.equals(candidate.configId()))
                    return candidate;
            }
            YkaConfigBundle builtin = verifyOrThrow(builtinBytes, now, true);
            return configId.equals(builtin.configId()) ? builtin : null;
        }
    }

    public boolean activateRemote(byte[] candidateBytes) {
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            YkaConfigBundle candidate = verifyOrThrow(candidateBytes, now, false);
            ensureDirectory();

            File currentFile = file("current.json");
            byte[] currentBytes = readFileBounded(currentFile,
                    YkaConfigVerifier.MAX_BUNDLE_BYTES);
            YkaConfigBundle current = verifyBytes(currentBytes, now, false);
            if(current != null
                    && candidate.configVersion() == current.configVersion()
                    && candidate.configId().equals(current.configId())
                    && candidate.signedPayloadSha256().equals(
                    current.signedPayloadSha256()))
                return false;
            long highest = highestKnownVersion(now);
            if(candidate.configVersion() <= highest)
                throw new IllegalArgumentException(
                        "configuration version does not advance monotonically");
            if(current != null)
                writeAtomic(file("previous.json"), currentBytes);
            writeAtomic(currentFile, candidateBytes);
            YkaConfigBundle activated = verifyFile(currentFile, now, false);
            if(activated == null
                    || activated.configVersion() != candidate.configVersion()
                    || !activated.configId().equals(candidate.configId()))
                throw new IllegalStateException("activated configuration could not be read back");
            writeAtomic(file("highest-version.txt"), Long.toString(
                    candidate.configVersion()).getBytes(StandardCharsets.US_ASCII));
            return true;
        }
    }

    public String etag() {
        synchronized(FILE_LOCK) {
            if(verifyFile(file("current.json"), clock.getAsLong(),
                    false) == null)
                return null;
            byte[] value = readFileBounded(file("etag.txt"), 512);
            return value == null ? null : normalizeEtag(
                    new String(value, StandardCharsets.UTF_8));
        }
    }

    public void saveEtag(String etag) {
        String verified = normalizeEtag(etag);
        if(verified == null) return;
        synchronized(FILE_LOCK) {
            ensureDirectory();
            writeAtomic(file("etag.txt"), verified.getBytes(StandardCharsets.US_ASCII));
        }
    }

    static String normalizeEtag(String value) {
        return value != null && value.length() <= 512
                && VALID_ETAG.matcher(value).matches() ? value : null;
    }

    private long highestKnownVersion(long now) {
        long highest = verifyOrThrow(builtinBytes, now, true).configVersion();
        for(String name : new String[]{"current.json", "previous.json"}) {
            YkaConfigBundle candidate = verifyFile(file(name), now, false);
            if(candidate != null)
                highest = Math.max(highest, candidate.configVersion());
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
                        "configuration rollback state is invalid", error);
            }
        }
        return highest;
    }

    private YkaConfigBundle verifyFile(File source, long now, boolean allowExpired) {
        byte[] bytes = readFileBounded(source, YkaConfigVerifier.MAX_BUNDLE_BYTES);
        return verifyBytes(bytes, now, allowExpired);
    }

    private YkaConfigBundle verifyBytes(byte[] bytes, long now,
                                        boolean allowExpired) {
        if(bytes == null) return null;
        try {
            return verifyOrThrow(bytes, now, allowExpired);
        } catch(RuntimeException ignored) {
            return null;
        }
    }

    private YkaConfigBundle verifyOrThrow(byte[] bytes, long now,
                                          boolean allowExpired) {
        return YkaConfigVerifier.verify(bytes, trustBytes, now, shellVersion,
                installedGameVersion, allowExpired);
    }

    private File file(String name) {
        return new File(directory, name);
    }

    private void ensureDirectory() {
        if(directory.isDirectory()) return;
        if(!directory.mkdirs() && !directory.isDirectory())
            throw new IllegalStateException("YKA configuration directory is unavailable");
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
            throw new IllegalStateException("could not atomically store configuration",
                    error);
        }
    }

    private static byte[] readFileBounded(File source, int maximum) {
        if(!source.isFile() || source.length() <= 0 || source.length() > maximum)
            return null;
        try(FileInputStream input = new FileInputStream(source)) {
            return readBounded(input, maximum);
        } catch(IOException error) {
            return null;
        }
    }

    static byte[] readBounded(InputStream input, int maximum) throws IOException {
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

    @SuppressWarnings("deprecation")
    private static long installedGameVersion(Context context) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(
                    YkaConfigVerifier.TARGET_PACKAGE, 0);
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? info.getLongVersionCode() : info.versionCode;
        } catch(PackageManager.NameNotFoundException ignored) {
            return -1;
        }
    }
}
