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

import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.capture.YkaTargetApps;
import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Durable current/previous/builtin configuration chain with rollback protection. */
public final class YkaConfigStore {
    private static final Object FILE_LOCK = YkaConfigDictionaryPairStore.FILE_LOCK;
    private static final String BUILTIN_ASSET = "yka/YKAConfigBuiltin.json";
    private static final String TRUST_ASSET = "yka/YKAConfigTrust.json";
    private static final Pattern VALID_ETAG = Pattern.compile(
            "(?:W/)?\"[\\x21\\x23-\\x7e]*\"");

    // APK assets never change while the process lives; open() runs for every
    // snapshot, so read (and inflate) the 900 KB builtin document only once.
    private static byte[] sBuiltinAsset;
    private static byte[] sTrustAsset;

    private final File directory;
    private final byte[] builtinBytes;
    private final byte[] trustBytes;
    private final int shellVersion;
    private final GameTarget target;
    private final LongSupplier clock;

    private YkaConfigStore(File directory, byte[] builtinBytes, byte[] trustBytes,
                           int shellVersion, GameTarget target,
                           LongSupplier clock) {
        this.directory = directory;
        this.builtinBytes = builtinBytes.clone();
        this.trustBytes = trustBytes.clone();
        this.shellVersion = shellVersion;
        this.target = target;
        this.clock = clock;
    }

    public static YkaConfigStore open(Context context) {
        return open(context, gameTarget(context, selectedPackages(context)));
    }

    static YkaConfigStore open(Context context, GameTarget target) {
        Context app = context.getApplicationContext();
        try {
            byte[] builtin;
            byte[] trust;
            synchronized(YkaConfigStore.class) {
                if(sBuiltinAsset == null)
                    sBuiltinAsset = YkaConfigFiles.readBounded(
                            app.getAssets().open(BUILTIN_ASSET),
                            YkaConfigVerifier.MAX_BUNDLE_BYTES);
                if(sTrustAsset == null)
                    sTrustAsset = YkaConfigFiles.readBounded(
                            app.getAssets().open(TRUST_ASSET), 64 * 1024);
                builtin = sBuiltinAsset;
                trust = sTrustAsset;
            }
            return new YkaConfigStore(new File(app.getFilesDir(), "yka-config"),
                    builtin, trust, YkaConfigVerifier.SHELL_VERSION, target,
                    System::currentTimeMillis);
        } catch(IOException error) {
            throw new IllegalStateException("bundled YKA configuration is unavailable",
                    error);
        }
    }

    static YkaConfigStore forTests(File directory, byte[] builtinBytes,
                                   byte[] trustBytes, int shellVersion,
                                   long installedGameVersion) {
        return forTests(directory, builtinBytes, trustBytes, shellVersion,
                installedGameVersion, System::currentTimeMillis);
    }

    static YkaConfigStore forTests(File directory, byte[] builtinBytes,
                                   byte[] trustBytes, int shellVersion,
                                   long installedGameVersion,
                                   LongSupplier clock) {
        return new YkaConfigStore(directory, builtinBytes, trustBytes, shellVersion,
                new GameTarget(YkaConfigVerifier.TARGET_PACKAGE, installedGameVersion),
                clock);
    }

    public YkaConfigBundle snapshot() {
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            long highest = highestKnownVersion(now);
            YkaConfigBundle current = verifyFileAtOrAbove(file("current.json"), now,
                    highest);
            if(current != null) return current;
            YkaConfigBundle previous = verifyFileAtOrAbove(file("previous.json"), now,
                    highest);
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
            byte[] currentBytes = YkaConfigFiles.readAtomicOrNull(currentFile,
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

    /** Return the exact verified document identified by a pair manifest. */
    byte[] documentBytesByIdentity(String configId, long configVersion,
                                   String payloadSha) {
        if(configId == null || configId.isEmpty() || configVersion < 1
                || payloadSha == null || payloadSha.isEmpty())
            return null;
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            for(String name : new String[]{"current.json", "previous.json"}) {
                byte[] bytes = YkaConfigFiles.readAtomicOrNull(file(name),
                        YkaConfigVerifier.MAX_BUNDLE_BYTES);
                YkaConfigBundle candidate = verifyBytes(bytes, now, false);
                if(sameIdentity(candidate, configId, configVersion, payloadSha))
                    return bytes;
            }
            YkaConfigBundle builtin = verifyOrThrow(builtinBytes, now, true);
            return sameIdentity(builtin, configId, configVersion, payloadSha)
                    ? builtinBytes.clone() : null;
        }
    }

    YkaConfigBundle builtinSnapshot() {
        synchronized(FILE_LOCK) {
            return verifyOrThrow(builtinBytes, clock.getAsLong(), true);
        }
    }

    YkaConfigBundle remoteCurrentSnapshot() {
        synchronized(FILE_LOCK) {
            return verifyFile(file("current.json"), clock.getAsLong(), false);
        }
    }

    long rollbackFloor() {
        synchronized(FILE_LOCK) {
            return highestKnownVersion(clock.getAsLong());
        }
    }

    ConfigMatch findByIdentity(String configId, long configVersion, String payloadSha) {
        if(configId == null || configId.isEmpty() || configVersion < 1
                || payloadSha == null || payloadSha.isEmpty())
            return null;
        synchronized(FILE_LOCK) {
            long now = clock.getAsLong();
            for(String name : new String[]{"current.json", "previous.json"}) {
                YkaConfigBundle candidate = verifyFile(file(name), now, false);
                if(sameIdentity(candidate, configId, configVersion, payloadSha))
                    return new ConfigMatch(candidate, false);
            }
            YkaConfigBundle builtin = verifyOrThrow(builtinBytes, now, true);
            return sameIdentity(builtin, configId, configVersion, payloadSha)
                    ? new ConfigMatch(builtin, true) : null;
        }
    }

    static final class ConfigMatch {
        final YkaConfigBundle config;
        final boolean bundled;

        private ConfigMatch(YkaConfigBundle config, boolean bundled) {
            this.config = config;
            this.bundled = bundled;
        }
    }

    /** Verify a candidate and ensure its catalog matches the standalone C1 dictionary. */
    YkaConfigBundle validateCandidatePairing(byte[] candidateBytes,
                                             YkaC1Dictionary dictionary) {
        if(dictionary == null)
            throw new IllegalArgumentException("C1 dictionary is unavailable");
        YkaConfigBundle candidate = verifyOrThrow(candidateBytes,
                clock.getAsLong(), false);
        validatePairing(candidate, dictionary);
        return candidate;
    }

    static void validatePairing(YkaConfigBundle candidate,
                                YkaC1Dictionary dictionary) {
        if(candidate == null || dictionary == null)
            throw new IllegalArgumentException("configuration pair is unavailable");
        YkaCompactCodec.Catalog catalog = candidate.compactCatalog();
        YkaCompactCodec.Catalog expected = dictionary.catalog(catalog.catalogIdValue());
        if(!catalog.catalogId().equals(expected.catalogId())
                || !catalog.contentSha256().equals(expected.contentSha256()))
            throw new IllegalArgumentException(
                    "configuration compact catalog does not match C1 dictionary");
    }

    public String etag() {
        synchronized(FILE_LOCK) {
            if(verifyFile(file("current.json"), clock.getAsLong(),
                    false) == null)
                return null;
            byte[] value = YkaConfigFiles.readAtomicOrNull(file("etag.txt"), 512);
            return value == null ? null : normalizeEtag(
                    new String(value, StandardCharsets.UTF_8));
        }
    }

    /**
     * The stored ETag without requiring {@code current.json}. The updater sends it only
     * while a pair manifest is committed; that manifest may name the built-in config,
     * in which case there is no current.json and {@link #etag()} is always null, so
     * every check used to download the full document again.
     */
    String storedEtag() {
        synchronized(FILE_LOCK) {
            byte[] value = YkaConfigFiles.readAtomicOrNull(file("etag.txt"), 512);
            return value == null ? null : normalizeEtag(
                    new String(value, StandardCharsets.UTF_8));
        }
    }

    /**
     * Verify without FILE_LOCK so that a later check of the same bytes under the lock is
     * a cache hit. The result is discarded; failures surface in the locked check.
     */
    void prewarm(byte[] candidateBytes) {
        if(candidateBytes == null) return;
        try {
            verifyOrThrow(candidateBytes, clock.getAsLong(), true);
        } catch(RuntimeException ignored) {
            // Reported by the authoritative check under the lock.
        }
    }

    /** Forget the ETag so the next check downloads and re-verifies the full document. */
    void clearEtag() {
        synchronized(FILE_LOCK) {
            new AtomicFile(file("etag.txt")).delete();
        }
    }

    public void saveEtag(String etag) {
        String verified = normalizeEtag(etag);
        if(verified == null) {
            clearEtag();
            return;
        }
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
        byte[] stored = YkaConfigFiles.readAtomicOrNull(file("highest-version.txt"), 64);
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
        byte[] bytes = YkaConfigFiles.readAtomicOrNull(source,
                YkaConfigVerifier.MAX_BUNDLE_BYTES);
        return verifyBytes(bytes, now, allowExpired);
    }

    private YkaConfigBundle verifyFileAtOrAbove(File source, long now,
                                                 long minimumVersion) {
        YkaConfigBundle candidate = verifyFile(source, now, false);
        return candidate != null && candidate.configVersion() >= minimumVersion
                ? candidate : null;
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

    private static boolean sameIdentity(YkaConfigBundle value, String configId,
                                        long configVersion, String payloadSha) {
        return value != null && value.configVersion() == configVersion
                && value.configId().equals(configId)
                && value.signedPayloadSha256().equals(payloadSha);
    }

    private YkaConfigBundle verifyOrThrow(byte[] bytes, long now,
                                          boolean allowExpired) {
        return YkaConfigVerifier.verify(bytes, trustBytes, now, shellVersion,
                target.versionForConfiguration(), allowExpired);
    }

    String targetKey() {
        return target.cacheKey();
    }

    long currentTimeMillis() {
        return clock.getAsLong();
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
        YkaConfigFiles.writeAtomic(destination, bytes,
                "could not atomically store configuration");
    }

    static Set<String> selectedPackages(Context context) {
        return Prefs.getAppFilter(PreferenceManager.getDefaultSharedPreferences(
                context.getApplicationContext()));
    }

    @SuppressWarnings("deprecation")
    static GameTarget gameTarget(Context context, Set<String> selectedPackages) {
        if(selectedPackages == null || selectedPackages.size() != 1)
            return new GameTarget("", -1);
        String packageName = selectedPackages.iterator().next();
        if(packageName == null || packageName.isEmpty())
            return new GameTarget("", -1);
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(
                    packageName, 0);
            long version = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? info.getLongVersionCode() : info.versionCode;
            return new GameTarget(packageName, version);
        } catch(PackageManager.NameNotFoundException ignored) {
            return new GameTarget(packageName, -1);
        }
    }

    static final class GameTarget {
        final String packageName;
        final long versionCode;

        GameTarget(String packageName, long versionCode) {
            this.packageName = packageName;
            this.versionCode = versionCode;
        }

        long versionForConfiguration() {
            return YkaTargetApps.usesConfigurationVersionCodes(packageName) ? versionCode : -1;
        }

        String cacheKey() {
            return packageName + ":" + versionCode;
        }
    }
}
