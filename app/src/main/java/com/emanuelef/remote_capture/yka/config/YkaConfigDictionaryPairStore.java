/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import android.content.Context;
import android.util.AtomicFile;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Coordinates the signed configuration and signed C2 dictionary as one logical
 * generation. The manifest is committed only after both independent stores
 * have durably accepted their candidates.
 */
public final class YkaConfigDictionaryPairStore {
    static final Object FILE_LOCK = new Object();
    private static final int SCHEMA_VERSION = 2;
    private static final int MAX_MANIFEST_BYTES = 4 * 1024;
    private static final String CURRENT = "current-pair.json";
    private static final String PREVIOUS = "previous-pair.json";
    private static final String HIGHEST = "highest-pair.json";
    private static final String PAIR_DIRECTORY = "yka-config-pair";
    private static final Set<String> MANIFEST_KEYS = new HashSet<>(Arrays.asList(
            "schema_version", "generation", "config_id", "config_version",
            "config_payload_sha256", "catalog_id", "catalog_content_sha256",
            "dictionary_id", "dictionary_version",
            "dictionary_payload_sha256"));

    /**
     * Last verified pair per store directory, produced by {@link #snapshot()} or by a
     * committed activation. Capture start reads it without taking FILE_LOCK, which the
     * background update check and the drawer status refresh hold for long stretches
     * right after the app opens - exactly when the user taps Start.
     */
    private static final ConcurrentHashMap<String, Snapshot> LATEST =
            new ConcurrentHashMap<>();

    private final File directory;
    private final YkaConfigStore configStore;
    private final YkaC1DictionaryStore dictionaryStore;

    private YkaConfigDictionaryPairStore(File directory, YkaConfigStore configStore,
                                         YkaC1DictionaryStore dictionaryStore) {
        this.directory = directory;
        this.configStore = configStore;
        this.dictionaryStore = dictionaryStore;
    }

    public static YkaConfigDictionaryPairStore open(Context context) {
        Context app = context.getApplicationContext();
        return new YkaConfigDictionaryPairStore(new File(app.getFilesDir(),
                PAIR_DIRECTORY), YkaConfigStore.open(app),
                YkaC1DictionaryStore.open(app));
    }

    /** Whether this process already holds a verified pair for {@link #open} stores. */
    public static boolean hasLatest(Context context) {
        File directory = new File(context.getApplicationContext().getFilesDir(),
                PAIR_DIRECTORY);
        return LATEST.containsKey(directory.getAbsolutePath());
    }

    static YkaConfigDictionaryPairStore forTests(File directory,
                                                  YkaConfigStore configStore,
                                                  YkaC1DictionaryStore dictionaryStore) {
        return new YkaConfigDictionaryPairStore(directory, configStore,
                dictionaryStore);
    }

    /** Return one verified configuration/dictionary snapshot, never a mix. */
    public Snapshot snapshot() {
        synchronized(FILE_LOCK) {
            Snapshot result = computeSnapshotLocked();
            LATEST.put(latestKey(), result);
            return result;
        }
    }

    /**
     * The pair this process last verified or activated, without waiting for FILE_LOCK;
     * falls back to {@link #snapshot()} when nothing was verified yet. Every value is a
     * complete verified pair, and activation replaces it as soon as it commits.
     */
    public Snapshot latestOrSnapshot() {
        Snapshot latest = LATEST.get(latestKey());
        return latest != null ? latest : snapshot();
    }

    private String latestKey() {
        return directory.getAbsolutePath();
    }

    private Snapshot computeSnapshotLocked() {
        {
            Manifest highest = readManifest(HIGHEST);
            Manifest current = readManifest(CURRENT);
            if(current != null && highest != null && current.equals(highest)) {
                Snapshot snapshot = resolve(current);
                if(snapshot != null) return snapshot;

                // The highest manifest itself is intact but one data file is not.
                // A previous, fully verified generation is an availability fallback.
                Snapshot previous = resolve(readManifest(PREVIOUS));
                if(previous != null) return previous;
            }
            // Do not silently accept a restored lower remote generation. Bundled
            // signed assets remain the only fail-safe fallback in this state.
            // In particular, stores left independently updated by an older
            // shell are not evidence that the two documents formed one
            // generation.
            Snapshot builtin = pair(configStore.builtinSnapshot(),
                    dictionaryStore.builtinSnapshot());
            if(builtin != null) return builtin;
            throw new IllegalStateException("no verified YKA configuration/dictionary pair");
        }
    }

    public Snapshot findExact(String configId, long configVersion, String configPayloadSha,
                              String dictionaryId, long dictionaryVersion,
                              String dictionaryPayloadSha) {
        if(configId == null || configId.isEmpty() || configVersion < 1
                || configPayloadSha == null || dictionaryId == null || dictionaryId.isEmpty()
                || dictionaryVersion < 1 || dictionaryPayloadSha == null) return null;
        synchronized(FILE_LOCK) {
            for(String name : new String[]{CURRENT, PREVIOUS}) {
                Manifest m = readManifest(name);
                if(m != null && configId.equals(m.configId) && configVersion == m.configVersion
                        && configPayloadSha.equalsIgnoreCase(m.configPayloadSha)
                        && dictionaryId.equals(m.dictionaryId) && dictionaryVersion == m.dictionaryVersion
                        && dictionaryPayloadSha.equalsIgnoreCase(m.dictionaryPayloadSha))
                    return resolveRetained(m);
            }
            Snapshot builtin = pair(configStore.builtinSnapshot(),
                    dictionaryStore.builtinSnapshot());
            return builtin != null
                    && configId.equals(builtin.config.configId())
                    && configVersion == builtin.config.configVersion()
                    && configPayloadSha.equalsIgnoreCase(
                    builtin.config.signedPayloadSha256())
                    && dictionaryId.equals(builtin.dictionary.dictionaryId())
                    && dictionaryVersion == builtin.dictionary.dictionaryVersion()
                    && dictionaryPayloadSha.equalsIgnoreCase(
                    builtin.dictionary.payloadSha())
                    ? builtin : null;
        }
    }

    /**
     * Return the exact configuration document named by the active pair
     * manifest. HTTP 304 handling must never infer this from the independent
     * configuration store.
     */
    byte[] activeManifestConfigDocumentBytes() {
        synchronized(FILE_LOCK) {
            Manifest highest = readManifest(HIGHEST);
            Manifest current = readManifest(CURRENT);
            if(current == null || highest == null || !current.equals(highest)
                    || resolve(current) == null)
                throw new IllegalStateException(
                        "active configuration/dictionary manifest is unavailable");
            byte[] document = configStore.documentBytesByIdentity(
                    current.configId, current.configVersion,
                    current.configPayloadSha);
            if(document == null)
                throw new IllegalStateException(
                        "active manifest configuration document is unavailable");
            return document;
        }
    }

    /**
     * Verify both in memory, persist each store, then atomically publish their
     * common manifest. A failed or absent second download therefore changes no
     * active pair.
     */
    public boolean activateRemotePair(byte[] configBytes, byte[] dictionaryBytes) {
        // Verify the downloaded bytes before taking the lock. Results are cached by the
        // exact bytes, so the checks inside the lock below are cache hits and the lock
        // is held only for file writes instead of a full RSA/canonical-JSON pass.
        configStore.prewarm(configBytes);
        dictionaryStore.prewarm(dictionaryBytes);
        synchronized(FILE_LOCK) {
            YkaC1Dictionary dictionary = dictionaryStore.verifyCandidate(dictionaryBytes);
            YkaConfigBundle config = configStore.validateCandidatePairing(configBytes,
                    dictionary);
            Snapshot before = snapshot();
            if(samePair(before, config, dictionary)) {
                // An HTTP 200 may be byte-identical to the pair already in effect (for
                // example the bundled assets). Publish that exact pair whenever no
                // committed manifest exists, so a later 304 has an identity to follow.
                // Checking only for absent files left a stale or torn manifest in
                // place, and every later 304 then failed until the server changed.
                if(!hasCommittedManifest()) {
                    Manifest initial = new Manifest(nextGeneration(), config, dictionary);
                    writeManifest(HIGHEST, initial);
                    writeManifest(CURRENT, initial);
                    if(resolve(initial) == null)
                        throw new IllegalStateException(
                                "initial YKA pair manifest could not be read back");
                }
                return false;
            }

            boolean configChanged = !sameConfig(before.config, config);
            boolean dictionaryChanged = !sameDictionary(before.dictionary, dictionary);
            // Check both anti-rollback floors before writing anything. Activating the
            // config first and only then rejecting a stale dictionary raised the config
            // floor above the active manifest and dropped the app back to built-in data.
            if(configChanged && config.configVersion() <= configStore.rollbackFloor())
                throw new IllegalArgumentException(
                        "configuration version does not advance monotonically");
            if(dictionaryChanged
                    && dictionary.dictionaryVersion() <= dictionaryStore.rollbackFloor())
                throw new IllegalArgumentException(
                        "C1 dictionary version does not advance monotonically");
            if(configChanged) configStore.activateRemote(configBytes);
            if(dictionaryChanged) dictionaryStore.activateRemote(dictionaryBytes);

            Manifest candidate = new Manifest(nextGeneration(), config, dictionary);
            // Record the anti-rollback floor before exposing the generation. If
            // power fails between these writes, snapshot fails closed to bundled
            // assets instead of accepting a restored lower remote pair.
            writeManifest(HIGHEST, candidate);
            Manifest current = readManifest(CURRENT);
            if(current != null) writeManifest(PREVIOUS, current);
            writeManifest(CURRENT, candidate);
            Snapshot activated = resolve(candidate);
            if(activated == null || !samePair(activated, config, dictionary))
                throw new IllegalStateException("activated YKA pair could not be read back");
            LATEST.put(latestKey(), activated);
            return true;
        }
    }

    /** Record success only after a complete verified pair has been accepted. */
    void recordSuccessfulUpdate() {
        synchronized(FILE_LOCK) {
            dictionaryStore.recordSuccessfulUpdate();
        }
    }

    /** Return the last successful complete-pair update, or 0 when never updated. */
    public long lastSuccessfulUpdateMillis() {
        synchronized(FILE_LOCK) {
            return dictionaryStore.lastSuccessfulUpdateMillis();
        }
    }

    /** True only when a complete, readable pair manifest is committed. */
    boolean hasCommittedManifest() {
        synchronized(FILE_LOCK) {
            Manifest current = readManifest(CURRENT);
            Manifest highest = readManifest(HIGHEST);
            return current != null && highest != null && current.equals(highest)
                    && resolve(current) != null;
        }
    }

    private Snapshot resolve(Manifest manifest) {
        if(manifest == null) return null;
        if(manifest.configVersion < configStore.rollbackFloor()
                || manifest.dictionaryVersion < dictionaryStore.rollbackFloor())
            return null;
        return resolveRetained(manifest);
    }

    private Snapshot resolveRetained(Manifest manifest) {
        if(manifest == null) return null;
        // A capture may legitimately refer to the signed previous generation.
        // Anti-rollback floors apply only when selecting the active generation.
        YkaConfigBundle config = configStore.findByIdentity(manifest.configId,
                manifest.configVersion, manifest.configPayloadSha);
        if(config == null || config.configVersion() != manifest.configVersion
                || !manifest.configPayloadSha.equals(config.signedPayloadSha256()))
            return null;
        YkaCompactCodec.Catalog catalog = config.compactCatalog();
        if(catalog == null || manifest.catalogId != catalog.catalogIdValue()
                || !manifest.catalogContentSha.equals(catalog.contentSha256()))
            return null;
        YkaC1Dictionary dictionary = dictionaryStore.findByIdentity(
                manifest.dictionaryId, manifest.dictionaryVersion,
                manifest.dictionaryPayloadSha);
        return dictionary == null ? null : pair(config, dictionary);
    }

    private static Snapshot pair(YkaConfigBundle config, YkaC1Dictionary dictionary) {
        try {
            YkaConfigStore.validatePairing(config, dictionary);
            return new Snapshot(config, dictionary);
        } catch(RuntimeException ignored) {
            return null;
        }
    }

    private long nextGeneration() {
        Manifest highest = readManifest(HIGHEST);
        return highest == null ? 1 : Math.addExact(highest.generation, 1);
    }

    private Manifest readManifest(String name) {
        // AtomicFile.openRead() recovers an interrupted write on Android 5-10, where
        // the base file can be truncated while the backup still holds the old bytes.
        try(FileInputStream input = new AtomicFile(file(name)).openRead()) {
            byte[] bytes = YkaConfigStore.readBounded(input, MAX_MANIFEST_BYTES);
            JsonElement parsed = JsonParser.parseString(new String(bytes,
                    StandardCharsets.UTF_8));
            if(!parsed.isJsonObject()) return null;
            JsonObject root = parsed.getAsJsonObject();
            if(!root.keySet().equals(MANIFEST_KEYS)) return null;
            if(requiredLong(root, "schema_version") != SCHEMA_VERSION) return null;
            return new Manifest(requiredLong(root, "generation"),
                    requiredString(root, "config_id"), requiredLong(root,
                    "config_version"), requiredSha(root, "config_payload_sha256"),
                    requiredCatalogId(root, "catalog_id"), requiredSha(root,
                    "catalog_content_sha256"),
                    requiredString(root, "dictionary_id"), requiredLong(root,
                    "dictionary_version"), requiredSha(root,
                    "dictionary_payload_sha256"));
        } catch(Exception ignored) {
            return null;
        }
    }

    private void writeManifest(String name, Manifest manifest) {
        ensureDirectory();
        byte[] bytes = manifest.toJson().getBytes(StandardCharsets.UTF_8);
        AtomicFile atomic = new AtomicFile(file(name));
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(bytes);
            output.flush();
            output.getFD().sync();
            atomic.finishWrite(output);
        } catch(IOException error) {
            if(output != null) atomic.failWrite(output);
            throw new IllegalStateException("could not atomically store YKA pair", error);
        }
    }

    private File file(String name) {
        return new File(directory, name);
    }

    private void ensureDirectory() {
        if(directory.isDirectory()) return;
        if(!directory.mkdirs() && !directory.isDirectory())
            throw new IllegalStateException("YKA pair directory is unavailable");
    }

    private static long requiredLong(JsonObject object, String name) {
        JsonElement value = object.get(name);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isNumber())
            throw new IllegalArgumentException("pair manifest number is invalid");
        String text = value.getAsString();
        if(!text.matches("[1-9][0-9]*"))
            throw new IllegalArgumentException("pair manifest number is invalid");
        return Long.parseLong(text);
    }

    private static String requiredString(JsonObject object, String name) {
        JsonElement value = object.get(name);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString())
            throw new IllegalArgumentException("pair manifest string is invalid");
        String text = value.getAsString();
        if(text.isEmpty() || text.length() > 128)
            throw new IllegalArgumentException("pair manifest string is invalid");
        return text;
    }

    private static int requiredCatalogId(JsonObject object, String name) {
        JsonElement value = object.get(name);
        if(value == null || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isNumber())
            throw new IllegalArgumentException("pair manifest catalog id is invalid");
        String text = value.getAsString();
        if(!text.matches("[1-9][0-9]*"))
            throw new IllegalArgumentException("pair manifest catalog id is invalid");
        try {
            int catalogId = Integer.parseInt(text);
            if(catalogId < 1 || catalogId > 0xFFFF)
                throw new IllegalArgumentException("pair manifest catalog id is invalid");
            return catalogId;
        } catch(NumberFormatException error) {
            throw new IllegalArgumentException("pair manifest catalog id is invalid", error);
        }
    }

    private static String requiredSha(JsonObject object, String name) {
        String value = requiredString(object, name);
        if(!value.matches("[0-9A-Fa-f]{64}"))
            throw new IllegalArgumentException("pair manifest hash is invalid");
        return value;
    }

    private static boolean sameConfig(YkaConfigBundle left, YkaConfigBundle right) {
        return left.configVersion() == right.configVersion()
                && left.configId().equals(right.configId())
                && left.signedPayloadSha256().equals(right.signedPayloadSha256());
    }

    private static boolean sameDictionary(YkaC1Dictionary left,
                                          YkaC1Dictionary right) {
        return left.dictionaryVersion() == right.dictionaryVersion()
                && left.dictionaryId().equals(right.dictionaryId())
                && left.payloadSha().equals(right.payloadSha());
    }

    private static boolean samePair(Snapshot left, YkaConfigBundle config,
                                    YkaC1Dictionary dictionary) {
        return left != null && sameConfig(left.config, config)
                && sameDictionary(left.dictionary, dictionary);
    }

    public static final class Snapshot {
        private final YkaConfigBundle config;
        private final YkaC1Dictionary dictionary;
        private final YkaCompactCodec.Catalog catalog;

        private Snapshot(YkaConfigBundle config, YkaC1Dictionary dictionary) {
            this.config = config;
            this.dictionary = dictionary;
            this.catalog = config.compactCatalog();
        }

        public YkaConfigBundle config() { return config; }
        public YkaC1Dictionary dictionary() { return dictionary; }
        /** Catalog captured with this verified pair; never reload live state mid-session. */
        public YkaCompactCodec.Catalog catalog() { return catalog; }
    }

    private static final class Manifest {
        final long generation;
        final String configId;
        final long configVersion;
        final String configPayloadSha;
        final int catalogId;
        final String catalogContentSha;
        final String dictionaryId;
        final long dictionaryVersion;
        final String dictionaryPayloadSha;

        Manifest(long generation, YkaConfigBundle config, YkaC1Dictionary dictionary) {
            this(generation, config.configId(), config.configVersion(),
                    config.signedPayloadSha256(), config.compactCatalog().catalogIdValue(),
                    config.compactCatalog().contentSha256(), dictionary.dictionaryId(),
                    dictionary.dictionaryVersion(), dictionary.payloadSha());
        }

        Manifest(long generation, String configId, long configVersion,
                 String configPayloadSha, int catalogId, String catalogContentSha,
                 String dictionaryId,
                 long dictionaryVersion, String dictionaryPayloadSha) {
            if(generation < 1 || configVersion < 1 || dictionaryVersion < 1)
                throw new IllegalArgumentException("pair manifest version is invalid");
            this.generation = generation;
            this.configId = configId;
            this.configVersion = configVersion;
            this.configPayloadSha = configPayloadSha;
            if(catalogId < 1 || catalogId > 0xFFFF)
                throw new IllegalArgumentException("pair manifest catalog id is invalid");
            this.catalogId = catalogId;
            this.catalogContentSha = catalogContentSha;
            this.dictionaryId = dictionaryId;
            this.dictionaryVersion = dictionaryVersion;
            this.dictionaryPayloadSha = dictionaryPayloadSha;
        }

        String toJson() {
            JsonObject root = new JsonObject();
            root.addProperty("schema_version", SCHEMA_VERSION);
            root.addProperty("generation", generation);
            root.addProperty("config_id", configId);
            root.addProperty("config_version", configVersion);
            root.addProperty("config_payload_sha256", configPayloadSha);
            root.addProperty("catalog_id", catalogId);
            root.addProperty("catalog_content_sha256", catalogContentSha);
            root.addProperty("dictionary_id", dictionaryId);
            root.addProperty("dictionary_version", dictionaryVersion);
            root.addProperty("dictionary_payload_sha256", dictionaryPayloadSha);
            return root.toString();
        }

        @Override public boolean equals(Object value) {
            if(!(value instanceof Manifest)) return false;
            Manifest other = (Manifest)value;
            return generation == other.generation
                    && configVersion == other.configVersion
                    && dictionaryVersion == other.dictionaryVersion
                    && configId.equals(other.configId)
                    && configPayloadSha.equals(other.configPayloadSha)
                    && catalogId == other.catalogId
                    && catalogContentSha.equals(other.catalogContentSha)
                    && dictionaryId.equals(other.dictionaryId)
                    && dictionaryPayloadSha.equals(other.dictionaryPayloadSha);
        }

        @Override public int hashCode() {
            return (int)(generation ^ (generation >>> 32));
        }
    }
}
