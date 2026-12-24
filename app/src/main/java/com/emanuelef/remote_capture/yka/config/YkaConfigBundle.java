/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.config;

import com.emanuelef.remote_capture.yka.export.YkaCompactCodec;
import com.emanuelef.remote_capture.yka.profile.YkaCompatibilityProfile;

/** Immutable, fully verified configuration used by one capture/analysis run. */
public final class YkaConfigBundle {
    private final int schemaVersion;
    private final long configVersion;
    private final String configId;
    private final long issuedAtMillis;
    private final long expiresAtMillis;
    private final int minShellVersion;
    private final String targetPackage;
    private final long minimumGameVersion;
    private final long maximumGameVersion;
    private final String compatibilityProfilesJson;
    private final String compactCatalogJson;
    private final String compactRegistryJson;
    private final String poolCatalogJson;
    private final String timehallCatalogJson;
    private final String compatibilityProfilesSha256;
    private final String compactCatalogSha256;
    private final String compactRegistrySha256;
    private final String poolCatalogSha256;
    private final String timehallCatalogSha256;
    private final String signedPayloadSha256;
    private final YkaCompatibilityProfile compatibilityProfile;
    // Parsed once during verification; immutable, so every caller can share it.
    private final YkaCompactCodec.Catalog compactCatalog;

    YkaConfigBundle(int schemaVersion, long configVersion, String configId,
                    long issuedAtMillis, long expiresAtMillis, int minShellVersion,
                    String targetPackage, long minimumGameVersion,
                    long maximumGameVersion, String compatibilityProfilesJson,
                    String compactCatalogJson, String compactRegistryJson,
                    String poolCatalogJson, String timehallCatalogJson,
                    String compatibilityProfilesSha256,
                    String compactCatalogSha256, String compactRegistrySha256,
                    String poolCatalogSha256, String timehallCatalogSha256,
                    String signedPayloadSha256,
                    YkaCompatibilityProfile compatibilityProfile,
                    YkaCompactCodec.Catalog compactCatalog) {
        this.schemaVersion = schemaVersion;
        this.configVersion = configVersion;
        this.configId = configId;
        this.issuedAtMillis = issuedAtMillis;
        this.expiresAtMillis = expiresAtMillis;
        this.minShellVersion = minShellVersion;
        this.targetPackage = targetPackage;
        this.minimumGameVersion = minimumGameVersion;
        this.maximumGameVersion = maximumGameVersion;
        this.compatibilityProfilesJson = compatibilityProfilesJson;
        this.compactCatalogJson = compactCatalogJson;
        this.compactRegistryJson = compactRegistryJson;
        this.poolCatalogJson = poolCatalogJson;
        this.timehallCatalogJson = timehallCatalogJson;
        this.compatibilityProfilesSha256 = compatibilityProfilesSha256;
        this.compactCatalogSha256 = compactCatalogSha256;
        this.compactRegistrySha256 = compactRegistrySha256;
        this.poolCatalogSha256 = poolCatalogSha256;
        this.timehallCatalogSha256 = timehallCatalogSha256;
        this.signedPayloadSha256 = signedPayloadSha256;
        this.compatibilityProfile = compatibilityProfile;
        this.compactCatalog = compactCatalog;
    }

    /**
     * A new instance sharing every (immutable) field. The verifier caches one instance
     * and hands out copies, so nothing a caller does to its instance can reach the cache.
     */
    YkaConfigBundle shallowCopy() {
        return new YkaConfigBundle(schemaVersion, configVersion, configId,
                issuedAtMillis, expiresAtMillis, minShellVersion, targetPackage,
                minimumGameVersion, maximumGameVersion, compatibilityProfilesJson,
                compactCatalogJson, compactRegistryJson, poolCatalogJson,
                timehallCatalogJson, compatibilityProfilesSha256,
                compactCatalogSha256, compactRegistrySha256, poolCatalogSha256,
                timehallCatalogSha256, signedPayloadSha256, compatibilityProfile,
                compactCatalog);
    }

    public int schemaVersion() { return schemaVersion; }
    public long configVersion() { return configVersion; }
    public String configId() { return configId; }
    public long issuedAtMillis() { return issuedAtMillis; }
    public long expiresAtMillis() { return expiresAtMillis; }
    public int minShellVersion() { return minShellVersion; }
    public String targetPackage() { return targetPackage; }
    public long minimumGameVersion() { return minimumGameVersion; }
    public long maximumGameVersion() { return maximumGameVersion; }
    public String compatibilityProfilesJson() { return compatibilityProfilesJson; }
    public String compactCatalogJson() { return compactCatalogJson; }
    public String compactRegistryJson() { return compactRegistryJson; }
    public String poolCatalogJson() { return poolCatalogJson; }
    /** Null when the signed config does not carry the optional timehall_catalog section. */
    public String timehallCatalogJson() { return timehallCatalogJson; }
    public String compatibilityProfilesSha256() { return compatibilityProfilesSha256; }
    public String compactCatalogSha256() { return compactCatalogSha256; }
    public String compactRegistrySha256() { return compactRegistrySha256; }
    public String poolCatalogSha256() { return poolCatalogSha256; }
    public String timehallCatalogSha256() { return timehallCatalogSha256; }
    public String signedPayloadSha256() { return signedPayloadSha256; }
    public YkaCompatibilityProfile compatibilityProfile() { return compatibilityProfile; }
    public YkaCompactCodec.Catalog compactCatalog() { return compactCatalog; }
}
