/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Target-app discovery and compatibility reporting for per-app VPN capture. */
public final class YkaTargetApps {
    private static final String TAG = "YkaTargetApps";
    public static final String OFFICIAL_PACKAGE = "com.zulong.yslzm";
    public static final String TESTED_SIGNER_SHA256 =
            "20028d50fdc8f22f0d15dee98246594873ee74913abe7ab5a36ab89c797b1397";
    public static final long GENERAL_DEVICE_VERSION_CODE = 1049L;
    public static final long MUMU_COMPAT_VERSION_CODE = 1072L;
    public static final List<Long> KNOWN_COMPATIBLE_VERSION_CODES =
            Collections.unmodifiableList(Arrays.asList(
                    GENERAL_DEVICE_VERSION_CODE, MUMU_COMPAT_VERSION_CODE));

    // The official package remains the preferred auto-selection; target validation below
    // also accepts future visible channels that retain the game package or label identity.
    public static final List<String> KNOWN_PACKAGES = Collections.singletonList(OFFICIAL_PACKAGE);

    private static final String CHANNEL_SUFFIX =
            "(?:channel|beta|global|sea|cn|android|huawei|honor|oppo|vivo|"
                    + "xiaomi|bilibili|taptap|googleplay|gp)";
    private static final Pattern TARGET_PACKAGE_PATTERN = Pattern.compile(
            "(?:^|\\.)(?:yslzm|lifemakeover)(?:\\." + CHANNEL_SUFFIX + ")?$"
                    + "|(?:^|\\.)life\\.makeover(?:\\." + CHANNEL_SUFFIX + ")?$");

    private YkaTargetApps() {}

    /** A capture has exactly one target, and the VPN admits only that application's UID. */
    public static boolean isSeaTarget(Set<String> packageNames) {
        return packageNames != null && packageNames.size() == 1
                && packageNames.contains(PcapNgReader.SEA_PACKAGE_NAME);
    }

    /** Only the official channel has a documented shared version-code range. */
    public static boolean usesConfigurationVersionCodes(String packageName) {
        return OFFICIAL_PACKAGE.equals(packageName);
    }

    public static String findInstalledKnownPackage(Context context) {
        PackageManager pm = context.getPackageManager();
        for(String packageName : KNOWN_PACKAGES) {
            try {
                pm.getPackageInfo(packageName, 0);
                return packageName;
            } catch(PackageManager.NameNotFoundException ignored) {
                // Try the next supported channel package.
            } catch(RuntimeException error) {
                Log.w(TAG, packageName + ": package lookup failed: " + error.getMessage());
            }
        }

        final List<ApplicationInfo> installed;
        try {
            installed = pm.getInstalledApplications(0);
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not enumerate visible channel applications: "
                    + error.getMessage());
            return null;
        }
        String discovered = null;
        for(ApplicationInfo application : installed) {
            if(!isAutoDiscoverableTarget(pm, application.packageName, application))
                continue;
            if(discovered != null && !discovered.equals(application.packageName)) {
                Log.w(TAG, "Multiple unrecognized YSLZM channels are installed; "
                        + "leaving target selection to the user");
                return null;
            }
            discovered = application.packageName;
        }
        if(discovered != null)
            Log.i(TAG, "Discovered compatible YSLZM channel package: " + discovered);
        return discovered;
    }

    public static boolean autoSelectKnownTargetIfUnset(Context context, SharedPreferences prefs) {
        Set<String> existing = Prefs.getAppFilter(prefs);
        String source = Prefs.getYkaTargetSource(prefs);
        if(!existing.isEmpty()) {
            if(Prefs.YKA_TARGET_SOURCE_CUSTOM.equals(source))
                return false;
            boolean strict = false;
            if(existing.size() == 1) {
                String packageName = existing.iterator().next();
                try {
                    PackageInfo info = context.getPackageManager().getPackageInfo(packageName, 0);
                    strict = isAutoDiscoverableTarget(context.getPackageManager(), packageName,
                            info.applicationInfo);
                } catch(PackageManager.NameNotFoundException | RuntimeException ignored) {
                    strict = false;
                }
            }
            if(strict)
                return false;
            prefs.edit().remove(Prefs.PREF_APP_FILTER)
                    .remove(Prefs.PREF_YKA_CUSTOM_TARGET_CONFIRMED)
                    .putString(Prefs.PREF_YKA_TARGET_SOURCE, Prefs.YKA_TARGET_SOURCE_AUTO)
                    .apply();
        }

        String packageName = findInstalledKnownPackage(context);
        if(packageName == null)
            return false;

        Set<String> filter = new LinkedHashSet<>();
        filter.add(packageName);
        prefs.edit().putStringSet(Prefs.PREF_APP_FILTER, filter)
                .remove(Prefs.PREF_YKA_CUSTOM_TARGET_CONFIRMED)
                .putString(Prefs.PREF_YKA_TARGET_SOURCE, Prefs.YKA_TARGET_SOURCE_AUTO)
                .apply();
        Log.i(TAG, "Auto-selected installed target package: " + packageName);
        return true;
    }

    /** Pure package-name gate used where an installed application label is unavailable. */
    public static String validateTargetSelection(Set<String> packageNames) {
        String shapeError = validateSelectionShape(packageNames);
        if(shapeError != null)
            return shapeError;
        String packageName = packageNames.iterator().next();
        if(!isLikelyPackageName(packageName))
            return packageName + ": package name does not match Life Makeover";
        return null;
    }

    private static String validateSelectionShape(Set<String> packageNames) {
        if(packageNames == null || packageNames.size() != 1)
            return "select exactly one YSLZM application";
        String packageName = packageNames.iterator().next();
        if(packageName == null || packageName.trim().isEmpty())
            return "selected YSLZM package is empty";
        return null;
    }

    /** Package installation is operationally required; version and signer are not blockers. */
    public static String validateInstalledTargets(Context context, Set<String> packageNames) {
        return validateInstalledTargets(context, packageNames, false);
    }

    /** Explicitly selected packages may use any visible channel; protocol matching remains fail-closed. */
    public static String validateInstalledTargets(Context context, Set<String> packageNames,
                                                  boolean allowCustomPackage) {
        String selectionError = validateSelectionShape(packageNames);
        if(selectionError != null)
            return selectionError;

        for(String packageName : packageNames) {
            final PackageInfo info;
            try {
                info = context.getPackageManager().getPackageInfo(packageName, 0);
            } catch(PackageManager.NameNotFoundException error) {
                return packageName + ": application is not installed";
            } catch(RuntimeException error) {
                return packageName + ": package information is unavailable";
            }
            if(!allowCustomPackage && !isLikelyTarget(context.getPackageManager(), packageName,
                    info.applicationInfo))
                return packageName + ": application identity does not match Life Makeover";
        }
        return null;
    }

    /** Prevents a legacy/stale custom filter from silently targeting an unrelated app. */
    public static String validateCustomTargetConfirmation(String source,
                                                          String confirmedPackage,
                                                          Set<String> packageNames) {
        if(!Prefs.YKA_TARGET_SOURCE_CUSTOM.equals(source))
            return null;
        String shapeError = validateSelectionShape(packageNames);
        if(shapeError != null)
            return shapeError;
        String selected = packageNames.iterator().next();
        if(!selected.equals(confirmedPackage))
            return selected + ": custom target must be selected again in this version";
        return null;
    }

    /** Android VPN allowlists are UID-based, so shared UIDs cannot be isolated by package. */
    public static boolean hasOtherPackagesForUid(String selectedPackage,
                                                 String[] packagesForUid) {
        if(selectedPackage == null || packagesForUid == null)
            return false;
        for(String packageName : packagesForUid) {
            if(packageName != null && !selectedPackage.equals(packageName))
                return true;
        }
        return false;
    }

    static boolean isLikelyPackageName(String packageName) {
        if(packageName == null)
            return false;
        String normalized = packageName.trim().toLowerCase(Locale.ROOT);
        return TARGET_PACKAGE_PATTERN.matcher(normalized).find();
    }

    static boolean isLikelyLabel(CharSequence label) {
        if(label == null)
            return false;
        String normalized = label.toString().trim().toLowerCase(Locale.ROOT)
                .replaceAll("\\s+", " ");
        return normalized.equals("以闪亮之名")
                || normalized.equals("life makeover");
    }

    private static boolean isLikelyTarget(PackageManager manager, String packageName,
                                          ApplicationInfo application) {
        if(isLikelyPackageName(packageName))
            return true;
        if(application == null)
            return false;
        try {
            return isLikelyLabel(manager.getApplicationLabel(application));
        } catch(RuntimeException error) {
            Log.w(TAG, packageName + ": could not read application label: "
                    + error.getMessage());
            return false;
        }
    }

    private static boolean isAutoDiscoverableTarget(PackageManager manager,
                                                     String packageName,
                                                     ApplicationInfo application) {
        if(OFFICIAL_PACKAGE.equals(packageName))
            return true;
        if(!isLikelyTarget(manager, packageName, application))
            return false;
        try {
            return manager.getLaunchIntentForPackage(packageName) != null;
        } catch(RuntimeException error) {
            Log.w(TAG, packageName + ": could not verify launcher activity: "
                    + error.getMessage());
            return false;
        }
    }

    /** Report unrecognized future channels or versions without preventing capture. */
    public static String inspectCompatibility(Context context, Set<String> packageNames) {
        for(String packageName : packageNames) {
            final PackageManager manager = context.getPackageManager();
            final PackageInfo info;
            String currentSigner = null;
            try {
                info = manager.getPackageInfo(packageName, 0);
            } catch(PackageManager.NameNotFoundException error) {
                return packageName + ": package information is unavailable";
            } catch(RuntimeException error) {
                return packageName + ": package inspection failed";
            }
            try {
                currentSigner = signerIdentity(manager, packageName);
            } catch(PackageManager.NameNotFoundException | RuntimeException error) {
                Log.w(TAG, packageName + ": could not read signing information: "
                        + error.getMessage());
            }
            long versionCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? info.getLongVersionCode() : info.versionCode;
            String warning = compatibilityWarning(currentSigner, versionCode,
                    usesConfigurationVersionCodes(packageName));
            if(warning != null)
                return packageName + ": " + warning;
        }
        return null;
    }

    static String compatibilityWarning(String signerIdentity, long versionCode) {
        return compatibilityWarning(signerIdentity, versionCode, true);
    }

    private static String compatibilityWarning(String signerIdentity, long versionCode,
                                               boolean comparableVersion) {
        ArrayList<String> warnings = new ArrayList<>();
        if(signerIdentity == null || signerIdentity.isEmpty())
            warnings.add("signing certificate is unavailable");
        else if(!TESTED_SIGNER_SHA256.equalsIgnoreCase(signerIdentity))
            warnings.add("signing certificate differs from the tested channel");

        if(!comparableVersion)
            warnings.add("channel versionCode " + versionCode
                    + " cannot be compared with the configuration range");
        else if(!KNOWN_COMPATIBLE_VERSION_CODES.contains(versionCode))
            warnings.add("versionCode " + versionCode + " is outside known-compatible "
                    + KNOWN_COMPATIBLE_VERSION_CODES);
        return warnings.isEmpty() ? null : String.join("; ", warnings);
    }

    @SuppressWarnings("deprecation")
    static String signerIdentity(PackageManager pm, String packageName)
            throws PackageManager.NameNotFoundException {
        final PackageInfo info;
        final Signature[] signatures;
        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES);
            if(info.signingInfo == null)
                throw new IllegalStateException("missing signing information");
            signatures = info.signingInfo.getApkContentsSigners();
        } else {
            info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES);
            signatures = info.signatures;
        }

        if(signatures == null || signatures.length == 0)
            throw new IllegalStateException("missing signing certificate");

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            ArrayList<String> identities = new ArrayList<>(signatures.length);
            for(Signature signature : signatures)
                identities.add(toHex(digest.digest(signature.toByteArray())));
            Collections.sort(identities);
            return String.join(",", identities);
        } catch(NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder result = new StringBuilder(data.length * 2);
        for(byte value : data)
            result.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        return result.toString();
    }
}
