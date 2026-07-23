/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.capture;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.model.Prefs;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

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

    // Keep the package fixed so the VPN never expands beyond Life Makeover traffic.
    public static final List<String> KNOWN_PACKAGES = Collections.singletonList(OFFICIAL_PACKAGE);

    private YkaTargetApps() {}

    public static String findInstalledKnownPackage(Context context) {
        PackageManager pm = context.getPackageManager();
        for(String packageName : KNOWN_PACKAGES) {
            try {
                pm.getPackageInfo(packageName, 0);
                return packageName;
            } catch(PackageManager.NameNotFoundException ignored) {
                // Try the next supported channel package.
            }
        }
        return null;
    }

    public static boolean autoSelectKnownTargetIfUnset(Context context, SharedPreferences prefs) {
        if(!Prefs.getAppFilter(prefs).isEmpty())
            return false;

        String packageName = findInstalledKnownPackage(context);
        if(packageName == null)
            return false;

        Set<String> filter = new LinkedHashSet<>();
        filter.add(packageName);
        prefs.edit().putStringSet(Prefs.PREF_APP_FILTER, filter).apply();
        Log.i(TAG, "Auto-selected installed target package: " + packageName);
        return true;
    }

    /** Require one known YSLZM package so unrelated app traffic cannot pass the YKA gate. */
    public static String validateTargetSelection(Set<String> packageNames) {
        if(packageNames == null || packageNames.size() != 1)
            return "select exactly one supported YSLZM application";
        String packageName = packageNames.iterator().next();
        if(!KNOWN_PACKAGES.contains(packageName))
            return packageName + ": package is not a supported YSLZM target";
        return null;
    }

    /** Package installation is operationally required; version and signer are not blockers. */
    public static String validateInstalledTargets(Context context, Set<String> packageNames) {
        String selectionError = validateTargetSelection(packageNames);
        if(selectionError != null)
            return selectionError;

        for(String packageName : packageNames) {
            try {
                context.getPackageManager().getPackageInfo(packageName, 0);
            } catch(PackageManager.NameNotFoundException error) {
                return packageName + ": application is not installed";
            }
        }
        return null;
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
            }
            try {
                currentSigner = signerIdentity(manager, packageName);
            } catch(PackageManager.NameNotFoundException | IllegalStateException error) {
                Log.w(TAG, packageName + ": could not read signing information: "
                        + error.getMessage());
            }
            long versionCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? info.getLongVersionCode() : info.versionCode;
            String warning = compatibilityWarning(currentSigner, versionCode);
            if(warning != null)
                return packageName + ": " + warning;
        }
        return null;
    }

    static String compatibilityWarning(String signerIdentity, long versionCode) {
        ArrayList<String> warnings = new ArrayList<>();
        if(signerIdentity == null || signerIdentity.isEmpty())
            warnings.add("signing certificate is unavailable");
        else if(!TESTED_SIGNER_SHA256.equalsIgnoreCase(signerIdentity))
            warnings.add("signing certificate differs from the tested channel");

        if(!KNOWN_COMPATIBLE_VERSION_CODES.contains(versionCode))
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
