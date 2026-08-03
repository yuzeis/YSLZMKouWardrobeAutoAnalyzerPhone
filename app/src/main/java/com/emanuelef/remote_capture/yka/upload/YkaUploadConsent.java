package com.emanuelef.remote_capture.yka.upload;

import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.Prefs;

/** Session-only consent binding for the exact disclosed collector routes and schema. */
public final class YkaUploadConsent {
    public static final int DISCLOSURE_VERSION = 4;

    private YkaUploadConsent() { }

    public static void bind(CaptureSettings settings, long acceptedAtEpochMillis,
                            String consentedPrimaryHost, int consentedPrimaryPort,
                            String consentedFallbackHost, int consentedFallbackPort,
                            int disclosureVersion) {
        clear(settings);
        boolean accepted = isStoredRouteGrantValid(
                settings.dump_mode, acceptedAtEpochMillis,
                consentedPrimaryHost, consentedPrimaryPort,
                consentedFallbackHost, consentedFallbackPort, disclosureVersion,
                settings.collector_address, settings.collector_port);
        if(!accepted) return;
        settings.yka_upload_consented = true;
        settings.yka_upload_consented_at = acceptedAtEpochMillis;
        settings.yka_upload_consented_host = consentedPrimaryHost;
        settings.yka_upload_consented_port = consentedPrimaryPort;
        settings.yka_upload_consented_fallback_host = consentedFallbackHost;
        settings.yka_upload_consented_fallback_port = consentedFallbackPort;
        settings.yka_upload_disclosure_version = disclosureVersion;
    }

    public static boolean isValid(CaptureSettings settings) {
        if(settings == null || !settings.yka_upload_consented) return false;
        return isStoredRouteGrantValid(
                settings.dump_mode, settings.yka_upload_consented_at,
                settings.yka_upload_consented_host, settings.yka_upload_consented_port,
                settings.yka_upload_consented_fallback_host,
                settings.yka_upload_consented_fallback_port,
                settings.yka_upload_disclosure_version,
                settings.collector_address, settings.collector_port);
    }

    public static boolean isGrantValid(Prefs.DumpMode dumpMode, long acceptedAtEpochMillis,
                                       String consentedPrimaryHost, int consentedPrimaryPort,
                                       String consentedFallbackHost, int consentedFallbackPort,
                                       int disclosureVersion,
                                       String actualPrimaryHost, int actualPrimaryPort,
                                       String actualFallbackHost, int actualFallbackPort) {
        boolean noFallback = emptyHost(actualFallbackHost) && actualFallbackPort == 0
                && emptyHost(consentedFallbackHost) && consentedFallbackPort == 0;
        boolean matchingFallback = !emptyHost(actualFallbackHost)
                && !emptyHost(consentedFallbackHost)
                && validPort(consentedFallbackPort) && validPort(actualFallbackPort)
                && consentedFallbackPort == actualFallbackPort
                && sameHost(consentedFallbackHost, actualFallbackHost);
        return dumpMode == Prefs.DumpMode.TCP_EXPORTER
                && acceptedAtEpochMillis > 0L
                && disclosureVersion == DISCLOSURE_VERSION
                && validPort(consentedPrimaryPort)
                && consentedPrimaryPort == actualPrimaryPort
                && sameHost(consentedPrimaryHost, actualPrimaryHost)
                && (noFallback || matchingFallback);
    }

    /** Validates the immutable fallback snapshot stored in CaptureSettings for this session. */
    private static boolean isStoredRouteGrantValid(
            Prefs.DumpMode dumpMode, long acceptedAtEpochMillis,
            String consentedPrimaryHost, int consentedPrimaryPort,
            String selectedFallbackHost, int selectedFallbackPort,
            int disclosureVersion, String actualPrimaryHost, int actualPrimaryPort) {
        return dumpMode == Prefs.DumpMode.TCP_EXPORTER
                && acceptedAtEpochMillis > 0L
                && disclosureVersion == DISCLOSURE_VERSION
                && validPort(consentedPrimaryPort)
                && consentedPrimaryPort == actualPrimaryPort
                && sameHost(consentedPrimaryHost, actualPrimaryHost)
                && isAllowedEndpointPair(actualPrimaryHost, actualPrimaryPort,
                selectedFallbackHost, selectedFallbackPort);
    }

    /** Returns only a fallback explicitly represented by a built-in route selection. */
    public static String fallbackHostForRoute(String route, String primaryHost, int primaryPort) {
        if(primaryPort != Prefs.YKA_REMOTE_COLLECTOR_PORT)
            return "";
        if(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_PRIMARY.equals(route)
                && Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST.equalsIgnoreCase(primaryHost))
            return Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST;
        if(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_BACKUP.equals(route)
                && Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST.equalsIgnoreCase(primaryHost))
            return Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST;
        return "";
    }

    private static boolean isAllowedEndpointPair(String primaryHost, int primaryPort,
                                                 String fallbackHost, int fallbackPort) {
        if(emptyHost(fallbackHost) && fallbackPort == 0)
            return true;
        if(primaryPort != Prefs.YKA_REMOTE_COLLECTOR_PORT
                || fallbackPort != Prefs.YKA_REMOTE_COLLECTOR_PORT)
            return false;
        return (Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST.equalsIgnoreCase(primaryHost)
                && Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST.equalsIgnoreCase(fallbackHost))
                || (Prefs.YKA_REMOTE_COLLECTOR_BACKUP_HOST.equalsIgnoreCase(primaryHost)
                && Prefs.YKA_REMOTE_COLLECTOR_PRIMARY_HOST.equalsIgnoreCase(fallbackHost));
    }

    private static void clear(CaptureSettings settings) {
        settings.yka_upload_consented = false;
        settings.yka_upload_consented_at = 0L;
        settings.yka_upload_consented_host = "";
        settings.yka_upload_consented_port = 0;
        settings.yka_upload_consented_fallback_host = "";
        settings.yka_upload_consented_fallback_port = 0;
        settings.yka_upload_disclosure_version = 0;
    }

    private static boolean sameHost(String left, String right) {
        return left != null && right != null && !left.trim().isEmpty()
                && left.equalsIgnoreCase(right);
    }

    private static boolean emptyHost(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static boolean validPort(int port) { return port > 0 && port <= 65535; }
}
