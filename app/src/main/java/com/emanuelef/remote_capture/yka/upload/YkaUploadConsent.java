package com.emanuelef.remote_capture.yka.upload;

import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.Prefs;

/** Session-only consent binding for the exact disclosed collector and schema. */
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
        return emptyHost(actualFallbackHost) && actualFallbackPort == 0
                && isStoredRouteGrantValid(dumpMode, acceptedAtEpochMillis,
                consentedPrimaryHost, consentedPrimaryPort,
                consentedFallbackHost, consentedFallbackPort, disclosureVersion,
                actualPrimaryHost, actualPrimaryPort);
    }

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
                && YkaCollectorEndpoint.isValidHostname(actualPrimaryHost)
                && !YkaCollectorEndpoint.isRetiredHostname(actualPrimaryHost)
                && sameHost(consentedPrimaryHost, actualPrimaryHost)
                && emptyHost(selectedFallbackHost) && selectedFallbackPort == 0;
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
