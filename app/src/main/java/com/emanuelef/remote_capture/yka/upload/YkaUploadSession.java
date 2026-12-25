package com.emanuelef.remote_capture.yka.upload;

import android.app.ActivityManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.PowerManager;
import android.os.StatFs;
import android.provider.Settings;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;

import androidx.core.content.ContextCompat;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;

import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.diagnostics.YkaSessionLog;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.stream.JsonWriter;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;

/** Creates the complete, unredacted, app-private source tree for one upload. */
public final class YkaUploadSession {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Gson NDJSON = new Gson();
    private static final String ROOT = "yka-upload-sessions";
    private static final String PACKAGING_REQUEST_FILE = "packaging-request.json";

    private final String sessionId;
    private final File directory;
    private final File pcap;
    private final byte[] pcapHeader;
    private final YkaConfigDictionaryPairStore.Snapshot configPair;

    private YkaUploadSession(String sessionId, File directory, byte[] pcapHeader,
                             YkaConfigDictionaryPairStore.Snapshot configPair) {
        this.sessionId = sessionId;
        this.directory = directory;
        this.pcap = new File(directory, "capture.pcapng");
        this.pcapHeader = YkaPrivatePcapDumper.normalizePcapNgHeader(pcapHeader);
        this.configPair = configPair;
    }

    public static YkaUploadSession create(Context context, String sessionId) throws IOException {
        return create(context, sessionId, YkaPrivatePcapDumper.snapshotPcapNgHeader());
    }

    public static YkaUploadSession create(Context context, String sessionId,
                                          byte[] pcapHeader) throws IOException {
        final YkaConfigDictionaryPairStore.Snapshot snapshot;
        try {
            snapshot = YkaConfigDictionaryPairStore.open(context).snapshot();
        } catch(RuntimeException error) {
            throw new IOException("verified YKA configuration/dictionary pair is unavailable",
                    error);
        }
        return create(context, sessionId, pcapHeader, snapshot);
    }

    public static YkaUploadSession create(Context context, String sessionId,
                                          byte[] pcapHeader,
                                          YkaConfigDictionaryPairStore.Snapshot configPair)
            throws IOException {
        if(configPair == null)
            throw new IOException("verified YKA configuration/dictionary pair is unavailable");
        String safeId = sessionId == null ? "" : sessionId.replaceAll("[^A-Za-z0-9_-]", "_");
        if(safeId.isEmpty()) throw new IOException("upload session id is empty");
        File root = new File(context.getNoBackupFilesDir(), ROOT).getCanonicalFile();
        if(!root.isDirectory() && !root.mkdirs())
            throw new IOException("could not create upload session root");
        File directory = new File(root, safeId).getCanonicalFile();
        if(!isInside(root, directory) || (!directory.isDirectory() && !directory.mkdirs()))
            throw new IOException("could not create private upload session");
        return new YkaUploadSession(sessionId, directory, pcapHeader, configPair);
    }

    public File directory() { return directory; }
    public File pcapFile() { return pcap; }

    /** What {@link YkaUploadService#enqueue} was asked to package, kept until it is queued. */
    static final class PackagingRequest {
        String host;
        int port;
        String diagnosticSessionId;
        String analysisStatus;
        String failureReason;
        int disclosureVersion;
    }

    static void writePackagingRequest(File session, PackagingRequest request) throws IOException {
        request.disclosureVersion = YkaUploadConsent.DISCLOSURE_VERSION;
        try(OutputStreamWriter output = new OutputStreamWriter(new FileOutputStream(
                new File(session, PACKAGING_REQUEST_FILE)), StandardCharsets.UTF_8)) {
            GSON.toJson(request, output);
        }
    }

    /**
     * The request of a session whose files are complete but whose bundle was never queued,
     * for example because storage ran out. Null when there is nothing to package again.
     */
    @Nullable
    static PackagingRequest packagingRequest(File session) {
        File file = new File(session, PACKAGING_REQUEST_FILE);
        if(!file.isFile() || new File(session, YkaPendingUploadState.FILE_NAME).isFile()) return null;
        try(InputStreamReader input = new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8)) {
            PackagingRequest request = GSON.fromJson(input, PackagingRequest.class);
            return request != null
                    && request.disclosureVersion == YkaUploadConsent.DISCLOSURE_VERSION
                    ? request : null;
        } catch(IOException | RuntimeException error) {
            Log.w("YkaUploadSession", "Could not read the packaging request: " + error);
            return null;
        }
    }

    /** Removes an unfinished session only when no durable retry state exists. */
    public static void deleteIfNotPending(File session) {
        if(session == null || new File(session, YkaPendingUploadState.FILE_NAME).isFile()) return;
        try {
            File root = session.getParentFile() == null ? null : session.getParentFile().getCanonicalFile();
            File target = session.getCanonicalFile();
            if(root == null || !ROOT.equals(root.getName())
                    || !isInside(root, target) || !target.isDirectory()) return;
            deleteTree(target);
        } catch(IOException | RuntimeException error) {
            Log.w("YkaUploadSession", "Could not clean unfinished upload session: " + error);
        }
    }

    private static void deleteTree(File value) {
        File[] children = value.listFiles();
        if(children != null) for(File child : children) deleteTree(child);
        if(value.exists() && !value.delete())
            Log.w("YkaUploadSession", "Could not delete unfinished upload artifact: " + value.getName());
    }

    public void complete(Context context, CaptureSettings settings,
                         YkaAutoCaptureProcessor.Result result,
                         String diagnosticJson) throws IOException {
        if(result == null)
            throw new IllegalArgumentException("successful upload requires an analysis result");
        validateResultSnapshot(result);
        validateUploadInputs(settings);
        JsonObject capture = result.report.has("capture")
                && result.report.get("capture").isJsonObject()
                ? result.report.getAsJsonObject("capture") : new JsonObject();
        writeCommonArtifacts(context, settings, capture,
                GSON.toJson(YkaAccountFacts.withoutRecharge(result.report)),
                diagnosticJson, true);
        writeText("canonical.json", result.canonicalJson);
        writeText("import-code.json", result.c2Base64);
    }

    public void completeFailure(Context context, CaptureSettings settings, String failureReason,
                                String diagnosticJson) throws IOException {
        String safeReason = failureReason == null ? "automatic analysis failed"
                : failureReason.trim();
        if(safeReason.isEmpty()) safeReason = "automatic analysis failed";
        long bytesBeforeSeal = pcap.isFile() ? pcap.length() : 0L;
        boolean forcedSeal = safeReason.contains("PCAP_SEAL_FAILED");
        boolean capturedDataPresent = bytesBeforeSeal > pcapHeader.length;
        ensureFailurePcapHeader();
        validateUploadInputs(settings);
        JsonObject report = new JsonObject();
        report.addProperty("analysis_status", YkaUploadManifest.ANALYSIS_STATUS_FAILED);
        report.addProperty("failure_reason", safeReason);
        report.addProperty("pcap_status", forcedSeal
                ? "truncated_prefix_forced_seal"
                : capturedDataPresent
                        ? "captured_data_present" : "header_only_no_packets");
        report.addProperty("pcap_complete", !forcedSeal);
        report.addProperty("pcap_bytes_before_seal", bytesBeforeSeal);
        report.addProperty("pcap_bytes_packaged", pcap.length());
        writeCommonArtifacts(context, settings, new JsonObject(), GSON.toJson(report),
                diagnosticJson, false);
    }

    private void ensureFailurePcapHeader() throws IOException {
        ensureFailurePcapHeader(pcap, pcapHeader);
    }

    static void ensureFailurePcapHeader(File pcap, byte[] pcapHeader) throws IOException {
        if(pcap.isFile() && pcap.length() > 0L) return;
        byte[] header = YkaPrivatePcapDumper.normalizePcapNgHeader(pcapHeader);
        try(FileOutputStream output = new FileOutputStream(pcap, false)) {
            output.write(header);
            output.flush();
            output.getFD().sync();
        }
    }

    private void validateUploadInputs(CaptureSettings settings) throws IOException {
        if(!YkaUploadConsent.isValid(settings))
            throw new IOException("upload consent does not match the collector endpoint/schema");
        if(!pcap.isFile() || pcap.length() == 0)
            throw new IOException("private upload PCAP is empty");
    }

    private void validateResultSnapshot(YkaAutoCaptureProcessor.Result result)
            throws IOException {
        YkaConfigBundle config = configPair.config();
        if(!config.configId().equals(result.configId)
                || config.configVersion() != result.configVersion
                || !config.signedPayloadSha256().equals(result.configPayloadSha256)
                || !configPair.dictionary().dictionaryId().equals(result.dictionaryId)
                || configPair.dictionary().dictionaryVersion() != result.dictionaryVersion
                || !configPair.dictionary().payloadSha().equals(
                result.dictionaryPayloadSha256)
                || configPair.catalog().catalogIdValue() != result.catalogId
                || !configPair.catalog().contentSha256().equals(
                result.catalogContentSha256))
            throw new IOException("analysis result does not match the upload session snapshot");
    }

    private void writeCommonArtifacts(Context context, CaptureSettings settings, JsonObject capture,
                                      String analysisReport, String diagnosticJson,
                                      boolean analysisSucceeded) throws IOException {
        writeJson("device.json", device(context));
        writeJson("app.json", app(context, settings));
        writeJson("game.json", game(context, settings.app_filter));
        writeJson("config/effective.json", config(context));
        writeJson("streams/index.json", capture.has("flows")
                ? capture.get("flows") : new JsonArray());
        writeFrames(capture);
        writeText("analysis-report.json", analysisReport);
        writeRuntimeLog(context);
        writeText("exceptions.log", diagnosticJson == null ? "" : diagnosticJson);
        writeJson("consent.json", consent(context, settings, analysisSucceeded));
    }

    void writeFrames(JsonObject capture) throws IOException {
        JsonArray frames = capture.has("frames") && capture.get("frames").isJsonArray()
                ? capture.getAsJsonArray("frames") : new JsonArray();
        writeAtomically("frames.ndjson", output -> {
            OutputStreamWriter text = new OutputStreamWriter(output, StandardCharsets.UTF_8);
            for(JsonElement frame : frames) {
                NDJSON.toJson(frame, text);
                text.write('\n');
            }
            text.flush();
        });
    }

    void writeRuntimeLog(Context context) throws IOException {
        writeAtomically("runtime.log",
                output -> YkaSessionLog.copyTo(context, sessionId, output));
    }

    private JsonObject device(Context context) {
        JsonObject value = new JsonObject();
        value.addProperty("manufacturer", Build.MANUFACTURER);
        value.addProperty("brand", Build.BRAND);
        value.addProperty("model", Build.MODEL);
        value.addProperty("device", Build.DEVICE);
        value.addProperty("product", Build.PRODUCT);
        value.addProperty("hardware", Build.HARDWARE);
        value.addProperty("board", Build.BOARD);
        value.addProperty("display", Build.DISPLAY);
        value.addProperty("fingerprint", Build.FINGERPRINT);
        value.addProperty("build_id", Build.ID);
        value.addProperty("build_incremental", Build.VERSION.INCREMENTAL);
        value.addProperty("security_patch", Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
                ? Build.VERSION.SECURITY_PATCH : "unavailable");
        value.addProperty("sdk_int", Build.VERSION.SDK_INT);
        value.addProperty("release", Build.VERSION.RELEASE);
        value.add("supported_abis", supportedAbisJson(Build.SUPPORTED_ABIS));
        value.addProperty("page_size_bytes", safePageSizeBytes());
        value.addProperty("android_id", safeAndroidId(context));
        value.addProperty("locale", Locale.getDefault().toLanguageTag());
        value.addProperty("time_zone", TimeZone.getDefault().getID());
        Runtime runtime = Runtime.getRuntime();
        value.addProperty("heap_max_bytes", runtime.maxMemory());
        value.addProperty("heap_total_bytes", runtime.totalMemory());
        value.addProperty("heap_free_bytes", runtime.freeMemory());
        value.addProperty("private_storage_available_bytes", safeAvailableStorageBytes(context));
        value.addProperty("background_restricted", safeBackgroundRestricted(context));
        value.addProperty("battery_optimization_ignored",
                safeBatteryOptimizationIgnored(context));
        value.addProperty("notifications_enabled",
                Utils.areNotificationsEnabledSafe(context));
        return value;
    }

    static long safePageSizeBytes() {
        try {
            long value = Os.sysconf(OsConstants._SC_PAGE_SIZE);
            return value > 0L ? value : 0L;
        } catch(RuntimeException | LinkageError error) {
            Log.w("YkaUploadSession", "Could not read page size: " + error);
            return 0L;
        }
    }

    static String safeAndroidId(Context context) {
        try {
            String value = Settings.Secure.getString(
                    context.getContentResolver(), Settings.Secure.ANDROID_ID);
            return value == null || value.trim().isEmpty() ? "unavailable" : value;
        } catch(RuntimeException | LinkageError error) {
            Log.w("YkaUploadSession", "Could not read Android ID: " + error);
            return "unavailable";
        }
    }

    static long safeAvailableStorageBytes(Context context) {
        try {
            return new StatFs(context.getFilesDir().getAbsolutePath()).getAvailableBytes();
        } catch(RuntimeException | LinkageError error) {
            Log.w("YkaUploadSession", "Could not read private storage: " + error);
            return -1L;
        }
    }

    static boolean safeBackgroundRestricted(Context context) {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.P)
            return false;
        return readBackgroundRestricted(context);
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private static boolean readBackgroundRestricted(Context context) {
        try {
            ActivityManager activity = ContextCompat.getSystemService(
                    context, ActivityManager.class);
            return activity != null && activity.isBackgroundRestricted();
        } catch(RuntimeException | LinkageError error) {
            Log.w("YkaUploadSession", "Could not read background restriction: " + error);
            return false;
        }
    }

    static boolean safeBatteryOptimizationIgnored(Context context) {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
            return true;
        return readBatteryOptimizationIgnored(context);
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private static boolean readBatteryOptimizationIgnored(Context context) {
        try {
            PowerManager power = ContextCompat.getSystemService(context, PowerManager.class);
            return power != null
                    && power.isIgnoringBatteryOptimizations(context.getPackageName());
        } catch(RuntimeException | LinkageError error) {
            Log.w("YkaUploadSession", "Could not read battery optimization state: " + error);
            return false;
        }
    }

    static boolean supportsBackgroundRestrictionProbe(int sdkInt) {
        return sdkInt >= Build.VERSION_CODES.P;
    }

    static boolean supportsBatteryOptimizationProbe(int sdkInt) {
        return sdkInt >= Build.VERSION_CODES.M;
    }

    static JsonArray supportedAbisJson(String[] abis) {
        JsonArray value = new JsonArray();
        if(abis != null)
            for(String abi : abis)
                value.add(abi);
        return value;
    }

    private JsonObject app(Context context, CaptureSettings settings) {
        JsonObject value = new JsonObject();
        value.addProperty("package_name", context.getPackageName());
        value.addProperty("version_name", BuildConfig.VERSION_NAME);
        value.addProperty("version_code", BuildConfig.VERSION_CODE);
        value.addProperty("build_type", BuildConfig.BUILD_TYPE);
        value.addProperty("debug", BuildConfig.DEBUG);
        value.addProperty("dump_mode", settings.dump_mode.name());
        value.addProperty("capture_interface", settings.capture_interface);
        value.addProperty("ip_mode", settings.ip_mode.name());
        value.addProperty("pcapng", settings.pcapng_format);
        value.addProperty("full_payload", settings.full_payload);
        value.addProperty("dump_extensions", settings.dump_extensions);
        value.addProperty("max_dump_size", settings.max_dump_size);
        value.addProperty("collector_host", settings.collector_address);
        value.addProperty("collector_port", settings.collector_port);
        value.add("selected_packages", GSON.toJsonTree(settings.app_filter));
        return value;
    }

    @SuppressWarnings("deprecation")
    private JsonObject game(Context context, Set<String> packages) throws IOException {
        JsonObject root = new JsonObject();
        JsonArray installed = new JsonArray();
        PackageManager manager = context.getPackageManager();
        for(String packageName : packages) {
            try {
                PackageInfo info;
                if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
                    info = manager.getPackageInfo(packageName,
                            PackageManager.GET_SIGNING_CERTIFICATES);
                else
                    info = manager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES);
                JsonObject value = new JsonObject();
                value.addProperty("package_name", packageName);
                value.addProperty("version_name", info.versionName);
                value.addProperty("version_code", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                        ? info.getLongVersionCode() : info.versionCode);
                value.addProperty("first_install_time", info.firstInstallTime);
                value.addProperty("last_update_time", info.lastUpdateTime);
                ApplicationInfo application = info.applicationInfo;
                if(application != null) {
                    value.addProperty("label", manager.getApplicationLabel(application).toString());
                    value.addProperty("source_dir", application.sourceDir);
                    value.addProperty("target_sdk", application.targetSdkVersion);
                    value.addProperty("min_sdk", Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
                            ? application.minSdkVersion : 0);
                }
                value.addProperty("installer_package", manager.getInstallerPackageName(packageName));
                JsonArray signatures = new JsonArray();
                Signature[] certificates = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                        && info.signingInfo != null
                        ? info.signingInfo.getApkContentsSigners() : info.signatures;
                if(certificates != null) {
                    for(Signature certificate : certificates) {
                        JsonObject signature = new JsonObject();
                        byte[] bytes = certificate.toByteArray();
                        signature.addProperty("certificate_base64",
                                Base64.encodeToString(bytes, Base64.NO_WRAP));
                        signature.addProperty("sha256", sha256(bytes));
                        signatures.add(signature);
                    }
                }
                value.add("signatures", signatures);
                installed.add(value);
            } catch(PackageManager.NameNotFoundException error) {
                throw new IOException("selected game package disappeared: " + packageName, error);
            }
        }
        root.add("installed_targets", installed);
        return root;
    }

    private JsonObject config(Context context) throws IOException {
        try {
            YkaConfigBundle config = configPair.config();
            JsonObject value = new JsonObject();
            value.addProperty("schema_version", config.schemaVersion());
            value.addProperty("config_id", config.configId());
            value.addProperty("config_version", config.configVersion());
            value.addProperty("issued_at_millis", config.issuedAtMillis());
            value.addProperty("expires_at_millis", config.expiresAtMillis());
            value.addProperty("min_shell_version", config.minShellVersion());
            value.addProperty("target_package", config.targetPackage());
            value.addProperty("minimum_game_version", config.minimumGameVersion());
            value.addProperty("maximum_game_version", config.maximumGameVersion());
            value.addProperty("signed_payload_sha256", config.signedPayloadSha256());
            value.add("compatibility_profiles", parse(config.compatibilityProfilesJson()));
            value.add("compact_catalog", parse(config.compactCatalogJson()));
            value.add("compact_registry", parse(config.compactRegistryJson()));
            value.add("pool_catalog", parse(config.poolCatalogJson()));
            value.addProperty("dictionary_id", configPair.dictionary().dictionaryId());
            value.addProperty("dictionary_version",
                    configPair.dictionary().dictionaryVersion());
            value.addProperty("dictionary_payload_sha256",
                    configPair.dictionary().payloadSha());
            value.addProperty("catalog_id", configPair.catalog().catalogIdValue());
            value.addProperty("catalog_content_sha256",
                    configPair.catalog().contentSha256());
            return value;
        } catch(RuntimeException error) {
            throw new IOException("could not snapshot effective parser configuration", error);
        }
    }

    private JsonObject consent(Context context, CaptureSettings settings,
                               boolean analysisSucceeded) {
        JsonObject value = new JsonObject();
        value.addProperty("consent_scope", "complete_unredacted_yka_diagnostic_upload_v4");
        value.addProperty("accepted", settings.yka_upload_consented);
        value.addProperty("accepted_at_epoch_ms", settings.yka_upload_consented_at);
        value.addProperty("disclosure_version", settings.yka_upload_disclosure_version);
        value.addProperty("consented_primary_host", settings.yka_upload_consented_host);
        value.addProperty("consented_primary_port", settings.yka_upload_consented_port);
        value.addProperty("consented_fallback_host",
                settings.yka_upload_consented_fallback_host);
        value.addProperty("consented_fallback_port",
                settings.yka_upload_consented_fallback_port);
        JsonObject captureScope = captureScope(context, settings.app_filter);
        value.add("capture_scope", captureScope);
        // Package visibility can hide sibling packages on modern Android; observing only the
        // selected package cannot prove UID isolation, so no game-only claim is emitted.
        value.addProperty("unrelated_device_data_collection_possible",
                !captureScope.has("shared_uid_detected")
                        || captureScope.get("shared_uid_detected").getAsBoolean());
        value.addProperty("includes_full_raw_pcapng", true);
        value.addProperty("includes_device_app_game_config_metadata", true);
        value.addProperty("includes_protocol_analysis_and_import_code", analysisSucceeded);
        value.addProperty("analysis_succeeded", analysisSucceeded);
        value.addProperty("includes_runtime_logs_and_exceptions", true);
        value.addProperty("redacted", false);
        value.addProperty("raw_part_retention_policy", "no_time_based_expiry");
        value.addProperty("completed_bundle_retention_policy", "no_time_based_expiry");
        value.addProperty("access_scope", "maintainers_and_authorized_analysts");
        value.addProperty("user_deletion_supported", false);
        return value;
    }

    static JsonObject captureScope(Context context, Set<String> selectedPackages) {
        JsonObject value = new JsonObject();
        value.addProperty("scope", "selected_android_uid");
        JsonArray selected = new JsonArray();
        if(selectedPackages != null) for(String packageName : selectedPackages)
            if(packageName != null && !packageName.trim().isEmpty())
                selected.add(packageName);
        value.add("selected_packages", selected);
        if(context == null || selected.size() != 1) {
            value.addProperty("resolution_status", "unknown");
            value.addProperty("resolution_error", "exactly one selected package is required");
            return value;
        }

        String selectedPackage = selected.get(0).getAsString();
        try {
            PackageManager manager = context.getPackageManager();
            ApplicationInfo info = manager.getApplicationInfo(selectedPackage, 0);
            String[] packages = manager.getPackagesForUid(info.uid);
            if(packages == null || packages.length == 0) {
                value.addProperty("resolution_status", "unknown");
                value.addProperty("resolution_error", "packages for selected UID are unavailable");
                value.addProperty("selected_android_uid", info.uid);
                return value;
            }
            Arrays.sort(packages);
            JsonArray uidPackages = new JsonArray();
            boolean shared = false;
            for(String packageName : packages) {
                if(packageName == null || packageName.trim().isEmpty()) continue;
                uidPackages.add(packageName);
                if(!selectedPackage.equals(packageName)) shared = true;
            }
            value.addProperty("resolution_status", "resolved");
            value.addProperty("selected_android_uid", info.uid);
            value.add("packages_for_uid", uidPackages);
            value.addProperty("shared_uid_status", shared ? "observed_shared" : "unknown");
            if(shared) value.addProperty("shared_uid_detected", true);
            return value;
        } catch(PackageManager.NameNotFoundException error) {
            value.addProperty("resolution_status", "unknown");
            value.addProperty("resolution_error", "selected package is unavailable");
            return value;
        } catch(RuntimeException | LinkageError error) {
            value.addProperty("resolution_status", "unknown");
            value.addProperty("resolution_error", "package UID lookup failed");
            return value;
        }
    }

    private static JsonElement parse(String json) {
        try { return JsonParser.parseString(json); }
        catch(RuntimeException error) { return GSON.toJsonTree(json); }
    }

    private void writeJson(String name, JsonElement value) throws IOException {
        writeAtomically(name, output -> {
            OutputStreamWriter text = new OutputStreamWriter(output, StandardCharsets.UTF_8);
            JsonWriter json = GSON.newJsonWriter(text);
            GSON.toJson(value == null ? JsonNull.INSTANCE : value, json);
            json.flush();
        });
    }

    private void writeText(String name, String value) throws IOException {
        writeAtomically(name, output -> {
            OutputStreamWriter text = new OutputStreamWriter(output, StandardCharsets.UTF_8);
            text.write(value == null ? "" : value);
            text.flush();
        });
    }

    private void writeAtomically(String name, MetadataStreamWriter writer) throws IOException {
        File destination = file(name);
        File parent = destination.getParentFile();
        if(parent == null || (!parent.isDirectory() && !parent.mkdirs()))
            throw new IOException("could not create upload metadata directory");
        File temp = new File(parent, destination.getName() + ".tmp");
        boolean written = false;
        try(OutputStream output = new BufferedOutputStream(new FileOutputStream(temp, false))) {
            writer.write(output);
            output.flush();
            written = true;
        } finally {
            if(!written) temp.delete();
        }
        if(destination.exists() && !destination.delete())
            throw new IOException("could not replace upload metadata file");
        if(!temp.renameTo(destination)) {
            temp.delete();
            throw new IOException("could not commit upload metadata file");
        }
    }

    private interface MetadataStreamWriter {
        void write(OutputStream output) throws IOException;
    }

    private File file(String name) throws IOException {
        File value = new File(directory, name).getCanonicalFile();
        if(!isInside(directory.getCanonicalFile(), value))
            throw new IOException("upload metadata path escapes the session");
        return value;
    }

    private static boolean isInside(File root, File child) {
        String prefix = root.getPath() + File.separator;
        return child.getPath().startsWith(prefix);
    }

    private static String sha256(byte[] value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value);
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for(byte current : digest)
                hex.append(String.format(Locale.ROOT, "%02X", current & 0xff));
            return hex.toString();
        } catch(NoSuchAlgorithmException error) {
            throw new AssertionError(error);
        }
    }
}
