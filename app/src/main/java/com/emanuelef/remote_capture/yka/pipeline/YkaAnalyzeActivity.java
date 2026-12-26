/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.pipeline;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.export.YkaDataExportActivity;
import com.emanuelef.remote_capture.yka.export.YkaShareFiles;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter;
import com.emanuelef.remote_capture.yka.pcap.YkaPcapNgPortFilter.CaptureTooLargeException;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Offline PCAPNG analysis and report handoff for YKAPhone captures. */
public final class YkaAnalyzeActivity extends AppCompatActivity {
    public static final String EXTRA_CAPTURE_URI =
            "com.emanuelef.remote_capture.yka.extra.CAPTURE_URI";

    private static final String STATE_SOURCE_URI = "yka.source_uri";
    private static final String STATE_SOURCE_NAME = "yka.source_name";
    private static final String STATE_CONFIG_ID = "yka.config_id";
    private static final String STATE_CONFIG_VERSION = "yka.config_version";
    private static final String STATE_CONFIG_SHA = "yka.config_sha";
    private static final String STATE_DICT_ID = "yka.dict_id";
    private static final String STATE_DICT_VERSION = "yka.dict_version";
    private static final String STATE_DICT_SHA = "yka.dict_sha";
    private static final String CAPTURE = "capture";
    private static final String SERVICE_PORTS_ONLY = "service_ports_only";
    private static final String CUT_OFF_BYTES = "cut_off_tail_bytes";
    private static final Gson REPORT_GSON = new GsonBuilder().setPrettyPrinting().create();

    private final ExecutorService mWorker = Executors.newSingleThreadExecutor();
    private final ActivityResultLauncher<String[]> mOpenCapture = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::openCapture);
    private final ActivityResultLauncher<String> mSaveReport = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/json"), this::saveReport);

    private TextView mSource;
    private TextView mStatus;
    private TextView mEvidence;
    private View mOpenButton;
    private View mSaveButton;
    private View mShareButton;
    private View mExportButton;
    private JsonObject mReport;
    private boolean mReportCompatibilityMode;
    private boolean mReportExportAllowed;
    private String mReportDisplayStatus = "unknown";
    private YkaConfigBundle mConfigBundle;
    private YkaConfigDictionaryPairStore.Snapshot mConfigPair;
    private String mSourceName = "";
    private Uri mSourceUri;
    private long mAnalysisGeneration;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.yka_analyze_activity);
        setTitle(R.string.yka_analyze_title);

        mSource = findViewById(R.id.yka_analyze_source);
        mStatus = findViewById(R.id.yka_analyze_status);
        mEvidence = findViewById(R.id.yka_analyze_evidence);
        mOpenButton = findViewById(R.id.yka_analyze_open);
        mSaveButton = findViewById(R.id.yka_analyze_save);
        mShareButton = findViewById(R.id.yka_analyze_share);
        mExportButton = findViewById(R.id.yka_analyze_export);

        mOpenButton.setOnClickListener(view -> mOpenCapture.launch(new String[]{
                "application/vnd.tcpdump.pcap", "application/octet-stream", "*/*"}));
        mSaveButton.setOnClickListener(view -> {
            if(requireReport())
                mSaveReport.launch("YKAPhone-analysis-report.json");
        });
        mShareButton.setOnClickListener(view -> {
            if(requireReport())
                shareReport();
        });
        mExportButton.setOnClickListener(view -> {
            if(requireExportableReport())
                generateExportCode();
        });
        setReportActions(false, false);

        Uri capture = null;
        YkaConfigBundle restoredConfig = null;
        boolean restoredConfigMissing = false;
        if(savedInstanceState != null) {
            String savedUri = savedInstanceState.getString(STATE_SOURCE_URI);
            if(savedUri != null && !savedUri.isBlank()) {
                capture = Uri.parse(savedUri);
                mSourceUri = capture;
                mSourceName = savedInstanceState.getString(STATE_SOURCE_NAME, "");
                if(mSourceName.isBlank())
                    mSourceName = getString(R.string.yka_analyze_unknown_source);
                String configId = savedInstanceState.getString(STATE_CONFIG_ID, "");
                if(!configId.isBlank()) {
                    try {
                        mConfigPair = YkaConfigDictionaryPairStore.open(this).findExact(configId,
                                savedInstanceState.getLong(STATE_CONFIG_VERSION),
                                savedInstanceState.getString(STATE_CONFIG_SHA, ""),
                                savedInstanceState.getString(STATE_DICT_ID, ""),
                                savedInstanceState.getLong(STATE_DICT_VERSION),
                                savedInstanceState.getString(STATE_DICT_SHA, ""));
                        restoredConfig = mConfigPair == null ? null : mConfigPair.config();
                    } catch(RuntimeException ignored) {
                        restoredConfig = null;
                    }
                    restoredConfigMissing = restoredConfig == null;
                    mConfigBundle = restoredConfig;
                }
            }
        }
        if(capture == null) {
            capture = getIntent().getData();
            if(capture == null) {
                String encoded = getIntent().getStringExtra(EXTRA_CAPTURE_URI);
                if(encoded != null && !encoded.isBlank())
                    capture = Uri.parse(encoded);
            }
        }
        if(capture != null && mReport == null) {
            if(restoredConfigMissing) {
                mSource.setText(mSourceName);
                mStatus.setText(getString(R.string.yka_analyze_failed_status,
                        "unavailable", "ConfigUnavailable",
                        getString(R.string.yka_analyze_export_blocked)));
                mOpenButton.setEnabled(true);
                setReportActions(false, false);
            } else {
                openCapture(capture, restoredConfig);
            }
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if(mSourceUri != null)
            outState.putString(STATE_SOURCE_URI, mSourceUri.toString());
        outState.putString(STATE_SOURCE_NAME, mSourceName);
        if(mConfigBundle != null)
            outState.putString(STATE_CONFIG_ID, mConfigBundle.configId());
        if(mConfigPair != null) {
            outState.putLong(STATE_CONFIG_VERSION, mConfigBundle.configVersion());
            outState.putString(STATE_CONFIG_SHA, mConfigBundle.signedPayloadSha256());
            outState.putString(STATE_DICT_ID, mConfigPair.dictionary().dictionaryId());
            outState.putLong(STATE_DICT_VERSION, mConfigPair.dictionary().dictionaryVersion());
            outState.putString(STATE_DICT_SHA, mConfigPair.dictionary().payloadSha());
        }
    }

    @Override
    protected void onDestroy() {
        mWorker.shutdownNow();
        super.onDestroy();
    }

    private void openCapture(Uri uri) {
        openCapture(uri, null);
    }

    private void openCapture(Uri uri, YkaConfigBundle frozenConfig) {
        if(uri == null)
            return;
        final YkaConfigBundle configBundle;
        if(frozenConfig != null) {
            configBundle = frozenConfig;
        } else {
            try {
                mConfigPair = YkaConfigDictionaryPairStore.open(this).snapshot();
                configBundle = mConfigPair.config();
            } catch(RuntimeException error) {
                postOperationError(R.string.yka_analyze_export_failed, error);
                return;
            }
        }
        long generation = ++mAnalysisGeneration;

        mSourceUri = uri;
        Utils.UriStat stat = Utils.getUriStat(this, uri);
        mSourceName = stat != null && stat.name != null ? stat.name : uri.getLastPathSegment();
        if(mSourceName == null || mSourceName.isBlank())
            mSourceName = getString(R.string.yka_analyze_unknown_source);
        mSource.setText(mSourceName);
        mStatus.setText(R.string.yka_analyze_running);
        mEvidence.setText("");
        mReport = null;
        mReportCompatibilityMode = false;
        mReportExportAllowed = false;
        mReportDisplayStatus = "unknown";
        mConfigBundle = configBundle;
        mOpenButton.setEnabled(false);
        setReportActions(false, false);

        mWorker.execute(() -> analyzeCapture(uri, generation, configBundle));
    }

    private void analyzeCapture(Uri uri, long generation,
                                YkaConfigBundle configBundle) {
        JsonObject report;
        Throwable failure = null;
        boolean compatibilityMode = Prefs.isYkaCompatibilityMode(
                PreferenceManager.getDefaultSharedPreferences(this));
        try {
            Utils.UriStat stat = Utils.getUriStat(this, uri);
            // This viewer opens a transient grant or a grant already owned by the app.
            // The URI can be used again when Android recreates the Activity.
            LoadedCapture capture = loadCapture(
                    () -> getContentResolver().openInputStream(uri),
                    stat == null ? -1 : stat.size, YkaCaptureAnalyzer.MAX_CAPTURE_BYTES,
                    configBundle.compatibilityProfile().servicePorts);
            report = YkaCaptureAnalyzer.analyze(capture.bytes, capture.length,
                    configBundle, null);
            JsonObject evidence = objectValue(report, CAPTURE);
            if(evidence != null && capture.servicePortsOnly)
                evidence.addProperty(SERVICE_PORTS_ONLY, true);
            if(evidence != null && capture.cutOffBytes > 0)
                evidence.addProperty(CUT_OFF_BYTES, capture.cutOffBytes);
        } catch(Throwable error) {
            failure = error;
            if(error instanceof OutOfMemoryError) {
                postOperationError(R.string.yka_analyze_export_failed, error);
                return;
            }
            try {
                report = YkaCaptureAnalyzer.instrumentationUnreadable(error);
            } catch(Throwable reportError) {
                postOperationError(R.string.yka_analyze_export_failed, reportError);
                return;
            }
        }
        final String summary;
        final String status;
        final boolean exportAllowed;
        try {
            JsonObject effectiveReport = compatibilityMode
                    ? YkaCompatibilityMode.apply(report, true) : report;
            summary = buildSummary(effectiveReport);
            status = displayStatus(effectiveReport);
            exportAllowed = safelyExportable(effectiveReport);
        } catch(Throwable error) {
            postOperationError(R.string.yka_analyze_export_failed, error);
            return;
        }
        Throwable finalFailure = failure;
        JsonObject finalReport = report;
        postToUi(() -> {
            if(generation != mAnalysisGeneration)
                return;
            mReport = finalReport;
            mReportCompatibilityMode = compatibilityMode;
            mReportExportAllowed = exportAllowed;
            mReportDisplayStatus = status;
            if(finalFailure instanceof CaptureTooLargeException)
                mStatus.setText(R.string.yka_analyze_capture_too_large);
            else
                mStatus.setText(finalFailure == null
                        ? getString(R.string.yka_analyze_status, status)
                        : getString(R.string.yka_analyze_failed_status, status,
                        finalFailure.getClass().getSimpleName(), safeMessage(finalFailure)));
            mEvidence.setText(summary);
            mOpenButton.setEnabled(true);
            setReportActions(true, exportAllowed);
        });
    }

    private void saveReport(Uri uri) {
        if(uri == null || mReport == null)
            return;
        JsonObject report = YkaAccountFacts.withoutRecharge(mReport);
        boolean compatibilityMode = mReportCompatibilityMode;
        setBusyStatus(R.string.yka_analyze_saving);
        mWorker.execute(() -> {
            try(OutputStream output = getContentResolver().openOutputStream(uri, "rwt")) {
                if(output == null)
                    throw new IOException("content provider returned no stream");
                try(Writer writer = new OutputStreamWriter(output, StandardCharsets.UTF_8)) {
                    REPORT_GSON.toJson(compatibilityMode
                            ? YkaCompatibilityMode.apply(report, true) : report, writer);
                    writer.flush();
                }
                postToUi(() -> {
                    Utils.showToast(this, R.string.save_ok);
                    restoreStatus();
                });
            } catch(Throwable error) {
                postOperationError(R.string.yka_analyze_save_failed, error);
            }
        });
    }

    private void shareReport() {
        if(mReport == null)
            return;
        JsonObject report = YkaAccountFacts.withoutRecharge(mReport);
        boolean compatibilityMode = mReportCompatibilityMode;
        setBusyStatus(R.string.yka_analyze_sharing);
        mWorker.execute(() -> {
            try {
                Uri uri = YkaShareFiles.write(this, "YKAPhone-analysis-report-", ".json",
                        writer -> REPORT_GSON.toJson(compatibilityMode
                                ? YkaCompatibilityMode.apply(report, true) : report, writer));
                postToUi(() -> {
                    restoreStatus();
                    Utils.startActivity(this, YkaShareFiles.chooser(uri,
                            "application/json", getString(R.string.yka_analyze_share)));
                });
            } catch(Throwable error) {
                postOperationError(R.string.yka_analyze_share_failed, error);
            }
        });
    }

    private void generateExportCode() {
        YkaConfigBundle configBundle = mConfigBundle;
        if(configBundle == null) {
            Utils.showToastLong(this, R.string.yka_analyze_export_blocked);
            return;
        }
        final String sourceName = mSourceName;
        final YkaConfigDictionaryPairStore.Snapshot configPair = mConfigPair;
        final JsonObject sourceReport = mReport;
        final boolean compatibilityMode = mReportCompatibilityMode;
        if(sourceReport == null)
            return;
        mExportButton.setEnabled(false);
        setBusyStatus(R.string.yka_analyze_generating_export);
        mWorker.execute(() -> {
            try {
                JsonObject report = sourceReport.deepCopy();
                YkaWechatImport.ImportResult result =
                        YkaWechatImport.generateImportCodeFromReport(report,
                                configBundle.poolCatalogJson(),
                                compatibilityMode);
                JsonObject identity = report.has("account_identity")
                        && report.get("account_identity").isJsonObject()
                        ? report.getAsJsonObject("account_identity") : null;
                String accountId = identity != null && identity.has("account_id")
                        ? identity.get("account_id").getAsString() : "";
                JsonObject exportReport = YkaCompatibilityMode.apply(
                        sourceReport.deepCopy(), compatibilityMode);
                Intent intent = YkaDataExportActivity.createIntent(this, result.code, "",
                        exportReport, sourceName, new ArrayList<>(result.warnings), accountId,
                        configBundle.configId(), configBundle.configVersion(),
                        configBundle.signedPayloadSha256(),
                        configPair == null ? "" : configPair.dictionary().dictionaryId(),
                        configPair == null ? 0 : configPair.dictionary().dictionaryVersion(),
                        configPair == null ? "" : configPair.dictionary().payloadSha());
                postToUi(() -> {
                    restoreStatus();
                    mExportButton.setEnabled(true);
                    startActivity(intent);
                });
            } catch(Throwable error) {
                postOperationError(R.string.yka_analyze_export_failed, error);
            }
        });
    }

    private String buildSummary(JsonObject report) {
        StringBuilder summary = new StringBuilder();
        JsonObject capture = objectValue(report, CAPTURE);
        if(capture != null) {
            summary.append(getString(R.string.yka_analyze_capture_evidence,
                    longValue(capture, "size_bytes"),
                    longValue(capture, "packet_count"),
                    longValue(capture, "candidate_flow_count"),
                    longValue(capture, "server_frame_count"),
                    longValue(capture, "client_frame_count")));
            String sha256 = stringValue(capture, "sha256", "");
            if(!sha256.isEmpty())
                summary.append('\n').append(getString(R.string.yka_analyze_sha256, sha256));
            if(capture.has(SERVICE_PORTS_ONLY))
                summary.append('\n').append(getString(R.string.yka_analyze_service_ports_only));
            if(capture.has(CUT_OFF_BYTES))
                summary.append('\n').append(getString(R.string.yka_analyze_cut_off_tail,
                        longValue(capture, CUT_OFF_BYTES)));
            JsonArray errors = arrayValue(capture, "decode_errors");
            if(errors != null && !errors.isEmpty()) {
                summary.append('\n').append(getString(R.string.yka_analyze_decode_errors,
                        errors.size()));
                JsonElement first = errors.get(0);
                if(first.isJsonObject()) {
                    String message = stringValue(first.getAsJsonObject(), "message", "");
                    if(!message.isEmpty())
                        summary.append(": ").append(message);
                }
            }
        }

        JsonObject failure = objectValue(report, "failure");
        if(failure != null) {
            if(summary.length() > 0)
                summary.append('\n');
            summary.append(getString(R.string.yka_analyze_failure_evidence,
                    stringValue(failure, "type", "unknown"),
                    stringValue(failure, "message", "unknown error")));
        }

        if(summary.length() > 0)
            summary.append('\n');
        summary.append(getString(R.string.yka_analyze_export_gate,
                safelyExportable(report)
                        ? getString(R.string.yka_analyze_gate_allowed)
                        : getString(R.string.yka_analyze_gate_blocked)));
        return summary.toString();
    }

    private boolean requireReport() {
        if(mReport != null)
            return true;
        Utils.showToastLong(this, R.string.yka_analyze_choose_first);
        return false;
    }

    private boolean requireExportableReport() {
        if(requireReport() && mConfigBundle != null && mReportExportAllowed)
            return true;
        Utils.showToastLong(this, R.string.yka_analyze_export_blocked);
        return false;
    }

    private void setReportActions(boolean reportReady, boolean exportAllowed) {
        mSaveButton.setEnabled(reportReady);
        mShareButton.setEnabled(reportReady);
        mExportButton.setEnabled(reportReady && exportAllowed);
    }

    private void setBusyStatus(int message) {
        mStatus.setText(message);
        mOpenButton.setEnabled(false);
        setReportActions(false, false);
    }

    private void restoreStatus() {
        if(mReport == null)
            return;
        mStatus.setText(mConfigBundle == null
                ? getString(R.string.yka_analyze_failed_status, mReportDisplayStatus,
                "ConfigUnavailable",
                getString(R.string.yka_analyze_export_blocked))
                : getString(R.string.yka_analyze_status, mReportDisplayStatus));
        mOpenButton.setEnabled(true);
        setReportActions(true, mConfigBundle != null && mReportExportAllowed);
    }

    private void postOperationError(int message, Throwable error) {
        postToUi(() -> {
            mStatus.setText(getString(message, error.getClass().getSimpleName(),
                    safeMessage(error)));
            mOpenButton.setEnabled(true);
            setReportActions(mReport != null,
                    mReport != null && mConfigBundle != null && mReportExportAllowed);
        });
    }

    private void postToUi(Runnable action) {
        runOnUiThread(() -> {
            if(!isFinishing() && !isDestroyed())
                action.run();
        });
    }

    interface CaptureSource {
        @Nullable InputStream open() throws IOException;
    }

    static final class LoadedCapture {
        final byte[] bytes;
        /** Bytes to analyze. A last block that was not completely written lies behind them. */
        final int length;
        final int cutOffBytes;
        /** The file was over the limit, so {@link #bytes} hold only its service-port data. */
        final boolean servicePortsOnly;

        private LoadedCapture(byte[] bytes, int length, int cutOffBytes,
                              boolean servicePortsOnly) {
            this.bytes = bytes;
            this.length = length;
            this.cutOffBytes = cutOffBytes;
            this.servicePortsOnly = servicePortsOnly;
        }
    }

    /**
     * Reads the whole file when it fits. A larger one is mostly game downloads, so it is
     * read again keeping only the service ports, and the limit applies to what remains.
     */
    static LoadedCapture loadCapture(CaptureSource source, long knownSize, int limit,
                                     Set<Integer> servicePorts) throws IOException {
        try(InputStream input = openStream(source)) {
            byte[] bytes = readBounded(input, limit, knownSize);
            int length = YkaPcapNgPortFilter.lengthWithoutCutOffBlock(bytes);
            return new LoadedCapture(bytes, length, bytes.length - length, false);
        } catch(CaptureTooLargeException wholeFile) {
            try(InputStream input = openStream(source)) {
                YkaPcapNgPortFilter.FilteredFile filtered =
                        YkaPcapNgPortFilter.retainTcpPorts(input, servicePorts, limit);
                return new LoadedCapture(filtered.retainedBytes,
                        filtered.retainedBytes.length, filtered.cutOffBytes, true);
            }
        }
    }

    private static InputStream openStream(CaptureSource source) throws IOException {
        InputStream input = source.open();
        if(input == null)
            throw new IOException("content provider returned no stream");
        return input;
    }

    private static byte[] readBounded(InputStream input, int limit, long knownSize) throws IOException {
        if(knownSize > limit)
            throw new CaptureTooLargeException(limit);
        if(knownSize > 0 && knownSize <= limit) {
            byte[] data = new byte[(int) knownSize];
            int offset = 0;
            while(offset < data.length) {
                int read = input.read(data, offset, data.length - offset);
                if(read < 0)
                    return Arrays.copyOf(data, offset);
                offset += read;
            }
            int extra = input.read();
            if(extra < 0)
                return data;
            // A provider that reports exactly the limit may still contain more bytes.
            // Reject before allocating/copying the already-full buffer into a second
            // accumulator, otherwise an oversized import briefly doubles its peak.
            if(knownSize >= limit)
                throw new CaptureTooLargeException(limit);
            ByteArrayOutputStream remainder = new ByteArrayOutputStream(
                    Math.min(limit, Math.max(data.length + 8192, 8192)));
            remainder.write(data, 0, data.length);
            remainder.write(extra);
            return readRemainderBounded(input, remainder, data.length + 1, limit);
        }
        int initial = knownSize > 0 && knownSize < limit
                ? (int) knownSize : Math.min(limit, 8192);
        ByteArrayOutputStream output = new ByteArrayOutputStream(initial);
        return readRemainderBounded(input, output, 0, limit);
    }

    private static byte[] readRemainderBounded(InputStream input,
                                                ByteArrayOutputStream output,
                                                int total, int limit)
            throws IOException {
        if(total > limit)
            throw new CaptureTooLargeException(limit);
        byte[] buffer = new byte[8192];
        while(true) {
            int read = input.read(buffer);
            if(read < 0)
                break;
            total += read;
            if(total > limit)
                throw new CaptureTooLargeException(limit);
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static JsonObject objectValue(JsonObject object, String key) {
        return object != null && object.has(key) && object.get(key).isJsonObject()
                ? object.getAsJsonObject(key) : null;
    }

    private static JsonArray arrayValue(JsonObject object, String key) {
        return object != null && object.has(key) && object.get(key).isJsonArray()
                ? object.getAsJsonArray(key) : null;
    }

    private static String stringValue(JsonObject object, String key, String fallback) {
        if(object == null || !object.has(key) || !object.get(key).isJsonPrimitive())
            return fallback;
        try {
            return object.get(key).getAsString();
        } catch(RuntimeException ignored) {
            return fallback;
        }
    }

    private static long longValue(JsonObject object, String key) {
        if(object == null || !object.has(key) || !object.get(key).isJsonPrimitive())
            return 0;
        try {
            return object.get(key).getAsLong();
        } catch(RuntimeException ignored) {
            return 0;
        }
    }

    private static boolean booleanValue(JsonObject object, String key) {
        if(object == null || !object.has(key) || !object.get(key).isJsonPrimitive())
            return false;
        try {
            return object.get(key).getAsBoolean();
        } catch(RuntimeException ignored) {
            return false;
        }
    }

    /**
     * New reports carry an explicit policy. Older saved reports retain the legacy
     * readable/export_allowed mapping so a safe previously generated report remains usable.
     */
    private static boolean safelyExportable(JsonObject report) {
        if(!booleanValue(report, "export_allowed"))
            return false;
        JsonObject verdict = objectValue(report, "verdict");
        if(verdict == null)
            return "readable".equals(stringValue(report, "analysis_status", ""));
        String policy = stringValue(verdict, "export_policy", "");
        if(policy.isEmpty())
            return "readable".equals(stringValue(report, "analysis_status", ""));
        return "FULL".equals(policy) || "SAFE_DEGRADED".equals(policy)
                || "COMPATIBILITY_ZERO_FILL".equals(policy);
    }

    private static String displayStatus(JsonObject report) {
        JsonObject verdict = objectValue(report, "verdict");
        String quality = stringValue(verdict, "data_quality", "");
        if("DEGRADED_SAFE".equals(quality))
            return "安全降级";
        if("DEGRADED_COMPATIBILITY".equals(quality))
            return "兼容导出";
        if("REPORT_ONLY".equals(quality)
                && "partial".equals(stringValue(report, "analysis_status", "")))
            return "仅报告";
        return stringValue(report, "analysis_status", "unknown");
    }

    private static String safeMessage(Throwable error) {
        String message = error == null ? null : error.getMessage();
        return message == null || message.isBlank()
                ? (error == null ? "unknown error" : error.getClass().getSimpleName())
                : message;
    }
}
