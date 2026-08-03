/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.widget.ImageView;
import android.widget.EditText;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.emanuelef.remote_capture.yka.config.YkaC1DictionaryStore;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.config.YkaConfigStore;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import androidmads.library.qrgenearator.QRGContents;
import androidmads.library.qrgenearator.QRGEncoder;

/** Generates and self-verifies J1, T1 and T2 codes from a canonical export array. */
public final class YkaExportActivity extends AppCompatActivity {
    public static final String EXTRA_CANONICAL_JSON =
            "com.emanuelef.remote_capture.yka.extra.CANONICAL_JSON";
    public static final String EXTRA_SOURCE_NAME =
            "com.emanuelef.remote_capture.yka.extra.SOURCE_NAME";
    public static final String EXTRA_WARNINGS =
            "com.emanuelef.remote_capture.yka.extra.WARNINGS";
    public static final String EXTRA_ACCOUNT_ID =
            "com.emanuelef.remote_capture.yka.extra.ACCOUNT_ID";
    public static final String EXTRA_CONFIG_ID =
            "com.emanuelef.remote_capture.yka.extra.CONFIG_ID";
    public static final String EXTRA_CONFIG_VERSION =
            "com.emanuelef.remote_capture.yka.extra.CONFIG_VERSION";
    public static final String EXTRA_CONFIG_PAYLOAD_SHA256 =
            "com.emanuelef.remote_capture.yka.extra.CONFIG_PAYLOAD_SHA256";
    public static final String EXTRA_DICTIONARY_ID =
            "com.emanuelef.remote_capture.yka.extra.DICTIONARY_ID";
    public static final String EXTRA_DICTIONARY_VERSION =
            "com.emanuelef.remote_capture.yka.extra.DICTIONARY_VERSION";
    public static final String EXTRA_DICTIONARY_PAYLOAD_SHA256 =
            "com.emanuelef.remote_capture.yka.extra.DICTIONARY_PAYLOAD_SHA256";

    public static Intent createIntent(Context context, String canonicalJson,
                                      String sourceName, ArrayList<String> warnings,
                                      String accountId) {
        return createIntent(context, canonicalJson, sourceName, warnings, accountId,
                "", 0, "", "", 0, "");
    }

    public static Intent createIntent(Context context, String canonicalJson,
                                      String sourceName, ArrayList<String> warnings,
                                      String accountId, String configId, long configVersion,
                                      String configPayloadSha, String dictionaryId,
                                      long dictionaryVersion, String dictionaryPayloadSha) {
        Intent intent = new Intent(context, YkaExportActivity.class);
        intent.putExtra(EXTRA_CANONICAL_JSON, canonicalJson);
        intent.putExtra(EXTRA_SOURCE_NAME, sourceName);
        if(warnings != null)
            intent.putStringArrayListExtra(EXTRA_WARNINGS, new ArrayList<>(warnings));
        intent.putExtra(EXTRA_ACCOUNT_ID, accountId);
        intent.putExtra(EXTRA_CONFIG_ID, configId);
        intent.putExtra(EXTRA_CONFIG_VERSION, configVersion);
        intent.putExtra(EXTRA_CONFIG_PAYLOAD_SHA256, configPayloadSha);
        intent.putExtra(EXTRA_DICTIONARY_ID, dictionaryId);
        intent.putExtra(EXTRA_DICTIONARY_VERSION, dictionaryVersion);
        intent.putExtra(EXTRA_DICTIONARY_PAYLOAD_SHA256, dictionaryPayloadSha);
        return intent;
    }

    private static final int MAX_QR_UTF8_BYTES = 2800;
    private final ExecutorService mWorker = Executors.newSingleThreadExecutor();
    private final ActivityResultLauncher<String[]> mOpenJson = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::loadJson);
    private final ActivityResultLauncher<String> mSaveCode = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("text/plain"), this::saveCode);

    private TextView mSource;
    private TextView mStatus;
    private TextView mOutput;
    private EditText mInput;
    private String mJ1 = "";
    private String mT1 = "";
    private String mT2 = "";
    private String mSelectedFormat = "J1";
    private String mReadyStatus = "";
    private ArrayList<String> mWarnings = new ArrayList<>();
    private String mAccountId = "";
    private String mC1UnavailableReason = "";
    private YkaCompactCodec.Catalog mCatalog;
    private YkaC1Dictionary mDictionary;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.yka_export_activity);
        setTitle(R.string.yka_export_title);

        mSource = findViewById(R.id.yka_export_source);
        mStatus = findViewById(R.id.yka_export_status);
        mOutput = findViewById(R.id.yka_export_output);
        mInput = findViewById(R.id.yka_export_input);
        MaterialButtonToggleGroup formats = findViewById(R.id.yka_export_format);
        formats.check(R.id.yka_export_format_j1);
        formats.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if(!isChecked)
                return;
            if(checkedId == R.id.yka_export_format_t1)
                mSelectedFormat = "T1";
            else if(checkedId == R.id.yka_export_format_t2)
                mSelectedFormat = "T2";
            else
                mSelectedFormat = "J1";
            showSelectedCode();
        });
        findViewById(R.id.yka_export_open).setOnClickListener(view ->
                mOpenJson.launch(new String[]{"application/json", "text/json", "text/plain"}));
        findViewById(R.id.yka_export_paste).setOnClickListener(view -> importClipboard());
        findViewById(R.id.yka_export_copy).setOnClickListener(view -> copyCode());
        findViewById(R.id.yka_export_save).setOnClickListener(view -> {
            if(requireCode())
                mSaveCode.launch("YKAPhone-" + mSelectedFormat + ".txt");
        });
        findViewById(R.id.yka_export_share).setOnClickListener(view -> shareCode());
        findViewById(R.id.yka_export_qr).setOnClickListener(view -> showQr());

        findViewById(R.id.yka_export_open).setEnabled(false);
        setCompactFormatsEnabled(false);
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_export_initializing);

        String initialJson = getIntent().getStringExtra(EXTRA_CANONICAL_JSON);
        String initialSource = getIntent().getStringExtra(EXTRA_SOURCE_NAME);
        ArrayList<String> initialWarnings =
                getIntent().getStringArrayListExtra(EXTRA_WARNINGS);
        if(initialWarnings != null)
            mWarnings = initialWarnings;
        String initialAccountId = getIntent().getStringExtra(EXTRA_ACCOUNT_ID);
        String initialConfigId = getIntent().getStringExtra(EXTRA_CONFIG_ID);
        long initialConfigVersion = getIntent().getLongExtra(
                EXTRA_CONFIG_VERSION, 0);
        String initialConfigSha = getIntent().getStringExtra(EXTRA_CONFIG_PAYLOAD_SHA256);
        String initialDictionaryId = getIntent().getStringExtra(EXTRA_DICTIONARY_ID);
        long initialDictionaryVersion = getIntent().getLongExtra(EXTRA_DICTIONARY_VERSION, 0);
        String initialDictionarySha = getIntent().getStringExtra(EXTRA_DICTIONARY_PAYLOAD_SHA256);
        if(initialAccountId != null)
            mAccountId = initialAccountId;
        if(initialJson != null && !initialJson.isBlank())
            mInput.setText(initialJson);
        mWorker.execute(() -> initializeCatalog(initialJson, initialSource,
                initialConfigId, initialConfigVersion, initialConfigSha,
                initialDictionaryId, initialDictionaryVersion, initialDictionarySha));
    }

    @Override
    protected void onDestroy() {
        mWorker.shutdownNow();
        super.onDestroy();
    }

    private void initializeCatalog(String initialJson, String initialSource,
                                   String configId, long configVersion,
                                   String configSha, String dictionaryId,
                                   long dictionaryVersion, String dictionarySha) {
        try {
            boolean captureBound = configId != null && !configId.isBlank();
            boolean exactIdentity = captureBound && configVersion > 0
                    && configSha != null && !configSha.isBlank()
                    && dictionaryId != null && !dictionaryId.isBlank()
                    && dictionaryVersion > 0
                    && dictionarySha != null && !dictionarySha.isBlank();
            YkaConfigBundle bundle = null;
            YkaC1Dictionary dictionary = null;
            String c1UnavailableReason = "";
            try {
                dictionary = YkaC1DictionaryStore.open(this).snapshot();
            } catch(RuntimeException error) {
                c1UnavailableReason = safeMessage(error);
            }
            try {
                YkaConfigDictionaryPairStore pairStore =
                        YkaConfigDictionaryPairStore.open(this);
                YkaConfigDictionaryPairStore.Snapshot pair = !captureBound
                        ? pairStore.snapshot()
                        : exactIdentity
                        ? pairStore.findExact(configId, configVersion, configSha,
                        dictionaryId, dictionaryVersion, dictionarySha)
                        : null;
                if(pair != null) {
                    bundle = pair.config();
                    dictionary = pair.dictionary();
                } else if(captureBound) {
                    c1UnavailableReason =
                            "the matching C1 dictionary generation is unavailable";
                }
            } catch(RuntimeException error) {
                if(c1UnavailableReason.isBlank())
                    c1UnavailableReason = safeMessage(error);
            }
            if(bundle == null && !captureBound) {
                try {
                    YkaConfigStore store = YkaConfigStore.open(this);
                    bundle = store.snapshot();
                } catch(RuntimeException error) {
                    if(c1UnavailableReason.isBlank())
                        c1UnavailableReason = safeMessage(error);
                }
            }

            YkaCompactCodec.Catalog configuredCatalog = null;
            if(bundle != null) {
                try {
                    configuredCatalog = YkaCompactCodec.loadCatalog(
                            bundle.compactCatalogJson(), bundle.compactRegistryJson());
                    if(dictionary == null)
                        throw new IllegalStateException(
                                "verified C1 dictionary is unavailable");
                    YkaCompactCodec.Catalog dictionaryCatalog =
                            dictionary.catalog(configuredCatalog.catalogId());
                    if(!dictionaryCatalog.contentSha256().equals(
                            configuredCatalog.contentSha256()))
                        throw new IllegalStateException(
                                "analysis configuration and C1 dictionary differ");
                } catch(RuntimeException error) {
                    configuredCatalog = null;
                    c1UnavailableReason = safeMessage(error);
                }
            } else if(!captureBound && dictionary != null) {
                configuredCatalog = dictionary.activeCatalog();
            }
            YkaC1Dictionary finalDictionary = dictionary;
            YkaCompactCodec.Catalog finalCatalog = configuredCatalog;
            boolean compactReady = finalDictionary != null && finalCatalog != null;
            if(!compactReady && c1UnavailableReason.isBlank())
                c1UnavailableReason = finalDictionary == null
                        ? "verified C1 dictionary is unavailable"
                        : "verified compact catalog is unavailable";
            String finalC1UnavailableReason = c1UnavailableReason;
            postToUi(() -> {
                mDictionary = finalDictionary;
                mCatalog = finalCatalog;
                mC1UnavailableReason = finalC1UnavailableReason;
                setCompactFormatsEnabled(compactReady);
                findViewById(R.id.yka_export_open).setEnabled(true);
                if(initialJson != null && !initialJson.isBlank())
                    processInput(initialJson, initialSource == null || initialSource.isBlank()
                            ? getString(R.string.yka_export_generated_source) : initialSource);
                else
                    mStatus.setText(compactReady
                            ? R.string.yka_export_waiting
                            : R.string.yka_export_waiting_j1_only);
            });
        } catch(Exception error) {
            String unavailableReason = safeMessage(error);
            postToUi(() -> {
                mCatalog = null;
                mDictionary = null;
                mC1UnavailableReason = unavailableReason;
                setCompactFormatsEnabled(false);
                findViewById(R.id.yka_export_open).setEnabled(true);
                if(initialJson != null && !initialJson.isBlank())
                    processInput(initialJson, initialSource == null
                            || initialSource.isBlank()
                            ? getString(R.string.yka_export_generated_source)
                            : initialSource);
                else
                    mStatus.setText(R.string.yka_export_waiting_j1_only);
            });
        }
    }

    private void loadJson(Uri uri) {
        if(uri == null)
            return;

        Utils.UriStat stat = Utils.getUriStat(this, uri);
        String source = stat != null && stat.name != null ? stat.name : uri.getLastPathSegment();
        if(source == null || source.isBlank())
            source = getString(R.string.yka_export_generated_source);
        String finalSource = source;

        beginProcessing(finalSource);
        mWorker.execute(() -> {
            try(InputStream input = getContentResolver().openInputStream(uri)) {
                if(input == null)
                    throw new IOException("content provider returned no stream");
                String value = decodeUtf8(readBounded(input, YkaExportCodec.MAX_JSON_BYTES));
                postToUi(() -> {
                    mWarnings.clear();
                    mAccountId = "";
                    processInput(value, finalSource);
                });
            } catch(Exception error) {
                showProcessingError(finalSource, error);
            }
        });
    }

    private void importClipboard() {
        String value = YkaClipboard.readText(this);
        if(value == null || value.isBlank()) {
            Utils.showToastLong(this, R.string.yka_export_clipboard_empty);
            return;
        }
        mInput.setText(value);
        mWarnings.clear();
        mAccountId = "";
        processInput(value, getString(R.string.yka_export_pasted_source));
    }

    private void processInput(String input, String source) {
        beginProcessing(source);
        mWorker.execute(() -> {
            try {
                computeCodes(decodeInput(input), source);
            } catch(Exception error) {
                showProcessingError(source, error);
            }
        });
    }

    /** Detect and decode raw JSON, J1, T1 Base64, or T2 Base4096 into canonical JSON. */
    private String decodeInput(String input) {
        return YkaExportCodec.decodeTransportWithDictionary(input, mDictionary);
    }

    private void beginProcessing(String source) {
        mSource.setText(source);
        mStatus.setText(R.string.yka_export_processing);
        mOutput.setText("");
        clearCodes();
        findViewById(R.id.yka_export_open).setEnabled(false);
        setActionsEnabled(false);
    }

    private void computeCodes(String json, String source) {
        CodeSet codes = buildCodes(json, mCatalog, mDictionary);
        int canonicalBytes = codes.canonical.getBytes(StandardCharsets.UTF_8).length;
        String canonicalSha256 = YkaExportCodec.sha256Utf8(codes.canonical);
        String c1UnavailableReason = codes.c1Error;
        if(c1UnavailableReason != null && !mC1UnavailableReason.isBlank())
            c1UnavailableReason = mC1UnavailableReason;
        String finalC1UnavailableReason = c1UnavailableReason;
        postToUi(() -> {
            mJ1 = codes.j1;
            mT1 = codes.t1;
            mT2 = codes.t2;
            setCompactFormatsEnabled(finalC1UnavailableReason == null);
            mSource.setText(source);
            if(finalC1UnavailableReason == null) {
                mReadyStatus = getString(R.string.yka_export_ready,
                        canonicalBytes, codes.j1.length(), codes.t1.length(),
                        codes.t2.length());
            } else {
                mReadyStatus = getString(R.string.yka_export_ready_j1_only,
                        canonicalBytes, codes.j1.length(),
                        finalC1UnavailableReason);
            }
            if(!mWarnings.isEmpty())
                mReadyStatus += "\n" + getString(R.string.yka_export_warnings,
                        String.join("\n", mWarnings));
            String account = mAccountId.isBlank()
                    ? getString(R.string.yka_export_account_unbound) : mAccountId;
            mReadyStatus += "\n" + getString(R.string.yka_export_consistency,
                    account, canonicalSha256);
            mStatus.setText(mReadyStatus);
            showSelectedCode();
            findViewById(R.id.yka_export_open).setEnabled(true);
            setActionsEnabled(true);
        });
    }

    static CodeSet buildCodes(String json, YkaCompactCodec.Catalog catalog,
                              YkaC1Dictionary dictionary) {
        String canonical = YkaExportCodec.canonicalizeJsonText(json, false);
        JsonElement root = JsonParser.parseString(canonical);
        if(!root.isJsonArray())
            throw new YkaTransportException("export JSON root must be an array");
        int expectedRows = catalog == null
                ? YkaWechatImport.POOL_COUNT
                : catalog.ordinaryCount() + catalog.backgroundCount();
        if(root.getAsJsonArray().size() != expectedRows)
            throw new YkaTransportException("export JSON must contain all 329 pool rows");
        YkaWechatImport.validateImportCode(canonical);

        String j1 = YkaExportCodec.encodeJ1(canonical);
        if(!canonical.equals(YkaExportCodec.decodeJ1(j1)))
            throw new YkaTransportException("J1 self-check failed");
        if(catalog == null || dictionary == null)
            return new CodeSet(canonical, j1, "", "",
                    catalog == null
                            ? "verified compact catalog is unavailable"
                            : "verified C1 dictionary is unavailable");
        try {
            byte[] wire = YkaCompactCodec.encode(canonical, catalog, null,
                    dictionary.supportedCodecCount());
            if(!canonical.equals(YkaCompactCodec.decode(wire, dictionary)))
                throw new YkaTransportException("C1 self-check failed");
            String t1 = YkaExportCodec.encodeBase64(wire);
            String t2 = YkaExportCodec.encodeBase4096(wire);
            if(!Arrays.equals(wire, YkaExportCodec.decodeBase64(t1))
                    || !Arrays.equals(wire, YkaExportCodec.decodeBase4096(t2)))
                throw new YkaTransportException("T1/T2 self-check failed");
            return new CodeSet(canonical, j1, t1, t2, null);
        } catch(RuntimeException error) {
            return new CodeSet(canonical, j1, "", "", safeMessage(error));
        }
    }

    private void showProcessingError(String source, Throwable error) {
        postToUi(() -> {
            clearCodes();
            mSource.setText(source);
            mStatus.setText(getString(R.string.yka_export_failed, safeMessage(error)));
            mOutput.setText("");
            findViewById(R.id.yka_export_open).setEnabled(true);
            setActionsEnabled(false);
        });
    }

    private void copyCode() {
        if(!requireCode())
            return;
        if(YkaClipboard.copyCode(this, "YKAPhone " + mSelectedFormat,
                selectedCode()))
            Utils.showToast(this, R.string.yka_export_copied);
        else
            Utils.showToastLong(this, R.string.yka_auto_capture_copy_failure);
    }

    private void saveCode(Uri uri) {
        String code = selectedCode();
        if(uri == null || code.isEmpty())
            return;
        setBusy(R.string.yka_export_saving);
        mWorker.execute(() -> {
            try(OutputStream output = getContentResolver().openOutputStream(uri, "rwt")) {
                if(output == null)
                    throw new IOException("content provider returned no stream");
                output.write(code.getBytes(StandardCharsets.UTF_8));
                output.flush();
                postToUi(() -> {
                    Utils.showToast(this, R.string.save_ok);
                    restoreReady();
                });
            } catch(Exception error) {
                postToUi(() -> {
                    mStatus.setText(getString(R.string.yka_export_failed, safeMessage(error)));
                    findViewById(R.id.yka_export_open).setEnabled(true);
                    setActionsEnabled(true);
                });
            }
        });
    }

    private void shareCode() {
        if(!requireCode())
            return;
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TEXT, selectedCode());
        startActivity(Intent.createChooser(intent, getString(R.string.yka_export_share)));
    }

    private void showQr() {
        if(!requireCode())
            return;
        String code = selectedCode();
        int size = code.getBytes(StandardCharsets.UTF_8).length;
        if(size > MAX_QR_UTF8_BYTES) {
            mStatus.setText(getString(R.string.yka_export_qr_too_large,
                    size, MAX_QR_UTF8_BYTES));
            return;
        }

        setBusy(R.string.yka_export_qr_generating);
        mWorker.execute(() -> {
            try {
                QRGEncoder encoder = new QRGEncoder(code, null, QRGContents.Type.TEXT, 900);
                Bitmap bitmap = encoder.getBitmap(0);
                postToUi(() -> showQrDialog(bitmap));
            } catch(Exception error) {
                postToUi(() -> {
                    mStatus.setText(getString(R.string.yka_export_qr_failed,
                            safeMessage(error)));
                    findViewById(R.id.yka_export_open).setEnabled(true);
                    setActionsEnabled(true);
                });
            }
        });
    }

    private void showQrDialog(Bitmap bitmap) {
        ImageView image = new ImageView(this);
        int padding = Math.round(16 * getResources().getDisplayMetrics().density);
        image.setPadding(padding, padding, padding, padding);
        image.setImageBitmap(bitmap);
        image.setContentDescription(getString(R.string.yka_export_qr));
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_export_qr)
                .setView(image)
                .setPositiveButton(R.string.ok, null)
                .create();
        dialog.setOnDismissListener(ignored -> bitmap.recycle());
        dialog.show();
        restoreReady();
    }

    private boolean requireCode() {
        if(!selectedCode().isEmpty())
            return true;
        Utils.showToastLong(this, R.string.yka_export_choose_first);
        return false;
    }

    private String selectedCode() {
        if("T1".equals(mSelectedFormat))
            return mT1;
        if("T2".equals(mSelectedFormat))
            return mT2;
        return mJ1;
    }

    private void showSelectedCode() {
        mOutput.setText(selectedCode());
    }

    private void clearCodes() {
        mJ1 = "";
        mT1 = "";
        mT2 = "";
        mReadyStatus = "";
    }

    private void setBusy(int status) {
        mStatus.setText(status);
        findViewById(R.id.yka_export_open).setEnabled(false);
        setActionsEnabled(false);
    }

    private void restoreReady() {
        mStatus.setText(mReadyStatus);
        findViewById(R.id.yka_export_open).setEnabled(true);
        setActionsEnabled(true);
    }

    private void setActionsEnabled(boolean enabled) {
        int[] ids = {R.id.yka_export_copy, R.id.yka_export_save,
                R.id.yka_export_share, R.id.yka_export_qr};
        for(int id : ids)
            findViewById(id).setEnabled(enabled);
    }

    private void setCompactFormatsEnabled(boolean enabled) {
        findViewById(R.id.yka_export_format_t1).setEnabled(enabled);
        findViewById(R.id.yka_export_format_t2).setEnabled(enabled);
        if(!enabled && !"J1".equals(mSelectedFormat)) {
            mSelectedFormat = "J1";
            ((MaterialButtonToggleGroup)findViewById(
                    R.id.yka_export_format)).check(R.id.yka_export_format_j1);
        }
    }

    private void postToUi(Runnable action) {
        runOnUiThread(() -> {
            if(!isFinishing() && !isDestroyed())
                action.run();
        });
    }

    private static byte[] readBounded(InputStream input, int limit) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while(true) {
            int read = input.read(buffer);
            if(read < 0)
                break;
            total += read;
            if(total > limit)
                throw new IOException("JSON exceeds the 16 MiB safety limit");
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static String decodeUtf8(byte[] data) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(data)).toString();
    }

    private static String safeMessage(Throwable error) {
        String message = error.getMessage();
        return message == null || message.isBlank() ? error.getClass().getSimpleName() : message;
    }

    static final class CodeSet {
        final String canonical;
        final String j1;
        final String t1;
        final String t2;
        final String c1Error;

        CodeSet(String canonical, String j1, String t1, String t2,
                String c1Error) {
            this.canonical = canonical;
            this.j1 = j1;
            this.t1 = t1;
            this.t2 = t2;
            this.c1Error = c1Error;
        }
    }
}
