/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.util.AtomicFile;
import android.widget.ImageView;
import android.widget.EditText;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.ViewModelProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.yka.config.YkaC1Dictionary;
import com.emanuelef.remote_capture.yka.config.YkaConfigBundle;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.importer.YkaWechatImport;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.gson.JsonArray;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import androidmads.library.qrgenearator.QRGContents;
import androidmads.library.qrgenearator.QRGEncoder;

/** Opens canonical JSON and generates the self-verified C2 Base64 transport. */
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
    private static final String STATE_IMPORT_KEY = "export.import_key";
    private static final String STATE_IMPORT_URI = "export.import_uri";
    private static final String STATE_FORMAT = "export.format";
    private static final String STATE_SAVE_FORMAT = "export.save_format";
    private static final String STATE_SAVE_URI = "export.save_uri";
    private final ExecutorService mWorker = Executors.newSingleThreadExecutor();
    private final ActivityResultLauncher<String[]> mOpenJson = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::loadJson);
    private final ActivityResultLauncher<String> mSaveCode = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("text/plain"), this::saveCode);

    private TextView mSource;
    private TextView mStatus;
    private TextView mOutput;
    private EditText mInput;
    private String mCanonical = "";
    private String mC2Base64 = "";
    private String mSelectedFormat = "JSON";
    private String mReadyStatus = "";
    private ArrayList<String> mWarnings = new ArrayList<>();
    private String mAccountId = "";
    private String mDisplayedInput = "";
    private InputSession mInputSession;
    private int mImportGeneration;
    private String mSaveFormat;
    private Uri mSaveUri;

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
        formats.check(R.id.yka_export_format_json);
        if(savedInstanceState != null) {
            mSelectedFormat = savedInstanceState.getString(STATE_FORMAT, "JSON");
            mSaveFormat = savedInstanceState.getString(STATE_SAVE_FORMAT);
            String saveUri = savedInstanceState.getString(STATE_SAVE_URI);
            mSaveUri = saveUri == null ? null : Uri.parse(saveUri);
        }
        formats.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if(!isChecked)
                return;
            mSelectedFormat = checkedId == R.id.yka_export_format_c2
                    ? "C2" : "JSON";
            showSelectedCode();
        });
        findViewById(R.id.yka_export_open).setOnClickListener(view ->
                mOpenJson.launch(new String[]{"application/json", "text/json", "text/plain"}));
        findViewById(R.id.yka_export_paste).setOnClickListener(view -> importClipboard());
        findViewById(R.id.yka_export_copy).setOnClickListener(view -> copyCode());
        findViewById(R.id.yka_export_save).setOnClickListener(view -> {
            if(requireCode()) {
                mSaveFormat = mSelectedFormat;
                mSaveCode.launch("YKAPhone-" + mSaveFormat + ".txt");
            }
        });
        findViewById(R.id.yka_export_share).setOnClickListener(view -> shareCode());
        findViewById(R.id.yka_export_qr).setOnClickListener(view -> showQr());

        setImportEnabled(false);
        setC2FormatEnabled(false);
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_export_initializing);

        mInputSession = new ViewModelProvider(this).get(InputSession.class);
        if(savedInstanceState != null) {
            String inputUri = savedInstanceState.getString(STATE_IMPORT_URI);
            mInputSession.restore(savedInstanceState.getString(STATE_IMPORT_KEY),
                    inputUri == null ? null : Uri.parse(inputUri));
        }
        mInputSession.selection.observe(this, this::showManualInput);
        if(mInputSession.key != null)
            return;
        Intent capture = getIntent();
        String initialJson = capture.getStringExtra(EXTRA_CANONICAL_JSON);
        if(initialJson != null && !initialJson.isBlank()) {
            String source = capture.getStringExtra(EXTRA_SOURCE_NAME);
            ArrayList<String> warnings = capture.getStringArrayListExtra(EXTRA_WARNINGS);
            if(warnings != null)
                mWarnings = new ArrayList<>(warnings);
            String accountId = capture.getStringExtra(EXTRA_ACCOUNT_ID);
            if(accountId != null)
                mAccountId = accountId;
            showInput(initialJson);
            processInput(initialJson, displaySource(source), capture, null);
        } else {
            showInput("");
            setImportEnabled(true);
            mStatus.setText(R.string.yka_export_waiting);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        String entered = mInput.getText().toString();
        mInputSession.draft = mDisplayedInput.equals(entered) ? null : entered;
        outState.putString(STATE_IMPORT_KEY, mInputSession.key);
        if(mInputSession.pendingUri != null)
            outState.putString(STATE_IMPORT_URI, mInputSession.pendingUri.toString());
        outState.putString(STATE_FORMAT, mSelectedFormat);
        outState.putString(STATE_SAVE_FORMAT, mSaveFormat);
        if(mSaveUri != null)
            outState.putString(STATE_SAVE_URI, mSaveUri.toString());
    }

    @Override
    protected void onDestroy() {
        mWorker.shutdownNow();
        super.onDestroy();
    }

    @Nullable
    private YkaConfigDictionaryPairStore.Snapshot catalogPair(@Nullable Intent capture) {
        YkaConfigDictionaryPairStore store = YkaConfigDictionaryPairStore.open(this);
        String configId = capture == null ? null : capture.getStringExtra(EXTRA_CONFIG_ID);
        if(configId == null || configId.isBlank())
            return store.snapshot();
        return store.findExact(configId, capture.getLongExtra(EXTRA_CONFIG_VERSION, 0),
                capture.getStringExtra(EXTRA_CONFIG_PAYLOAD_SHA256),
                capture.getStringExtra(EXTRA_DICTIONARY_ID),
                capture.getLongExtra(EXTRA_DICTIONARY_VERSION, 0),
                capture.getStringExtra(EXTRA_DICTIONARY_PAYLOAD_SHA256));
    }

    private void loadJson(Uri uri) {
        if(uri != null)
            mInputSession.chooseFile(uri);
    }

    private void importClipboard() {
        String value = mInput.getText().toString();
        if(value.isBlank() || value.equals(mDisplayedInput))
            value = YkaClipboard.readText(this);
        if(value == null || value.isBlank()) {
            Utils.showToastLong(this, R.string.yka_export_clipboard_empty);
            return;
        }
        mInputSession.paste(value, getString(R.string.yka_export_pasted_source));
    }

    private void showManualInput(InputSelection input) {
        mWarnings.clear();
        mAccountId = "";
        if(input.text != null || input.error != null)
            mInputSession.pendingUri = null;
        String source = displaySource(input.source);
        if(input.error != null) {
            showInput("");
            showProcessingError(++mImportGeneration, source, input.error);
        } else if(input.text == null) {
            ++mImportGeneration;
            beginProcessing(source);
        } else {
            showInput(input.showInEditor ? input.text : "");
            processInput(input.text, source, null, input.pair);
        }
    }

    private String displaySource(@Nullable String source) {
        return source == null || source.isBlank()
                ? getString(R.string.yka_export_generated_source) : source;
    }

    private void showInput(String text) {
        mDisplayedInput = text;
        mInput.setText(mInputSession.draft == null ? text : mInputSession.draft);
    }

    private void processInput(String input, String source, @Nullable Intent capture,
                              @Nullable YkaConfigDictionaryPairStore.Snapshot manualPair) {
        int generation = ++mImportGeneration;
        beginProcessing(source);
        mWorker.execute(() -> {
            try {
                YkaConfigDictionaryPairStore.Snapshot pair = manualPair;
                String catalogError = capture == null
                        ? "verified C2 configuration is unavailable"
                        : "the matching C2 configuration/dictionary generation is unavailable";
                try {
                    if(capture != null)
                        pair = catalogPair(capture);
                } catch(RuntimeException error) {
                    catalogError = safeMessage(error);
                }
                YkaC1Dictionary dictionary = pair == null ? null : pair.dictionary();
                YkaCompactCodec.Catalog catalog = pair == null ? null : pair.catalog();
                if(dictionary == null && capture == null && !YkaExportCodec.isRawJsonInput(input)) {
                    // A retained C2 wire may still be readable via its embedded catalog ID.
                    // Keep its raw JSON available without encoding against a different catalog.
                    try {
                        dictionary = YkaConfigDictionaryPairStore.open(this).snapshot().dictionary();
                    } catch(RuntimeException ignored) {
                        // The decoder reports that this C2 input requires a dictionary.
                    }
                }
                String decoded = YkaExportCodec.decodeTransportWithDictionary(input, dictionary);
                CodeSet codes = buildCodes(decoded, catalog);
                String c2UnavailableReason = catalog == null ? catalogError : codes.c2Error;
                int canonicalBytes = codes.canonical.getBytes(StandardCharsets.UTF_8).length;
                String canonicalSha256 = YkaExportCodec.sha256Utf8(codes.canonical);
                postToUi(() -> {
                    if(generation == mImportGeneration)
                        renderCodes(codes, source, canonicalBytes, canonicalSha256,
                                c2UnavailableReason);
                });
            } catch(Exception error) {
                showProcessingError(generation, source, error);
            }
        });
    }

    private void beginProcessing(String source) {
        mSource.setText(source);
        mStatus.setText(R.string.yka_export_processing);
        mOutput.setText("");
        clearCodes();
        setC2FormatEnabled(false);
        setImportEnabled(false);
        setActionsEnabled(false);
    }

    private void renderCodes(CodeSet codes, String source, int canonicalBytes,
                             String canonicalSha256, String c2UnavailableReason) {
        mCanonical = codes.canonical;
        mC2Base64 = codes.c2Base64;
        setC2FormatEnabled(c2UnavailableReason == null);
        if(c2UnavailableReason != null)
            mSelectedFormat = "JSON";
        ((MaterialButtonToggleGroup)findViewById(R.id.yka_export_format)).check(
                "C2".equals(mSelectedFormat)
                        ? R.id.yka_export_format_c2 : R.id.yka_export_format_json);
        mSource.setText(source);
        if(c2UnavailableReason == null) {
            mReadyStatus = getString(R.string.yka_export_ready,
                    canonicalBytes, codes.c2Base64.length());
        } else {
            mReadyStatus = getString(R.string.yka_export_ready_json_only,
                    canonicalBytes, c2UnavailableReason);
        }
        if(!mWarnings.isEmpty())
            mReadyStatus += "\n" + getString(R.string.yka_export_warnings,
                    String.join("\n", mWarnings));
        String account = mAccountId.isBlank()
                ? getString(R.string.yka_export_account_unbound) : mAccountId;
        mReadyStatus += "\n" + getString(R.string.yka_export_consistency,
                account, canonicalSha256);
        showSelectedCode();
        restoreReady();
        if(mSaveUri != null)
            saveCode(mSaveUri);
    }

    static CodeSet buildCodes(String json, YkaCompactCodec.Catalog catalog) {
        String canonical = YkaExportCodec.canonicalizeJsonText(json, false);
        JsonArray rows = YkaWechatImport.parseImportRows(canonical);
        if(catalog == null) {
            return new CodeSet(canonical, "",
                    "verified C2 compact catalog is unavailable");
        }
        try {
            YkaCompactCodec.Projection projected = YkaCompactCodec.projectRows(rows, catalog);
            byte[] wire = projected.encode();
            if(!projected.canonicalJson().equals(YkaCompactCodec.decode(wire, catalog)))
                throw new YkaTransportException("C2 self-check failed");
            String c2Base64 = YkaExportCodec.encodeBase64(wire);
            if(!java.util.Arrays.equals(wire, YkaExportCodec.decodeBase64(c2Base64)))
                throw new YkaTransportException("C2 Base64 self-check failed");
            return new CodeSet(canonical, c2Base64, null);
        } catch(RuntimeException error) {
            return new CodeSet(canonical, "", safeMessage(error));
        }
    }

    private void showProcessingError(int generation, String source, Throwable error) {
        postToUi(() -> {
            if(generation != mImportGeneration)
                return;
            clearCodes();
            mSaveUri = null;
            mSaveFormat = null;
            mSource.setText(source);
            mStatus.setText(getString(R.string.yka_export_failed, safeMessage(error)));
            mOutput.setText("");
            setImportEnabled(true);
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
        if(uri == null) {
            mSaveFormat = null;
            mSaveUri = null;
            return;
        }
        if(mCanonical.isEmpty()) {
            mSaveUri = uri;
            return;
        }
        String code = "C2".equals(mSaveFormat) ? mC2Base64 : mCanonical;
        mSaveFormat = null;
        mSaveUri = null;
        if(code.isEmpty()) {
            Utils.showToastLong(this, R.string.yka_export_choose_first);
            return;
        }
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
                    setImportEnabled(true);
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
                    setImportEnabled(true);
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
        return "C2".equals(mSelectedFormat) ? mC2Base64 : mCanonical;
    }

    private void showSelectedCode() {
        mOutput.setText(selectedCode());
    }

    private void clearCodes() {
        mCanonical = "";
        mC2Base64 = "";
        mReadyStatus = "";
    }

    private void setBusy(int status) {
        mStatus.setText(status);
        setImportEnabled(false);
        setActionsEnabled(false);
    }

    private void restoreReady() {
        mStatus.setText(mReadyStatus);
        setImportEnabled(true);
        setActionsEnabled(true);
    }

    private void setActionsEnabled(boolean enabled) {
        int[] ids = {R.id.yka_export_copy, R.id.yka_export_save,
                R.id.yka_export_share, R.id.yka_export_qr};
        for(int id : ids)
            findViewById(id).setEnabled(enabled);
    }

    private void setImportEnabled(boolean enabled) {
        findViewById(R.id.yka_export_open).setEnabled(enabled);
        findViewById(R.id.yka_export_paste).setEnabled(enabled);
    }

    private void setC2FormatEnabled(boolean enabled) {
        findViewById(R.id.yka_export_format_c2).setEnabled(enabled);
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
                throw new IOException(limit == YkaExportCodec.MAX_JSON_BYTES
                        ? YkaExportCodec.RAW_JSON_SIZE_ERROR : "import text exceeds the size limit");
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

    /**
     * A manual selection survives Activity recreation in memory. Only its private cache
     * reference is saved in the Activity state; successful inputs can also be read after
     * process death. The store owns only the current manual selection for each open screen.
     */
    public static final class InputSession extends AndroidViewModel {
        private final ExecutorService worker = Executors.newSingleThreadExecutor();
        private final MutableLiveData<InputSelection> selection = new MutableLiveData<>();
        private String key;
        private Uri pendingUri;
        private String draft;

        public InputSession(Application application) {
            super(application);
        }

        private void chooseFile(Uri uri) {
            select(null, uri, null);
        }

        private void paste(String text, String source) {
            select(text, null, source);
        }

        private void select(@Nullable String pasted, @Nullable Uri uri, @Nullable String source) {
            String previous = key;
            String next = UUID.randomUUID().toString();
            key = next;
            pendingUri = uri;
            draft = null;
            selection.setValue(InputSelection.pending(source));
            worker.execute(() -> {
                try {
                    prepareSelection(next, pasted, uri, source);
                } finally {
                    if(previous != null)
                        cacheFile(previous).delete();
                }
            });
        }

        private void prepareSelection(String id, @Nullable String pasted,
                                      @Nullable Uri uri, @Nullable String source) {
            String resolvedSource = source;
            try {
                String text = pasted;
                if(uri != null) {
                    Context app = getApplication();
                    Utils.UriStat stat = Utils.getUriStat(app, uri);
                    resolvedSource = stat != null && stat.name != null
                            ? stat.name : uri.getLastPathSegment();
                    try(InputStream stream = app.getContentResolver().openInputStream(uri)) {
                        if(stream == null)
                            throw new IOException("content provider returned no stream");
                        text = decodeUtf8(readBounded(stream, YkaExportCodec.MAX_JSON_BYTES));
                    }
                }
                YkaConfigDictionaryPairStore.Snapshot pair = null;
                try {
                    pair = YkaConfigDictionaryPairStore.open(getApplication()).snapshot();
                } catch(RuntimeException ignored) {
                    // Raw JSON conversion remains available without a verified pair.
                }
                InputSelection input = new InputSelection(text, resolvedSource, uri == null, pair, null);
                writeSelection(id, input);
                selection.postValue(input);
            } catch(Exception error) {
                selection.postValue(InputSelection.failed(resolvedSource, error));
            }
        }

        private void restore(@Nullable String savedKey, @Nullable Uri uri) {
            if(key != null || savedKey == null)
                return;
            key = UUID.fromString(savedKey).toString();
            String current = key;
            pendingUri = uri;
            selection.setValue(InputSelection.pending(null));
            worker.execute(() -> {
                try(DataInputStream input = new DataInputStream(cacheFile(current).openRead())) {
                    String source = input.readUTF();
                    boolean showInEditor = input.readBoolean();
                    YkaConfigDictionaryPairStore.Snapshot pair = readPair(input);
                    String text = decodeUtf8(readBounded(input, YkaExportCodec.MAX_BASE64_CHARACTERS));
                    selection.postValue(new InputSelection(text, source, showInEditor, pair, null));
                } catch(FileNotFoundException missing) {
                    if(uri != null)
                        prepareSelection(current, null, uri, null);
                    else
                        selection.postValue(InputSelection.failed(null, missing));
                } catch(Exception error) {
                    selection.postValue(InputSelection.failed(null, error));
                }
            });
        }

        private YkaConfigDictionaryPairStore.Snapshot readPair(DataInputStream input)
                throws IOException {
            if(!input.readBoolean())
                return null;
            String configId = input.readUTF();
            long configVersion = input.readLong();
            String configSha = input.readUTF();
            String dictionaryId = input.readUTF();
            long dictionaryVersion = input.readLong();
            String dictionarySha = input.readUTF();
            try {
                return YkaConfigDictionaryPairStore.open(getApplication()).findExact(
                        configId, configVersion, configSha,
                        dictionaryId, dictionaryVersion, dictionarySha);
            } catch(RuntimeException ignored) {
                return null;
            }
        }

        private static void writePair(DataOutputStream output,
                                      @Nullable YkaConfigDictionaryPairStore.Snapshot pair)
                throws IOException {
            output.writeBoolean(pair != null);
            if(pair == null)
                return;
            YkaConfigBundle config = pair.config();
            YkaC1Dictionary dictionary = pair.dictionary();
            output.writeUTF(config.configId());
            output.writeLong(config.configVersion());
            output.writeUTF(config.signedPayloadSha256());
            output.writeUTF(dictionary.dictionaryId());
            output.writeLong(dictionary.dictionaryVersion());
            output.writeUTF(dictionary.payloadSha());
        }

        private AtomicFile cacheFile(String id) {
            return new AtomicFile(new File(getApplication().getCacheDir(),
                    "yka-import-" + id + ".tmp"));
        }

        private void writeSelection(String id, InputSelection input) throws IOException {
            if(YkaExportCodec.isRawJsonInput(input.text))
                YkaExportCodec.requireRawJsonSize(input.text);
            byte[] payload = input.text.getBytes(StandardCharsets.UTF_8);
            if(payload.length > YkaExportCodec.MAX_BASE64_CHARACTERS)
                throw new IOException("import text exceeds the size limit");
            AtomicFile file = cacheFile(id);
            FileOutputStream stream = file.startWrite();
            try {
                DataOutputStream output = new DataOutputStream(stream);
                String source = input.source == null ? "" : input.source;
                output.writeUTF(source.substring(0, Math.min(source.length(), 1024)));
                output.writeBoolean(input.showInEditor);
                writePair(output, input.pair);
                output.write(payload);
                file.finishWrite(stream);
            } catch(IOException | RuntimeException error) {
                file.failWrite(stream);
                throw error;
            }
        }

        @Override
        protected void onCleared() {
            String current = key;
            if(current != null)
                worker.execute(() -> cacheFile(current).delete());
            worker.shutdown();
        }
    }

    private static final class InputSelection {
        final String text;
        final String source;
        final boolean showInEditor;
        final YkaConfigDictionaryPairStore.Snapshot pair;
        final Throwable error;

        InputSelection(String text, String source, boolean showInEditor,
                       YkaConfigDictionaryPairStore.Snapshot pair, Throwable error) {
            this.text = text;
            this.source = source;
            this.showInEditor = showInEditor;
            this.pair = pair;
            this.error = error;
        }

        static InputSelection pending(String source) {
            return new InputSelection(null, source, false, null, null);
        }

        static InputSelection failed(String source, Throwable error) {
            return new InputSelection(null, source, false, null, error);
        }
    }

    static final class CodeSet {
        final String canonical;
        final String c2Base64;
        final String c2Error;

        CodeSet(String canonical, String c2Base64, String c2Error) {
            this.canonical = canonical;
            this.c2Base64 = c2Base64;
            this.c2Error = c2Error;
        }
    }
}
