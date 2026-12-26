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
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.yka.business.YkaAccountFacts;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.android.material.checkbox.MaterialCheckBox;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import androidmads.library.qrgenearator.QRGContents;
import androidmads.library.qrgenearator.QRGEncoder;

/** Unified export screen: raw data, Lizhi import code, and Miaomiao backup. */
public final class YkaDataExportActivity extends AppCompatActivity {
    private static final String EXTRA_CANONICAL_JSON = "yka.data_export.canonical_json";
    private static final String EXTRA_CANONICAL_URI = "yka.data_export.canonical_uri";
    private static final String EXTRA_RETAINED_C2 = "yka.data_export.retained_c2";
    private static final String EXTRA_RETAINED_C2_URI = "yka.data_export.retained_c2_uri";
    private static final String EXTRA_REPORT_URI = "yka.data_export.report_uri";
    private static final String EXTRA_REPORT_ERROR = "yka.data_export.report_error";
    private static final String EXTRA_SOURCE_NAME = "yka.data_export.source_name";
    private static final String EXTRA_WARNINGS = "yka.data_export.warnings";
    private static final String EXTRA_ACCOUNT_ID = "yka.data_export.account_id";
    private static final String EXTRA_CONFIG_ID = "yka.data_export.config_id";
    private static final String EXTRA_CONFIG_VERSION = "yka.data_export.config_version";
    private static final String EXTRA_CONFIG_PAYLOAD_SHA256 =
            "yka.data_export.config_payload_sha256";
    private static final String EXTRA_DICTIONARY_ID = "yka.data_export.dictionary_id";
    private static final String EXTRA_DICTIONARY_VERSION = "yka.data_export.dictionary_version";
    private static final String EXTRA_DICTIONARY_PAYLOAD_SHA256 =
            "yka.data_export.dictionary_payload_sha256";

    private static final String STATE_KIND = "data_export.kind";
    private static final String STATE_SUB = "data_export.sub";
    private static final String KIND_RAW = "RAW";
    private static final String KIND_LIZHI = "LIZHI";
    private static final String KIND_MIAOMIAO = "MIAOMIAO";
    private static final String SUB_JSON = "JSON";
    private static final String SUB_C2 = "C2";
    private static final int MAX_REPORT_BYTES = 32 * 1024 * 1024;
    private static final int MAX_QR_UTF8_BYTES = 2800;
    // Raw data can reach hundreds of kilobytes on one line, too much for a text view to lay out.
    static final int MAX_PREVIEW_CHARS = 20_000;
    private static final Gson GSON = new GsonBuilder()
            .serializeNulls().disableHtmlEscaping().create();

    private final ExecutorService mWorker = Executors.newSingleThreadExecutor();
    // The system adds .txt to a .json name that is saved as plain text.
    private final ActivityResultLauncher<String> mSaveText = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("text/plain"), this::saveOutput);
    private final ActivityResultLauncher<String> mSaveJson = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/json"), this::saveOutput);
    private final ActivityResultLauncher<String[]> mPickWebCatalog = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::onCatalogPicked);

    private MaterialButtonToggleGroup mKindGroup;
    private MaterialButtonToggleGroup mFormatGroup;
    private MaterialCheckBox mRechargeBox;
    private MaterialCheckBox mMiaomiaoRechargeBox;
    private MaterialButton mCatalogButton;
    private MaterialButton mCatalogResetButton;
    private TextView mSource;
    private TextView mStatus;
    private TextView mOutput;
    private String mSelectedKind = KIND_LIZHI;
    private String mSelectedSub = SUB_JSON;
    private boolean mUpdatingSelection;
    private boolean mLoaded;
    private Loaded mData = new Loaded();
    private ArrayList<String> mWarnings = new ArrayList<>();
    private String mAccountId = "";
    private String mSaveKind;
    private String mSaveSub;
    private AlertDialog mQrDialog;

    public static Intent createIntent(Context context, String canonicalJson, String retainedC2,
                                      @Nullable JsonObject report, String sourceName,
                                      @Nullable ArrayList<String> warnings, String accountId,
                                      String configId, long configVersion,
                                      String configPayloadSha, String dictionaryId,
                                      long dictionaryVersion, String dictionaryPayloadSha) {
        String canonical = canonicalJson == null ? "" : canonicalJson;
        String c2 = retainedC2 == null ? "" : retainedC2;
        Intent intent = new Intent(context, YkaDataExportActivity.class);
        if(YkaClipboard.fitsInline(canonical.length() + c2.length())) {
            intent.putExtra(EXTRA_CANONICAL_JSON, canonical);
            intent.putExtra(EXTRA_RETAINED_C2, c2);
        } else {
            try {
                intent.putExtra(EXTRA_CANONICAL_URI,
                        YkaShareFiles.write(context, "YKAPhone-handoff-", ".json",
                                writer -> writer.write(canonical)).toString());
                if(!c2.isEmpty())
                    intent.putExtra(EXTRA_RETAINED_C2_URI,
                            YkaShareFiles.write(context, "YKAPhone-handoff-c2-", ".txt",
                                    writer -> writer.write(c2)).toString());
            } catch(IOException error) {
                throw new IllegalStateException("cannot stage export data", error);
            }
        }
        if(report != null) {
            try {
                intent.putExtra(EXTRA_REPORT_URI,
                        YkaShareFiles.write(context, "YKAPhone-report-", ".json",
                                writer -> GSON.toJson(report, writer)).toString());
            } catch(IOException error) {
                // The import code must stay reachable when only the report cannot be staged.
                intent.putExtra(EXTRA_REPORT_ERROR, safeMessage(error));
            }
        }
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

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.yka_data_export_activity);
        setTitle(R.string.yka_data_export_title);

        mSource = findViewById(R.id.yka_data_export_source);
        mStatus = findViewById(R.id.yka_data_export_status);
        mOutput = findViewById(R.id.yka_data_export_output);
        mKindGroup = findViewById(R.id.yka_data_export_kind);
        mFormatGroup = findViewById(R.id.yka_data_export_format);
        mRechargeBox = findViewById(R.id.yka_data_export_recharge);
        mMiaomiaoRechargeBox = findViewById(R.id.yka_data_export_miaomiao_recharge);
        mCatalogButton = findViewById(R.id.yka_data_export_catalog);
        mCatalogResetButton = findViewById(R.id.yka_data_export_catalog_reset);
        if(savedInstanceState != null) {
            mSelectedKind = savedInstanceState.getString(STATE_KIND, KIND_LIZHI);
            mSelectedSub = savedInstanceState.getString(STATE_SUB, SUB_JSON);
        }
        Intent intent = getIntent();
        mWarnings = intent.getStringArrayListExtra(EXTRA_WARNINGS);
        if(mWarnings == null) mWarnings = new ArrayList<>();
        String account = intent.getStringExtra(EXTRA_ACCOUNT_ID);
        mAccountId = account == null ? "" : account;
        String source = intent.getStringExtra(EXTRA_SOURCE_NAME);
        mSource.setText(source == null || source.isBlank()
                ? getString(R.string.yka_export_generated_source) : source);

        mKindGroup.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if(!isChecked || mUpdatingSelection) return;
            mSelectedKind = kindOf(checkedId);
            showSelected();
        });
        mFormatGroup.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if(!isChecked || mUpdatingSelection) return;
            mSelectedSub = checkedId == R.id.yka_data_export_format_c2 ? SUB_C2 : SUB_JSON;
            showSelected();
        });
        // Off again whenever the page opens: sharing one's purchases is a choice of the moment.
        mRechargeBox.setOnCheckedChangeListener((box, checked) -> showSelected());
        mMiaomiaoRechargeBox.setOnCheckedChangeListener((box, checked) -> showSelected());
        findViewById(R.id.yka_data_export_copy).setOnClickListener(view -> copyOutput());
        findViewById(R.id.yka_data_export_save).setOnClickListener(view -> {
            if(requireOutput()) {
                mSaveKind = mSelectedKind;
                mSaveSub = effectiveSub();
                (outputMime(mSaveKind, mSaveSub).equals("text/plain") ? mSaveText : mSaveJson)
                        .launch(outputFileName(mSaveKind, mSaveSub));
            }
        });
        findViewById(R.id.yka_data_export_share).setOnClickListener(view -> shareOutput());
        findViewById(R.id.yka_data_export_qr).setOnClickListener(view -> showQr());
        findViewById(R.id.yka_data_export_import).setOnClickListener(view ->
                startActivity(new Intent(this, YkaExportActivity.class)));
        mCatalogButton.setOnClickListener(view -> mPickWebCatalog.launch(
                new String[]{"*/*"}));
        mCatalogResetButton.setOnClickListener(view -> restoreBundledCatalog());

        setKindButtonState(false, false, false);
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_data_export_processing);
        loadInBackground();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putString(STATE_KIND, mSelectedKind);
        outState.putString(STATE_SUB, mSelectedSub);
    }

    @Override
    protected void onDestroy() {
        mWorker.shutdownNow();
        if(mQrDialog != null) mQrDialog.dismiss();
        super.onDestroy();
    }

    private void loadInBackground() {
        Intent intent = getIntent();
        mWorker.execute(() -> {
            Loaded loaded = new Loaded();
            loaded.reportError = intent.getStringExtra(EXTRA_REPORT_ERROR);
            boolean hasReport = intent.getStringExtra(EXTRA_REPORT_URI) != null;
            YkaConfigDictionaryPairStore.Snapshot pair = null;
            try {
                pair = catalogPair(intent);
            } catch(Exception ignored) {
                // Raw data can still be produced without the compact catalog.
            }
            try {
                String canonical = readStagedText(intent, EXTRA_CANONICAL_JSON,
                        EXTRA_CANONICAL_URI, YkaExportCodec.MAX_JSON_BYTES);
                String c2 = readStagedText(intent, EXTRA_RETAINED_C2,
                        EXTRA_RETAINED_C2_URI, YkaExportCodec.MAX_BASE64_CHARACTERS);
                if(!canonical.isEmpty() && c2.isEmpty() && pair != null
                        && pair.catalog() != null) {
                    YkaExportActivity.CodeSet codes = YkaExportActivity.buildCodes(canonical,
                            pair.catalog(), pair.dictionary().exportFormatVersion(), null);
                    canonical = codes.canonical;
                    c2 = codes.c2Base64 == null ? "" : codes.c2Base64;
                    loaded.c2Error = codes.c2Error;
                }
                loaded.canonical = canonical;
                loaded.c2 = c2;
                loaded.canonicalBytes = canonical.getBytes(StandardCharsets.UTF_8).length;
                loaded.canonicalSha256 = YkaExportCodec.sha256Utf8(canonical);
            } catch(Exception error) {
                loaded.lizhiError = safeMessage(error);
            }
            if(hasReport) {
                try {
                    String reportJson = readText(Uri.parse(intent.getStringExtra(EXTRA_REPORT_URI)),
                            MAX_REPORT_BYTES);
                    JsonObject report = JsonParser.parseString(reportJson).getAsJsonObject();
                    JsonObject raw = YkaRawExport.build(report);
                    YkaAccountExport account = new YkaAccountExport(readAsset(
                            YkaAccountExport.TABLES_ASSET));
                    JsonObject items = account.items(report);
                    if(items != null) {
                        raw.add("items", items);
                        loaded.items = items;
                    }
                    JsonObject recharge = account.recharge(report);
                    if(recharge != null) {
                        JsonObject withRecharge = raw.deepCopy();
                        withRecharge.add("recharge", recharge);
                        loaded.rawWithRecharge = YkaRawExport.toJson(withRecharge);
                        loaded.rechargePackages = recharge.getAsJsonObject("packages")
                                .getAsJsonArray("bought").size();
                    }
                    loaded.raw = YkaRawExport.toJson(raw);
                    JsonArray fashions = raw.getAsJsonObject("wardrobe")
                            .getAsJsonArray("fashions");
                    JsonArray diy = raw.getAsJsonObject("wardrobe")
                            .getAsJsonArray("diy_instances");
                    loaded.rawFashions = fashions == null ? 0 : fashions.size();
                    loaded.rawDiy = diy == null ? 0 : diy.size();
                    JsonArray draws = raw.getAsJsonObject("gacha").getAsJsonArray("draws");
                    loaded.rawDraws = draws == null ? 0 : draws.size();
                    JsonArray photos = raw.getAsJsonObject("photo").getAsJsonArray("photo_ids");
                    JsonArray photoDecos = raw.getAsJsonObject("photo")
                            .getAsJsonArray("photo_decos");
                    loaded.rawPhotos = photos == null ? 0 : photos.size();
                    loaded.rawPhotoDecos = photoDecos == null ? 0 : photoDecos.size();
                    JsonArray shot = raw.getAsJsonObject("shot_src")
                            .getAsJsonArray("owned_lock_ids");
                    loaded.rawShots = shot == null ? 0 : shot.size();
                    loaded.incomplete = YkaRawExport.incompleteSections(raw);
                    try {
                        YkaMiaomiaoCatalog catalog = YkaMiaomiaoCatalog.load(this);
                        if(catalog == null) {
                            loaded.miaomiaoNeedsCatalog = true;
                        } else {
                            loaded.catalogImported = catalog.imported;
                            loaded.catalogDate = catalog.date;
                            loaded.catalogLacksItems =
                                    !catalog.hasDecoIds || !catalog.hasRechargeIds;
                            if(catalog.imported) {
                                YkaMiaomiaoCatalog bundled = YkaMiaomiaoCatalog.bundled(this);
                                loaded.bundledCatalogDate = bundled == null ? null : bundled.date;
                            }
                            // One time for both backups: they differ in the recharge entries only.
                            long now = System.currentTimeMillis();
                            YkaMiaomiaoExport.Result result = convertMiaomiao(
                                    raw, pair, catalog.json, now);
                            loaded.miaomiao = result.json;
                            loaded.miaomiaoStats = result;
                            loaded.miaomiaoBytes =
                                    result.json.getBytes(StandardCharsets.UTF_8).length;
                            if(!loaded.rawWithRecharge.isEmpty() && catalog.hasRechargeIds) {
                                JsonObject withRecharge = JsonParser.parseString(
                                        loaded.rawWithRecharge).getAsJsonObject();
                                YkaMiaomiaoExport.Result with =
                                        convertMiaomiao(withRecharge, pair, catalog.json, now);
                                loaded.miaomiaoWithRecharge = with.json;
                                loaded.miaomiaoWithRechargeStats = with;
                                loaded.miaomiaoWithRechargeBytes =
                                        with.json.getBytes(StandardCharsets.UTF_8).length;
                            }
                        }
                    } catch(Exception error) {
                        loaded.miaomiaoError = safeMessage(error);
                    }
                } catch(Exception error) {
                    loaded.reportError = safeMessage(error);
                    loaded.rawError = loaded.reportError;
                    loaded.miaomiaoError = loaded.reportError;
                }
            }
            postToUi(() -> renderLoaded(loaded, hasReport));
        });
    }

    private void renderLoaded(Loaded loaded, boolean hasReport) {
        if(isFinishing() || isDestroyed())
            return;
        loaded.hasReportHint = hasReport;
        mData = loaded;
        mLoaded = true;
        boolean rawOk = !loaded.raw.isEmpty();
        boolean lizhiOk = !loaded.canonical.isEmpty();
        setKindButtonState(rawOk, lizhiOk, hasReport);
        if(!isKindAvailable(mSelectedKind)) {
            if(lizhiOk) mSelectedKind = KIND_LIZHI;
            else if(rawOk) mSelectedKind = KIND_RAW;
            else if(hasReport) mSelectedKind = KIND_MIAOMIAO;
        }
        if(!hasReport) {
            mSelectedKind = KIND_LIZHI;
        }
        if(SUB_C2.equals(mSelectedSub) && loaded.c2.isEmpty())
            mSelectedSub = SUB_JSON;
        mUpdatingSelection = true;
        mKindGroup.check(kindId(mSelectedKind));
        mFormatGroup.check(SUB_C2.equals(mSelectedSub)
                ? R.id.yka_data_export_format_c2 : R.id.yka_data_export_format_json);
        mUpdatingSelection = false;
        showSelected();
    }

    private void showSelected() {
        if(!mLoaded)
            return;
        boolean isLizhi = KIND_LIZHI.equals(mSelectedKind);
        mFormatGroup.setVisibility(isLizhi
                ? android.view.View.VISIBLE : android.view.View.GONE);
        mRechargeBox.setVisibility(KIND_RAW.equals(mSelectedKind)
                && !mData.rawWithRecharge.isEmpty() ? View.VISIBLE : View.GONE);
        mMiaomiaoRechargeBox.setVisibility(KIND_MIAOMIAO.equals(mSelectedKind)
                && !mData.miaomiaoWithRecharge.isEmpty() ? View.VISIBLE : View.GONE);
        showCatalogButtons();
        String text = selectedOutput();
        mOutput.setText(preview(text));
        mStatus.setText(statusForSelected());
        setActionsEnabled(!text.isEmpty());
    }

    static String preview(String text) {
        if(text.length() <= MAX_PREVIEW_CHARS)
            return text;
        int end = MAX_PREVIEW_CHARS;
        if(Character.isHighSurrogate(text.charAt(end - 1))) end--;
        return text.substring(0, end);
    }

    private String statusForSelected() {
        StringBuilder text = new StringBuilder(kindStatus());
        if(!mWarnings.isEmpty())
            text.append('\n').append(getString(R.string.yka_export_warnings,
                    String.join("\n", mWarnings)));
        String incomplete = incompleteNames();
        if(!incomplete.isEmpty())
            text.append('\n').append(getString(R.string.yka_data_export_incomplete, incomplete));
        int length = selectedOutput().length();
        if(length > MAX_PREVIEW_CHARS)
            text.append('\n').append(getString(R.string.yka_data_export_preview,
                    MAX_PREVIEW_CHARS, length));
        return text.toString();
    }

    /** Names the parts of the selected output in which a missing entry proves nothing. */
    private String incompleteNames() {
        if(KIND_LIZHI.equals(mSelectedKind))
            return "";
        ArrayList<String> names = new ArrayList<>();
        for(String section : mData.incomplete) {
            switch(section) {
                case YkaRawExport.SECTION_WARDROBE:
                    names.add(getString(R.string.yka_data_export_section_wardrobe)); break;
                case YkaRawExport.SECTION_GACHA:
                    names.add(getString(R.string.yka_data_export_section_gacha)); break;
                case YkaRawExport.SECTION_SHOT_SRC:
                    names.add(getString(R.string.yka_data_export_section_shot_src)); break;
                case YkaRawExport.SECTION_PHOTO:
                    // Miaomiao does not use the photo list.
                    if(KIND_RAW.equals(mSelectedKind))
                        names.add(getString(R.string.yka_data_export_section_photo));
                    break;
                default: break;
            }
        }
        return String.join(" · ", names);
    }

    private String kindStatus() {
        if(KIND_RAW.equals(mSelectedKind)) {
            if(!mData.raw.isEmpty()) {
                return getString(R.string.yka_data_export_raw_ready, selectedOutput()
                        .getBytes(StandardCharsets.UTF_8).length,
                        mData.rawFashions, mData.rawDiy, mData.rawDraws,
                        mData.rawPhotos, mData.rawPhotoDecos, mData.rawShots)
                        + itemStatus() + reportErrorSuffix();
            }
            return getString(R.string.yka_data_export_raw_failed,
                    mData.rawError == null ? "unavailable" : mData.rawError);
        }
        if(KIND_MIAOMIAO.equals(mSelectedKind)) {
            String catalog = catalogStatus();
            if(mData.miaomiaoStats != null && !mData.miaomiao.isEmpty()) {
                boolean withRecharge = mMiaomiaoRechargeBox.isChecked()
                        && mData.miaomiaoWithRechargeStats != null;
                YkaMiaomiaoExport.Result r = withRecharge
                        ? mData.miaomiaoWithRechargeStats : mData.miaomiaoStats;
                int bytes = withRecharge
                        ? mData.miaomiaoWithRechargeBytes : mData.miaomiaoBytes;
                String text = getString(R.string.yka_data_export_miaomiao_ready, bytes,
                        r.banners, r.sets, r.parts, r.done, r.dye, r.qh, r.tz, r.bg,
                        r.gal, r.deco);
                if(withRecharge)
                    text += "\n" + getString(
                            R.string.yka_data_export_miaomiao_recharge_included, r.recharge);
                return text + itemGaps() + catalog + reportErrorSuffix();
            }
            if(mData.miaomiaoNeedsCatalog && mData.miaomiaoError == null) {
                return getString(R.string.yka_data_export_miaomiao_catalog_needed)
                        + reportErrorSuffix();
            }
            return getString(R.string.yka_data_export_miaomiao_failed,
                    mData.miaomiaoError == null ? "unavailable" : mData.miaomiaoError)
                    + catalog + reportErrorSuffix();
        }
        String text;
        if(mData.canonical.isEmpty()) {
            text = getString(R.string.yka_export_failed,
                    mData.lizhiError == null ? "unavailable" : mData.lizhiError)
                    + reportErrorSuffix();
        } else if(mData.c2.isEmpty()) {
            text = getString(R.string.yka_data_export_lizhi_json_only, mData.canonicalBytes)
                    + (mData.c2Error == null || mData.c2Error.isBlank()
                    ? "" : "\n" + mData.c2Error) + reportErrorSuffix();
        } else {
            text = getString(R.string.yka_export_ready, mData.canonicalBytes,
                    mData.c2.length()) + reportErrorSuffix();
        }
        if(!mData.canonical.isEmpty()) {
            String account = mAccountId.isBlank()
                    ? getString(R.string.yka_export_account_unbound) : mAccountId;
            text += "\n" + getString(R.string.yka_export_consistency,
                    account, mData.canonicalSha256);
        }
        if(mData.reportError == null && !mData.hasReportHint)
            text += "\n" + getString(R.string.yka_data_export_legacy_lizhi);
        return text;
    }

    /** Counts per item type. The home is a case of its own: it needs a visit in the game. */
    private String itemStatus() {
        if(mData.items == null)
            return "\n" + getString(R.string.yka_data_export_items_missing);
        ArrayList<String> counts = new ArrayList<>();
        String[] names = getResources().getStringArray(R.array.yka_data_export_item_types);
        for(int index = 0; index < names.length; index++) {
            JsonObject section = mData.items.getAsJsonObject(YkaAccountExport.ITEM_TYPES[index]);
            if(section.get("complete").getAsBoolean()) counts.add(names[index] + " "
                    + section.getAsJsonArray("owned").size());
        }
        StringBuilder text = new StringBuilder();
        if(!counts.isEmpty())
            text.append('\n').append(getString(R.string.yka_data_export_items_ready,
                    String.join(" · ", counts)));
        text.append(itemGaps());
        if(mRechargeBox.isChecked() && !mData.rawWithRecharge.isEmpty())
            text.append('\n').append(getString(R.string.yka_data_export_recharge_included,
                    mData.rechargePackages));
        return text.toString();
    }

    /** What raw data and the Miaomiao backup lack: an item that is missing there proves nothing. */
    private String itemGaps() {
        if(mData.items == null)
            return "\n" + getString(R.string.yka_data_export_items_missing);
        ArrayList<String> incomplete = new ArrayList<>();
        String[] names = getResources().getStringArray(R.array.yka_data_export_item_types);
        boolean furniture = false;
        for(int index = 0; index < names.length; index++) {
            String type = YkaAccountExport.ITEM_TYPES[index];
            boolean complete = mData.items.getAsJsonObject(type).get("complete").getAsBoolean();
            if(YkaAccountFacts.FURNITURE.equals(type)) furniture = complete;
            else if(!complete) incomplete.add(names[index]);
        }
        StringBuilder text = new StringBuilder();
        if(!incomplete.isEmpty())
            text.append('\n').append(getString(R.string.yka_data_export_incomplete,
                    String.join(" · ", incomplete)));
        if(!furniture)
            text.append('\n').append(getString(R.string.yka_data_export_no_furniture));
        return text.toString();
    }

    private String reportErrorSuffix() {
        if(mData.reportError == null)
            return "";
        return "\n" + getString(R.string.yka_data_export_report_failed, mData.reportError);
    }

    private String selectedOutput() {
        if(KIND_RAW.equals(mSelectedKind))
            return rawOutput();
        if(KIND_MIAOMIAO.equals(mSelectedKind))
            return miaomiaoOutput();
        if(SUB_C2.equals(effectiveSub()))
            return mData.c2;
        return mData.canonical;
    }

    private String miaomiaoOutput() {
        return mMiaomiaoRechargeBox.isChecked() && !mData.miaomiaoWithRecharge.isEmpty()
                ? mData.miaomiaoWithRecharge : mData.miaomiao;
    }

    private String rawOutput() {
        return mRechargeBox.isChecked() && !mData.rawWithRecharge.isEmpty()
                ? mData.rawWithRecharge : mData.raw;
    }

    private String effectiveSub() {
        return SUB_C2.equals(mSelectedSub) && !mData.c2.isEmpty() ? SUB_C2 : SUB_JSON;
    }

    private boolean requireOutput() {
        if(!selectedOutput().isEmpty())
            return true;
        Utils.showToastLong(this, R.string.yka_data_export_choose_first);
        return false;
    }

    private void copyOutput() {
        if(!requireOutput())
            return;
        String code = selectedOutput();
        if(!YkaClipboard.fitsInline(code)) {
            Utils.showToastLong(this, R.string.yka_copy_too_large);
            return;
        }
        if(YkaClipboard.copyCode(this, "YKAPhone " + mSelectedKind, code))
            Utils.showToast(this, R.string.yka_data_export_copied);
        else
            Utils.showToastLong(this, R.string.yka_auto_capture_copy_failure);
    }

    private void saveOutput(@Nullable Uri uri) {
        if(uri == null)
            return;
        final String kind = mSaveKind == null ? mSelectedKind : mSaveKind;
        final String sub = mSaveSub == null ? effectiveSub() : mSaveSub;
        final String code = outputFor(kind, sub);
        if(code.isEmpty()) {
            mSaveKind = null;
            mSaveSub = null;
            Utils.showToastLong(this, R.string.yka_data_export_choose_first);
            return;
        }
        mSaveKind = null;
        mSaveSub = null;
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_data_export_saving);
        mWorker.execute(() -> {
            try(OutputStream output = getContentResolver().openOutputStream(uri, "rwt")) {
                if(output == null)
                    throw new IOException("content provider returned no stream");
                output.write(code.getBytes(StandardCharsets.UTF_8));
                output.flush();
                postToUi(() -> {
                    Utils.showToast(this, R.string.save_ok);
                    showSelected();
                });
            } catch(Exception error) {
                postToUi(() -> {
                    mStatus.setText(getString(R.string.yka_export_failed, safeMessage(error)));
                    setActionsEnabled(true);
                });
            }
        });
    }

    private String outputFor(String kind, String sub) {
        if(KIND_RAW.equals(kind)) return rawOutput();
        if(KIND_MIAOMIAO.equals(kind)) return miaomiaoOutput();
        if(SUB_C2.equals(sub) && !mData.c2.isEmpty()) return mData.c2;
        return mData.canonical;
    }

    private String outputFileName(String kind, String sub) {
        if(KIND_RAW.equals(kind)) return "YKAPhone-raw.json";
        if(KIND_MIAOMIAO.equals(kind)) return "YKAPhone-miaomiao.json";
        return SUB_C2.equals(sub) ? "YKAPhone-lizhi.txt" : "YKAPhone-lizhi.json";
    }

    private String outputMime(String kind, String sub) {
        return KIND_LIZHI.equals(kind) && SUB_C2.equals(sub)
                ? "text/plain" : "application/json";
    }

    private void shareOutput() {
        if(!requireOutput())
            return;
        final String code = selectedOutput();
        final String kind = mSelectedKind;
        final String sub = effectiveSub();
        final String title = getString(R.string.yka_export_share);
        if(YkaClipboard.fitsInline(code)) {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/plain");
            intent.putExtra(Intent.EXTRA_TEXT, code);
            startActivity(Intent.createChooser(intent, title));
            return;
        }
        setActionsEnabled(false);
        mWorker.execute(() -> {
            try {
                String suffix = outputMime(kind, sub).equals("application/json")
                        ? ".json" : ".txt";
                Uri uri = YkaShareFiles.write(this, "YKAPhone-export-", suffix,
                        writer -> writer.write(code));
                postToUi(() -> {
                    setActionsEnabled(true);
                    Utils.startActivity(this, YkaShareFiles.chooser(uri,
                            outputMime(kind, sub), title));
                });
            } catch(Exception error) {
                postToUi(() -> {
                    setActionsEnabled(true);
                    Utils.showToastLong(this, R.string.error);
                });
            }
        });
    }

    private void showQr() {
        if(!requireOutput())
            return;
        String code = selectedOutput();
        int size = code.getBytes(StandardCharsets.UTF_8).length;
        if(size > MAX_QR_UTF8_BYTES) {
            mStatus.setText(getString(R.string.yka_export_qr_too_large,
                    size, MAX_QR_UTF8_BYTES));
            return;
        }
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_export_qr_generating);
        mWorker.execute(() -> {
            try {
                QRGEncoder encoder = new QRGEncoder(code, null, QRGContents.Type.TEXT, 900);
                Bitmap bitmap = encoder.getBitmap(0);
                if(bitmap == null)
                    throw new IOException("QR encoder returned no image");
                runOnUiThread(() -> {
                    if(isFinishing() || isDestroyed())
                        bitmap.recycle();
                    else
                        showQrDialog(bitmap);
                });
            } catch(Exception error) {
                postToUi(() -> {
                    mStatus.setText(getString(R.string.yka_export_qr_failed,
                            safeMessage(error)));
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
        mQrDialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_export_qr)
                .setView(image)
                .setPositiveButton(R.string.ok, null)
                .create();
        mQrDialog.setOnDismissListener(ignored -> {
            image.setImageDrawable(null);
            bitmap.recycle();
            mQrDialog = null;
        });
        mQrDialog.show();
        showSelected();
    }

    private void setKindButtonState(boolean raw, boolean lizhi, boolean miaomiao) {
        findViewById(R.id.yka_data_export_kind_raw).setEnabled(raw);
        findViewById(R.id.yka_data_export_kind_lizhi).setEnabled(lizhi);
        findViewById(R.id.yka_data_export_kind_miaomiao).setEnabled(miaomiao);
        findViewById(R.id.yka_data_export_format_json).setEnabled(lizhi);
        findViewById(R.id.yka_data_export_format_c2)
                .setEnabled(lizhi && !mData.c2.isEmpty());
    }

    private boolean isKindAvailable(String kind) {
        if(KIND_RAW.equals(kind)) return !mData.raw.isEmpty();
        // Without output the tab still says why, and offers to change the catalog.
        if(KIND_MIAOMIAO.equals(kind)) return mData.hasReportHint;
        return !mData.canonical.isEmpty();
    }

    private String kindOf(int checkedId) {
        if(checkedId == R.id.yka_data_export_kind_raw) return KIND_RAW;
        if(checkedId == R.id.yka_data_export_kind_miaomiao) return KIND_MIAOMIAO;
        return KIND_LIZHI;
    }

    private int kindId(String kind) {
        if(KIND_RAW.equals(kind)) return R.id.yka_data_export_kind_raw;
        if(KIND_MIAOMIAO.equals(kind)) return R.id.yka_data_export_kind_miaomiao;
        return R.id.yka_data_export_kind_lizhi;
    }

    private void setActionsEnabled(boolean enabled) {
        int[] ids = {R.id.yka_data_export_copy, R.id.yka_data_export_save,
                R.id.yka_data_export_share, R.id.yka_data_export_qr};
        for(int id : ids)
            findViewById(id).setEnabled(enabled);
    }

    private void postToUi(Runnable action) {
        runOnUiThread(() -> {
            if(!isFinishing() && !isDestroyed())
                action.run();
        });
    }

    @Nullable
    private YkaConfigDictionaryPairStore.Snapshot catalogPair(Intent intent) {
        YkaConfigDictionaryPairStore store = YkaConfigDictionaryPairStore.open(this);
        String configId = intent.getStringExtra(EXTRA_CONFIG_ID);
        if(configId == null || configId.isBlank())
            return store.snapshot();
        return store.findExact(configId, intent.getLongExtra(EXTRA_CONFIG_VERSION, 0),
                intent.getStringExtra(EXTRA_CONFIG_PAYLOAD_SHA256),
                intent.getStringExtra(EXTRA_DICTIONARY_ID),
                intent.getLongExtra(EXTRA_DICTIONARY_VERSION, 0),
                intent.getStringExtra(EXTRA_DICTIONARY_PAYLOAD_SHA256));
    }

    private String readStagedText(Intent intent, String inlineKey, String uriKey,
                                  int limit) throws IOException {
        String uri = intent.getStringExtra(uriKey);
        if(uri != null)
            return readText(Uri.parse(uri), limit);
        String inline = intent.getStringExtra(inlineKey);
        return inline == null ? "" : inline;
    }

    private String readText(Uri uri, int limit) throws IOException {
        try(InputStream stream = getContentResolver().openInputStream(uri)) {
            if(stream == null)
                throw new IOException("content provider returned no stream");
            return decodeUtf8(readBounded(stream, limit));
        }
    }

    private String readAsset(String path) throws IOException {
        try(InputStream stream = getAssets().open(path)) {
            return decodeUtf8(readBounded(stream, YkaMiaomiaoCatalog.MAX_BYTES));
        }
    }

    private YkaMiaomiaoExport.Result convertMiaomiao(JsonObject raw,
            @Nullable YkaConfigDictionaryPairStore.Snapshot pair, String catalog, long now)
            throws IOException {
        // Only game IDs are looked up here, so the current pool catalog serves
        // a result whose own configuration is no longer kept.
        YkaConfigDictionaryPairStore.Snapshot pools = pair != null ? pair
                : YkaConfigDictionaryPairStore.open(this).snapshot();
        String poolCatalog = pools == null ? null : pools.config().poolCatalogJson();
        if(poolCatalog == null || poolCatalog.isBlank())
            throw new IOException("matching pool catalog is unavailable");
        YkaMiaomiaoExport.validateCatalog(catalog);
        try {
            return YkaMiaomiaoExport.convert(raw, poolCatalog, catalog, now);
        } catch(UnsupportedOperationException | IllegalStateException | ClassCastException
                | NumberFormatException error) {
            // Gson names only the Java type it found, which says nothing to a user.
            throw new IOException("an entry of the catalog has an unexpected type ("
                    + safeMessage(error) + ")", error);
        }
    }

    private void showCatalogButtons() {
        boolean miaomiao = KIND_MIAOMIAO.equals(mSelectedKind);
        boolean imported = YkaMiaomiaoCatalog.isImported(this);
        mCatalogButton.setVisibility(miaomiao ? View.VISIBLE : View.GONE);
        mCatalogButton.setEnabled(true);
        mCatalogButton.setText(imported ? R.string.yka_data_export_replace_catalog
                : R.string.yka_data_export_import_catalog);
        mCatalogResetButton.setVisibility(miaomiao && imported ? View.VISIBLE : View.GONE);
        mCatalogResetButton.setEnabled(true);
    }

    /** Says which catalog is in use, because an imported one also hides a newer bundled one. */
    private String catalogStatus() {
        if(mData.miaomiaoNeedsCatalog)
            return "";
        String date = mData.catalogDate.isEmpty()
                ? getString(R.string.yka_data_export_catalog_no_date) : mData.catalogDate;
        String text = "\n" + getString(mData.catalogImported
                ? R.string.yka_data_export_catalog_imported
                : R.string.yka_data_export_catalog_bundled, date);
        if(mData.catalogImported && !mData.catalogDate.isEmpty()
                && mData.bundledCatalogDate != null
                && mData.bundledCatalogDate.compareTo(mData.catalogDate) > 0)
            text += "\n" + getString(R.string.yka_data_export_catalog_newer,
                    mData.bundledCatalogDate);
        if(mData.catalogLacksItems)
            text += "\n" + getString(R.string.yka_data_export_catalog_lacks_items);
        return text;
    }

    private void onCatalogPicked(@Nullable Uri uri) {
        if(uri == null)
            return;
        beginCatalogChange();
        // Empty when the page was recreated behind the file picker and is still loading.
        final String raw = mData.raw;
        mWorker.execute(() -> {
            try {
                String catalog = readText(uri, YkaMiaomiaoCatalog.MAX_BYTES);
                // A file that cannot be converted with must not replace one that can.
                convertMiaomiao(raw.isEmpty() ? new JsonObject()
                        : JsonParser.parseString(raw).getAsJsonObject(),
                        catalogPair(getIntent()), catalog, System.currentTimeMillis());
                YkaMiaomiaoCatalog.store(this, catalog);
                postToUi(this::reloadMiaomiao);
            } catch(Exception error) {
                postToUi(() -> {
                    showSelected();
                    new AlertDialog.Builder(this)
                            .setTitle(R.string.yka_data_export_catalog_failed)
                            .setMessage(getString(R.string.yka_data_export_catalog_failed_message,
                                    safeMessage(error)))
                            .setPositiveButton(R.string.ok, null)
                            .show();
                });
            }
        });
    }

    private void restoreBundledCatalog() {
        beginCatalogChange();
        mWorker.execute(() -> {
            YkaMiaomiaoCatalog.forget(this);
            postToUi(this::reloadMiaomiao);
        });
    }

    private void beginCatalogChange() {
        mCatalogButton.setEnabled(false);
        mCatalogResetButton.setEnabled(false);
        setActionsEnabled(false);
        mStatus.setText(R.string.yka_data_export_processing);
    }

    private void reloadMiaomiao() {
        mSelectedKind = KIND_MIAOMIAO;
        loadInBackground();
    }

    private static byte[] readBounded(InputStream input, int limit) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while(true) {
            int read = input.read(buffer);
            if(read < 0) break;
            total += read;
            if(total > limit)
                throw new IOException("input exceeds the size limit");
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
        return message == null || message.isBlank()
                ? error.getClass().getSimpleName() : message;
    }

    private static final class Loaded {
        String canonical = "";
        String c2 = "";
        String c2Error;
        String canonicalSha256 = "";
        int canonicalBytes;
        String lizhiError;
        String raw = "";
        String rawWithRecharge = "";
        int rechargePackages;
        /** Null for a result that was saved before the items were read. */
        JsonObject items;
        String rawError;
        List<String> incomplete = new ArrayList<>();
        int rawFashions, rawDiy, rawDraws, rawPhotos, rawPhotoDecos, rawShots;
        String miaomiao = "";
        String miaomiaoError;
        int miaomiaoBytes;
        YkaMiaomiaoExport.Result miaomiaoStats;
        String miaomiaoWithRecharge = "";
        int miaomiaoWithRechargeBytes;
        YkaMiaomiaoExport.Result miaomiaoWithRechargeStats;
        boolean miaomiaoNeedsCatalog;
        boolean catalogImported;
        String catalogDate = "";
        boolean catalogLacksItems;
        /** Null without a bundled catalog. */
        String bundledCatalogDate;
        String reportError;
        boolean hasReportHint;
    }
}