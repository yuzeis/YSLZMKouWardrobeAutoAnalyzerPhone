/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Android asset-page integration based on the original tulis123 prototype.
 */
package com.emanuelef.remote_capture.yka.assets;

import android.annotation.SuppressLint;
import android.app.Application;
import android.content.ContentResolver;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.widget.Toolbar;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.ViewModelProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;
import com.emanuelef.remote_capture.yka.export.YkaExportCodec;
import com.emanuelef.remote_capture.yka.export.YkaShareFiles;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class YkaAssetsActivity extends BaseActivity {
    static final String LOCAL_HOST = "yka.invalid";
    static final String LOCAL_PAGE = "https://" + LOCAL_HOST + "/yka/index.html";
    static final String ASSET_DIRECTORY = "yka/assets/";
    private static final String EXTRA_CANONICAL_JSON = "yka.assets.canonical";
    private static final String EXTRA_REPORT_SHA256 = "yka.assets.report_sha256";
    private static final int MAX_CREDENTIAL_BYTES = 512;
    private static final int MAX_PUBLIC_LABEL_LENGTH = 60;
    private static final int MAX_REPORT_EXPORT_BYTES = 2 * 1024 * 1024;
    private static final String CSP = "default-src 'none'; script-src 'self'; style-src 'self'; "
            + "img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-src 'none'; "
            + "frame-ancestors 'none'; form-action 'none'; object-src 'none'";
    private static final Map<String, String> LOCAL_HEADERS;

    static {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Security-Policy", CSP);
        headers.put("Cache-Control", "no-store");
        headers.put("Referrer-Policy", "no-referrer");
        headers.put("X-Content-Type-Options", "nosniff");
        LOCAL_HEADERS = Collections.unmodifiableMap(headers);
    }

    private final ActivityResultLauncher<String> mSaveText = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("text/plain"), uri -> saveFile(uri, false));
    private final ActivityResultLauncher<String> mSaveCredentials = registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/json"), uri -> saveFile(uri, true));
    private final ActivityResultLauncher<String[]> mOpenCredentials = registerForActivityResult(
            new ActivityResultContracts.OpenDocument(), this::readCredentials);

    private State mState;
    private TextView mStatus;
    private Toolbar mToolbar;
    private WebView mWebView;
    private boolean mPageStarted;
    private boolean mPageError;
    private MenuItem mSharingItem;
    private MenuItem mCatalogItem;

    public static Intent forExport(Context context, String canonical,
                                   @Nullable String reportSha256)
            throws IOException {
        Intent intent = new Intent(context, YkaAssetsActivity.class);
        if(YkaClipboard.fitsInline(canonical)) {
            intent.putExtra(EXTRA_CANONICAL_JSON, canonical);
        } else {
            intent.setData(YkaShareFiles.write(context, "YKAPhone-assets-", ".json",
                    writer -> writer.write(canonical)));
        }
        if(reportSha256 != null && !reportSha256.isEmpty())
            intent.putExtra(EXTRA_REPORT_SHA256, reportSha256);
        return intent;
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.yka_assets_activity);
        mStatus = findViewById(R.id.yka_assets_status);
        mToolbar = findViewById(R.id.toolbar);
        ViewGroup pageContainer = findViewById(R.id.yka_assets_page);
        mWebView = new WebView(webViewContext());
        mWebView.setSaveEnabled(false);
        pageContainer.addView(mWebView);
        setSupportActionBar(mToolbar);
        displayBackAction();

        View root = findViewById(R.id.yka_assets_root);
        ViewCompat.setOnApplyWindowInsetsListener(root, (view, windowInsets) -> {
            Insets sides = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars() |
                    WindowInsetsCompat.Type.displayCutout());
            view.setPadding(sides.left, 0, sides.right, sides.bottom);
            return windowInsets;
        });

        mState = new ViewModelProvider(this,
                new ViewModelProvider.AndroidViewModelFactory(getApplication())).get(State.class);
        configureLocalWebView();
        if(savedInstanceState != null) {
            Bundle webState = savedInstanceState.getBundle("assets.web");
            if(webState != null && mState.page.getValue() != null) {
                if(mWebView.restoreState(webState) != null && LOCAL_PAGE.equals(mWebView.getUrl()))
                    mPageStarted = true;
                else mWebView.clearHistory();
            }
        }
        mState.page.observe(this, page -> {
            if(page != null && !mPageStarted) {
                mPageStarted = true;
                mWebView.loadUrl(LOCAL_PAGE);
            }
            refreshStatus();
        });
        mState.busy.observe(this, busy -> refreshStatus());
        mState.event.observe(this, event -> {
            if(event != null) {
                mState.event.setValue(null);
                onEvent(event);
            }
        });
        mState.load(getIntent());
    }

    private Context webViewContext() {
        if(Build.VERSION.SDK_INT > Build.VERSION_CODES.LOLLIPOP_MR1) return this;
        // Lollipop's WebView needs its resources from the base context and the
        // Activity window's token for native HTML select dialogs.
        return new ContextWrapper(getBaseContext()) {
            @Override public Object getSystemService(String name) {
                return WINDOW_SERVICE.equals(name) ? YkaAssetsActivity.this.getWindowManager()
                        : super.getSystemService(name);
            }
        };
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        mSharingItem = menu.add(R.string.yka_assets_sharing);
        mSharingItem.setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM);
        mSharingItem.setEnabled(mState != null && !mState.isBusy());
        mSharingItem.setOnMenuItemClickListener(item -> {
            mState.managed();
            return true;
        });
        mCatalogItem = menu.add(R.string.yka_assets_check_catalog);
        mCatalogItem.setEnabled(mState != null && !mState.isBusy());
        mCatalogItem.setOnMenuItemClickListener(item -> {
            mState.updateCatalog();
            return true;
        });
        return true;
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle state) {
        super.onSaveInstanceState(state);
        if(mPageStarted && !mPageError && mWebView != null && LOCAL_PAGE.equals(mWebView.getUrl())) {
            Bundle webState = new Bundle();
            mWebView.saveState(webState);
            state.putBundle("assets.web", webState);
        }
    }

    @Override
    protected void onDestroy() {
        WebView view = mWebView;
        mWebView = null;
        if(view != null) {
            view.removeJavascriptInterface("ykaHost");
            view.stopLoading();
            if(view.getParent() instanceof ViewGroup)
                ((ViewGroup)view.getParent()).removeView(view);
            view.setWebViewClient(new WebViewClient());
            view.destroy();
        }
        super.onDestroy();
    }

    @SuppressLint("SetJavaScriptEnabled")
    @SuppressWarnings("deprecation")
    private void configureLocalWebView() {
        WebSettings settings = mWebView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSaveFormData(false);
        settings.setSupportMultipleWindows(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        CookieManager.getInstance().setAcceptThirdPartyCookies(mWebView, false);

        mWebView.addJavascriptInterface(new HostBridge(), "ykaHost");
        mWebView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !request.isForMainFrame() || !isLocalDocument(request.getUrl());
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return !isLocalDocument(Uri.parse(url));
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                if(!"GET".equals(request.getMethod()))
                    return denied(405, "Method Not Allowed");
                return serveLocal(request.getUrl());
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, String url) {
                return serveLocal(Uri.parse(url));
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if(request.isForMainFrame() && isLocalDocument(request.getUrl()))
                    mainDocumentFailed();
            }

            @Override
            public void onReceivedError(WebView view, int code, String description, String url) {
                if(url != null && isLocalDocument(Uri.parse(url)))
                    mainDocumentFailed();
            }

            @Override
            public void onReceivedHttpError(WebView view, WebResourceRequest request,
                                            WebResourceResponse response) {
                if(request.isForMainFrame() && isLocalDocument(request.getUrl()))
                    mainDocumentFailed();
            }
        });
    }

    private void mainDocumentFailed() {
        runOnUiThread(() -> {
            if(mWebView == null)
                return;
            mPageError = true;
            refreshStatus();
        });
    }

    private void refreshStatus() {
        if(mSharingItem != null)
            mSharingItem.setEnabled(!mState.isBusy());
        if(mCatalogItem != null)
            mCatalogItem.setEnabled(!mState.isBusy());
        if(mState.isBusy()) {
            mStatus.setText(mState.loaded ? R.string.yka_assets_working : R.string.yka_assets_loading);
            mStatus.setVisibility(View.VISIBLE);
        } else if(mPageError || mState.loaded && mState.page.getValue() == null) {
            mStatus.setText(R.string.yka_assets_load_failed);
            mStatus.setVisibility(View.VISIBLE);
        } else {
            mStatus.setVisibility(View.GONE);
        }
    }

    static boolean isLocalDocument(Uri uri) {
        return "/yka/index.html".equals(localRequestPath(uri));
    }

    @Nullable
    static String localRequestPath(Uri uri) {
        if(!"https".equals(uri.getScheme()) || !LOCAL_HOST.equals(uri.getEncodedAuthority())
                || uri.getEncodedQuery() != null || uri.getEncodedFragment() != null)
            return null;
        return uri.getEncodedPath();
    }

    private WebResourceResponse serveLocal(Uri uri) {
        String path = localRequestPath(uri);
        if(path == null)
            return denied(403, "Forbidden");
        Page page = mState.loadedPage;
        if(page == null)
            return denied(404, "Not Found");
        try {
            switch(path) {
                case "/yka/index.html":
                    return asset("index.html", "text/html");
                case "/yka/style.css":
                    return asset("style.css", "text/css");
                case "/yka/app.js":
                    return asset("app.js", "application/javascript");
                case "/yka/data.json":
                    return json(page.data);
                case "/yka/catalog.json":
                    return json(page.catalog);
                default:
                    if(path.equals("/yka/catalogs/" + page.catalogVersion + ".json"))
                        return json(page.catalog);
            }
        } catch(IOException ignored) {
            // The Activity displays a local error if the page itself is missing.
        }
        return denied(404, "Not Found");
    }

    private WebResourceResponse asset(String name, String mimeType) throws IOException {
        return new WebResourceResponse(mimeType, "UTF-8", 200, "OK", LOCAL_HEADERS,
                getAssets().open(ASSET_DIRECTORY + name));
    }

    private static WebResourceResponse json(byte[] body) {
        return new WebResourceResponse("application/json", "UTF-8", 200, "OK", LOCAL_HEADERS,
                new ByteArrayInputStream(body));
    }

    private static WebResourceResponse denied(int status, String description) {
        return new WebResourceResponse("text/plain", "UTF-8", status, description, LOCAL_HEADERS,
                new ByteArrayInputStream(new byte[0]));
    }

    private boolean localPageActive() {
        return !isFinishing() && !isDestroyed() && mWebView != null
                && LOCAL_PAGE.equals(mWebView.getUrl());
    }

    public final class HostBridge {
        @JavascriptInterface
        public void setDark(boolean dark) {
            runOnUiThread(() -> {
                if(!localPageActive())
                    return;
                int background = ContextCompat.getColor(YkaAssetsActivity.this,
                        dark ? R.color.ykaText : R.color.colorActionBar);
                mToolbar.setBackgroundColor(background);
                findViewById(R.id.yka_assets_root)
                        .setBackgroundColor(dark ? background : Color.TRANSPARENT);
                mStatus.setTextColor(dark ? Color.WHITE
                        : ContextCompat.getColor(YkaAssetsActivity.this, R.color.ykaText));
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView())
                        .setAppearanceLightNavigationBars(!dark);
            });
        }

        @JavascriptInterface
        public void copyText(@Nullable String text) {
            runOnUiThread(() -> {
                if(localPageActive())
                    copy(text);
            });
        }

        @JavascriptInterface
        public void saveTextFile(@Nullable String filename, @Nullable String text) {
            runOnUiThread(() -> {
                if(!localPageActive())
                    return;
                if(mState.isBusy()) {
                    showMessage(R.string.yka_assets_working);
                    return;
                }
                if(text == null || text.isEmpty() || text.length() > MAX_REPORT_EXPORT_BYTES
                        || text.getBytes(StandardCharsets.UTF_8).length > MAX_REPORT_EXPORT_BYTES) {
                    showMessage(R.string.yka_assets_text_too_large);
                    return;
                }
                if(mState.pendingText != null)
                    return;
                mState.pendingText = text;
                String name = filename == null ? "" : filename
                        .replaceAll("[^\\p{L}\\p{N} ._-]", "_").trim();
                if(name.length() > 80)
                    name = name.substring(0, 80);
                mSaveText.launch(name.isEmpty() || name.startsWith(".") ? "YKA-assets.txt" : name);
            });
        }
    }

    private void copy(@Nullable String text) {
        boolean success = text != null && YkaClipboard.writeCode(this, getString(R.string.yka_assets_title), text);
        showMessage(success ? R.string.yka_assets_copied : R.string.yka_assets_copy_failed);
    }

    private void onEvent(UiEvent event) {
        switch(event.kind) {
            case MANAGE:
                showSharing(event.records);
                break;
            case PUBLISHED:
                showMessage(R.string.yka_assets_publish_done);
                showLink(event.record);
                break;
            case SAVE_CREDENTIALS:
                mState.pendingCredentials = event.credentials;
                mSaveCredentials.launch("YKA-share-management.json");
                break;
            case MESSAGE:
                showMessage(event.message);
                break;
        }
    }

    private void showSharing(List<ManagedRecord> records) {
        Page page = mState.page.getValue();
        List<String> labels = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();
        if(page != null && page.canShare) {
            ManagedRecord current = null;
            for(ManagedRecord item : records) {
                if(page.owner.equals(item.owner)) {
                    current = item;
                    break;
                }
            }
            boolean replacing = current != null;
            addAction(labels, actions, current == null ? R.string.yka_assets_publish
                    : current.record.isPending() ? R.string.yka_assets_resume_publish
                    : R.string.yka_assets_update, () -> confirmPublish(page, replacing));
        }
        for(ManagedRecord item : records) {
            boolean current = page != null && page.owner.equals(item.owner);
            if(item.record.isPending()) {
                String suffix = item.owner.substring(Math.max(0, item.owner.length() - 8));
                labels.add(current ? getString(R.string.yka_assets_pending_current)
                        : getString(R.string.yka_assets_pending_other, suffix));
            } else {
                labels.add(getString(current ? R.string.yka_assets_share_current
                        : R.string.yka_assets_share_other, item.record.shareId));
            }
            actions.add(() -> manageRecord(item));
        }
        addAction(labels, actions, R.string.yka_assets_import_credentials, () -> confirmImport(page, records));
        showActions(R.string.yka_assets_sharing, labels, actions);
    }

    private void confirmPublish(Page page, boolean replacing) {
        JsonObject snapshot = page.snapshot();
        if(snapshot == null)
            return;
        String c2 = page.capture.c2Base64;
        boolean canOfferCode = c2 != null && !c2.isEmpty();
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = (int)(24 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, 0, padding, 0);
        TextView explanation = new TextView(this);
        explanation.setText(page.hasAccount ? R.string.yka_assets_publish_disclosure
                : R.string.yka_assets_publish_disclosure_unknown);
        content.addView(explanation);
        EditText publicLabel = new EditText(this);
        publicLabel.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        publicLabel.setSingleLine(true);
        publicLabel.setHint(R.string.yka_assets_public_label);
        content.addView(publicLabel);
        TextView labelHelp = new TextView(this);
        labelHelp.setText(replacing ? R.string.yka_assets_public_label_replacement
                : R.string.yka_assets_public_label_visibility);
        content.addView(labelHelp);
        CheckBox include = new CheckBox(this);
        if(canOfferCode) {
            include.setText(R.string.yka_assets_public_c2);
            include.setChecked(false);
            content.addView(include);
        }
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_assets_publish_confirm)
                .setView(scroll)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.yka_assets_publish_confirm, null)
                .create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String label = publicLabel.getText().toString();
            if(!validPublicLabel(label)) {
                publicLabel.setError(getString(R.string.yka_assets_public_label_invalid));
                return;
            }
            snapshot.addProperty("display_label", label);
            if(canOfferCode && include.isChecked()) {
                JsonObject exports = new JsonObject();
                exports.addProperty("include_import_code", true);
                exports.addProperty("c2_base64", c2);
                snapshot.add("exports", exports);
            }
            dialog.dismiss();
            mState.publish(page.owner, snapshot);
        });
    }

    static boolean validPublicLabel(String label) {
        if(label.codePointCount(0, label.length()) > MAX_PUBLIC_LABEL_LENGTH)
            return false;
        for(int offset = 0; offset < label.length();) {
            int codePoint = label.codePointAt(offset);
            int category = Character.getType(codePoint);
            if(category == Character.CONTROL || category == Character.SURROGATE)
                return false;
            offset += Character.charCount(codePoint);
        }
        return true;
    }

    private void manageRecord(ManagedRecord item) {
        List<String> labels = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();
        if(!item.record.isPending()) {
            addAction(labels, actions, R.string.yka_assets_copy_link, () -> copy(item.record.shareUrl));
            addAction(labels, actions, R.string.yka_assets_open_link, () -> openExternal(item.record.shareUrl));
            addAction(labels, actions, R.string.yka_assets_export_credentials,
                    () -> new AlertDialog.Builder(this)
                            .setTitle(R.string.yka_assets_export_credentials)
                            .setMessage(R.string.yka_assets_credentials_warning)
                            .setNegativeButton(android.R.string.cancel, null)
                            .setPositiveButton(R.string.yka_export_save,
                                    (dialog, which) -> mState.exportCredentials(item.owner))
                            .show());
        }
        addAction(labels, actions, R.string.yka_assets_delete_link,
                () -> new AlertDialog.Builder(this)
                        .setTitle(R.string.yka_assets_delete_link)
                        .setMessage(R.string.yka_assets_delete_warning)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.yka_assets_delete_link,
                                (dialog, which) -> mState.delete(item.owner))
                        .show());
        if(!item.record.isPending()) {
            addAction(labels, actions, R.string.yka_assets_forget_key,
                    () -> new AlertDialog.Builder(this)
                            .setTitle(R.string.yka_assets_forget_key)
                            .setMessage(R.string.yka_assets_forget_warning)
                            .setNegativeButton(android.R.string.cancel, null)
                            .setPositiveButton(R.string.yka_assets_forget_key,
                                    (dialog, which) -> mState.forget(item.owner))
                            .show());
        }
        showActions(R.string.yka_assets_manage_link, labels, actions);
    }

    private void confirmImport(@Nullable Page page, List<ManagedRecord> records) {
        List<String> labels = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();
        boolean needsCurrent = page != null && page.hasAccount;
        for(ManagedRecord item : records)
            needsCurrent &= page != null && !page.owner.equals(item.owner);
        if(needsCurrent)
            addAction(labels, actions, R.string.yka_assets_import_for_account, () -> pickCredentials(page.owner));
        addAction(labels, actions, R.string.yka_assets_import_separate,
                () -> pickCredentials("import:" + UUID.randomUUID()));
        new AlertDialog.Builder(this)
                .setTitle(R.string.yka_assets_import_credentials)
                .setMessage(R.string.yka_assets_import_warning)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok, (dialog, which) ->
                        showActions(R.string.yka_assets_import_credentials, labels, actions))
                .show();
    }

    private void pickCredentials(String owner) {
        mState.importOwner = owner;
        mOpenCredentials.launch(new String[]{"application/json", "text/plain", "application/octet-stream"});
    }

    private void saveFile(@Nullable Uri uri, boolean credentials) {
        String text = credentials ? mState.pendingCredentials : mState.pendingText;
        if(credentials)
            mState.pendingCredentials = null;
        else mState.pendingText = null;
        if(uri == null)
            return;
        if(text == null)
            showMessage(R.string.yka_assets_document_again);
        else mState.save(uri, text);
    }

    private void readCredentials(@Nullable Uri uri) {
        String owner = mState.importOwner;
        mState.importOwner = null;
        if(uri == null)
            return;
        if(owner == null)
            showMessage(R.string.yka_assets_document_again);
        else mState.importCredentials(owner, uri);
    }

    private void showLink(YkaAssetSyncClient.Record record) {
        String url = record.shareUrl;
        if(url == null)
            return;
        new AlertDialog.Builder(this)
                .setTitle(R.string.yka_assets_manage_link)
                .setMessage(url)
                .setNegativeButton(android.R.string.cancel, null)
                .setNeutralButton(R.string.yka_assets_copy_link, (dialog, which) -> copy(url))
                .setPositiveButton(R.string.yka_assets_open_link, (dialog, which) -> openExternal(url))
                .show();
    }

    private void openExternal(String url) {
        Utils.startActivity(this, new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addCategory(Intent.CATEGORY_BROWSABLE));
    }

    private void addAction(List<String> labels, List<Runnable> actions, int label, Runnable action) {
        labels.add(getString(label));
        actions.add(action);
    }

    private void showActions(int title, List<String> labels, List<Runnable> actions) {
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setItems(labels.toArray(new String[0]), (dialog, which) -> actions.get(which).run())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void showMessage(int message) {
        Utils.showToastLong(this, message);
    }

    static boolean matchesExport(@Nullable String expectedReport, String expectedCanonical,
                                 String currentReport, String currentCanonical) {
        return expectedReport != null && !expectedReport.isEmpty() && expectedReport.equals(currentReport)
                && expectedCanonical.equals(currentCanonical);
    }

    private static byte[] readBytes(@Nullable InputStream input, int maximum) throws IOException {
        if(input == null)
            throw new IOException("no stream");
        try(InputStream stream = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int count;
            while((count = stream.read(buffer)) != -1) {
                if(count > maximum - output.size())
                    throw new IOException("document exceeds allowed size");
                output.write(buffer, 0, count);
            }
            return output.toByteArray();
        }
    }

    private static final class Page {
        final String catalogVersion;
        final byte[] catalog;
        final byte[] data;
        final YkaAssetSnapshot.Result capture;
        final String owner;
        final boolean hasAccount;
        final boolean canShare;

        Page(String catalogVersion, byte[] catalog, @Nullable YkaAssetSnapshot.Result capture,
             @Nullable String fallbackCanonical) {
            this.catalogVersion = catalogVersion;
            this.catalog = catalog;
            this.capture = capture;
            hasAccount = capture != null && capture.localOwnerKey != null && !capture.localOwnerKey.isEmpty();
            owner = hasAccount ? capture.localOwnerKey : "capture:" + UUID.randomUUID();
            JsonObject payload = new JsonObject();
            JsonObject snapshot = snapshot();
            canShare = snapshot != null;
            if(snapshot != null) {
                payload.add("revision", JsonNull.INSTANCE);
                payload.add("snapshot", snapshot);
            } else if(fallbackCanonical != null) {
                payload.addProperty("source", "import");
                payload.addProperty("canonical_json", fallbackCanonical);
            } else {
                payload.addProperty("source", "empty");
            }
            data = payload.toString().getBytes(StandardCharsets.UTF_8);
        }

        @Nullable
        JsonObject snapshot() {
            return capture == null ? null : capture.snapshot();
        }
    }

    private static final class ManagedRecord {
        final String owner;
        final YkaAssetSyncClient.Record record;

        ManagedRecord(String owner, YkaAssetSyncClient.Record record) {
            this.owner = owner;
            this.record = record;
        }
    }

    private enum Event { MANAGE, PUBLISHED, SAVE_CREDENTIALS, MESSAGE }

    private static final class UiEvent {
        final Event kind;
        final int message;
        final List<ManagedRecord> records;
        final YkaAssetSyncClient.Record record;
        final String credentials;

        UiEvent(Event kind, int message, @Nullable List<ManagedRecord> records,
                @Nullable YkaAssetSyncClient.Record record, @Nullable String credentials) {
            this.kind = kind;
            this.message = message;
            this.records = records;
            this.record = record;
            this.credentials = credentials;
        }

        static UiEvent message(int id) {
            return new UiEvent(Event.MESSAGE, id, null, null, null);
        }
    }

    public static final class State extends AndroidViewModel {
        private final ExecutorService worker = Executors.newSingleThreadExecutor();
        private final MutableLiveData<Page> page = new MutableLiveData<>();
        private final MutableLiveData<UiEvent> event = new MutableLiveData<>();
        private final MutableLiveData<Boolean> busy = new MutableLiveData<>(false);
        private boolean loading;
        private volatile boolean loaded;
        private volatile Page loadedPage;
        private String pendingText;
        private String pendingCredentials;
        private String importOwner;
        private YkaAssetSyncClient client;

        public State(Application application) {
            super(application);
        }

        boolean isBusy() {
            return Boolean.TRUE.equals(busy.getValue());
        }

        void load(Intent intent) {
            if(loading)
                return;
            loading = true;
            busy.setValue(true);
            worker.execute(() -> {
                try {
                    loadedPage = loadPage(getApplication(), intent);
                    page.postValue(loadedPage);
                } catch(IOException | RuntimeException error) {
                    event.postValue(UiEvent.message(R.string.yka_assets_load_failed));
                } finally {
                    loaded = true;
                    busy.postValue(false);
                }
            });
        }

        private static Page loadPage(Context context, Intent intent) throws IOException {
            YkaAssetCatalog catalog = YkaAssetCatalog.load(context);

            String export = intent.getStringExtra(EXTRA_CANONICAL_JSON);
            if(export == null && intent.getData() != null) {
                export = new String(readBytes(context.getContentResolver().openInputStream(intent.getData()),
                        YkaExportCodec.MAX_JSON_BYTES), StandardCharsets.UTF_8);
            }

            YkaAssetSnapshot.Result latest = null;
            String report = intent.getStringExtra(EXTRA_REPORT_SHA256);
            if(export == null || report != null) {
                try {
                    latest = YkaAssetSnapshot.readLatest(context, catalog.version);
                } catch(IOException error) {
                    if(export == null)
                        throw error;
                }
            }
            if(export != null && latest != null && !matchesExport(report,
                    YkaExportCodec.sha256Utf8(export), latest.reportSha256, latest.canonicalSha256))
                latest = null;

            return new Page(catalog.version, catalog.bytes, latest,
                    export != null ? export : latest == null ? null : latest.canonicalJson);
        }

        private YkaAssetSyncClient client() throws IOException {
            if(client == null)
                client = new YkaAssetSyncClient(getApplication(),
                        getApplication().getString(R.string.yka_assets_service_base));
            return client;
        }

        void updateCatalog() {
            submit(() -> {
                try {
                    Context context = getApplication();
                    YkaAssetCatalog current = YkaAssetCatalog.load(context);
                    YkaAssetCatalog downloaded = client().fetchCatalog(current);
                    if(downloaded == current)
                        return UiEvent.message(R.string.yka_assets_catalog_current);
                    downloaded.save(context);
                    return UiEvent.message(R.string.yka_assets_catalog_updated);
                } catch(IOException error) {
                    return UiEvent.message(R.string.yka_assets_catalog_failed);
                }
            });
        }

        void managed() {
            submit(() -> {
                List<ManagedRecord> records = new ArrayList<>();
                for(String owner : client().owners()) {
                    YkaAssetSyncClient.Record record = client().getRecord(owner);
                    if(record != null)
                        records.add(new ManagedRecord(owner, record));
                }
                return new UiEvent(Event.MANAGE, 0, records, null, null);
            });
        }

        void publish(String owner, JsonObject snapshot) {
            submit(() -> new UiEvent(Event.PUBLISHED, 0, null,
                    client().publish(owner, snapshot), null));
        }

        void delete(String owner) {
            submit(() -> {
                client().delete(owner);
                return UiEvent.message(R.string.yka_assets_deleted);
            });
        }

        void forget(String owner) {
            submit(() -> {
                client().forget(owner);
                return UiEvent.message(R.string.yka_assets_key_forgotten);
            });
        }

        void exportCredentials(String owner) {
            submit(() -> new UiEvent(Event.SAVE_CREDENTIALS, 0, null, null,
                    client().exportCredentials(owner)));
        }

        void importCredentials(String owner, Uri uri) {
            submit(() -> {
                byte[] bytes = readBytes(getApplication().getContentResolver().openInputStream(uri),
                        MAX_CREDENTIAL_BYTES);
                client().importCredentials(owner, new String(bytes, StandardCharsets.UTF_8));
                return UiEvent.message(R.string.yka_assets_import_done);
            });
        }

        void save(Uri uri, String text) {
            submit(() -> {
                ContentResolver resolver = getApplication().getContentResolver();
                try(OutputStream output = resolver.openOutputStream(uri, "wt")) {
                    if(output == null)
                        throw new IOException("no output stream");
                    output.write(text.getBytes(StandardCharsets.UTF_8));
                }
                return UiEvent.message(R.string.yka_assets_saved);
            });
        }

        private void submit(Callable<UiEvent> operation) {
            if(isBusy()) {
                event.setValue(UiEvent.message(R.string.yka_assets_working));
                return;
            }
            busy.setValue(true);
            worker.execute(() -> {
                UiEvent result;
                try {
                    result = operation.call();
                } catch(YkaAssetSyncClient.SyncException error) {
                    result = UiEvent.message(syncMessage(error.statusCode()));
                } catch(Exception error) {
                    result = UiEvent.message(R.string.yka_assets_operation_failed);
                }
                busy.postValue(false);
                event.postValue(result);
            });
        }

        private static int syncMessage(int status) {
            switch(status) {
                case 401:
                case 403:
                    return R.string.yka_assets_auth_failed;
                case 404:
                    return R.string.yka_assets_share_unavailable;
                case 409:
                case 412:
                    return R.string.yka_assets_share_conflict;
                case 413:
                    return R.string.yka_assets_snapshot_too_large;
                case 429:
                case 507:
                    return R.string.yka_assets_share_limit;
                default:
                    return R.string.yka_assets_operation_failed;
            }
        }

        @Override
        protected void onCleared() {
            worker.shutdown();
            super.onCleared();
        }
    }
}
