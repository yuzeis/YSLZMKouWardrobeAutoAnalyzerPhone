package com.emanuelef.remote_capture.yka.assets;

import android.annotation.SuppressLint;
import android.graphics.Color;
import android.os.Bundle;
import android.view.ViewGroup;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import androidx.annotation.Nullable;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.activities.BaseActivity;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Hosts the wardrobe assets page.
 *
 * <p>The page is a single self-contained HTML file shipped in the APK
 * ({@code assets/yka/assets/index.html}), so it works offline and every install runs the same
 * build. It is served from a synthetic https origin through
 * {@link WebViewClient#shouldInterceptRequest} rather than {@code file://}, because the page keeps
 * the theme choice and saved templates in {@code localStorage} and {@code file://} origins are
 * opaque.
 */
public final class YkaAssetsActivity extends BaseActivity {
    /** Synthetic origin: gives the bundled page a stable, secure context for localStorage. */
    static final String ASSET_ORIGIN = "https://yka.invalid";
    static final String PAGE_URL = ASSET_ORIGIN + "/assets/index.html";
    private static final String ASSET_PATH = "yka/assets/index.html";

    private WebView webView;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        displayBackAction();

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#FDFBF7"));
        setContentView(webView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view,
                    WebResourceRequest request) {
                if(!ASSET_ORIGIN.equals(request.getUrl().getScheme() + "://"
                        + request.getUrl().getHost()))
                    return null;

                try {
                    InputStream in = getAssets().open(ASSET_PATH);
                    WebResourceResponse response =
                            new WebResourceResponse("text/html", "utf-8", in);
                    response.setStatusCodeAndReasonPhrase(200, "OK");
                    return response;
                } catch(IOException e) {
                    return new WebResourceResponse("text/plain", "utf-8",
                            404, "Not Found", null,
                            new ByteArrayInputStream("not found".getBytes(StandardCharsets.UTF_8)));
                }
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request,
                    WebResourceError error) {
                if (request.isForMainFrame()) {
                    Toast.makeText(YkaAssetsActivity.this,
                            R.string.yka_assets_offline, Toast.LENGTH_LONG).show();
                }
            }
        });

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            webView.loadUrl(PAGE_URL);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (webView != null) {
            webView.saveState(outState);
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.setWebViewClient(null);
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
