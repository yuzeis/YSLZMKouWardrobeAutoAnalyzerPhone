package com.emanuelef.remote_capture.yka.assets;

import android.annotation.SuppressLint;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.widget.Toolbar;
import androidx.core.content.ContextCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;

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
    /** Colours must match the page's {@code html[data-theme="dev"]} palette. */
    private static final int DARK_BG = 0xFF0E1116;
    private static final int DARK_FG = 0xFFD6DEE8;
    private static final int LIGHT_BG = 0xFFFDFBF7;

    private WebView webView;
    private Toolbar toolbar;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_yka_assets);

        toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);
        displayBackAction();
        if(getSupportActionBar() != null)
            getSupportActionBar().setTitle(R.string.yka_assets_title);

        webView = findViewById(R.id.yka_assets_webview);
        webView.setBackgroundColor(LIGHT_BG);

        // The page paints its own header (title + day/night toggle), so the WebView must not sit
        // under the navigation bar. The status bar is already handled by the toolbar above.
        ViewCompat.setOnApplyWindowInsetsListener(webView, (view, insets) -> {
            int bottom = insets.getInsets(WindowInsetsCompat.Type.navigationBars()).bottom;
            view.setPadding(0, 0, 0, bottom);
            return insets;
        });

        // The page's palette is independent from the Android theme, so it reports its own
        // day/night choice back and the toolbar follows it.
        webView.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void setDark(final boolean dark) {
                runOnUiThread(() -> applyHostTheme(dark));
            }
        }, "ykaHost");

        // The page starts light, so make the system bars readable until it reports otherwise.
        WindowInsetsControllerCompat initialController =
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        initialController.setAppearanceLightStatusBars(true);
        initialController.setAppearanceLightNavigationBars(true);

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

    /** Keeps the app bar and the system bars in sync with the page's day/night choice. */
    private void applyHostTheme(boolean dark) {
        int bg = dark ? DARK_BG : ContextCompat.getColor(this, R.color.colorPrimary);
        int fg = dark ? DARK_FG : Color.WHITE;

        toolbar.setBackgroundColor(bg);
        toolbar.setTitleTextColor(fg);

        Drawable nav = toolbar.getNavigationIcon();
        if(nav != null) {
            nav = nav.mutate();
            nav.setTint(fg);
            toolbar.setNavigationIcon(nav);
        }

        webView.setBackgroundColor(dark ? DARK_BG : LIGHT_BG);

        WindowInsetsControllerCompat controller =
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        controller.setAppearanceLightStatusBars(!dark);
        controller.setAppearanceLightNavigationBars(!dark);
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
