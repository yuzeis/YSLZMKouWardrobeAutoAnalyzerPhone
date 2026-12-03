package com.emanuelef.remote_capture.yka.assets;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Looper;
import android.view.ViewGroup;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.core.content.FileProvider;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;

import java.io.File;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaAssetsActivityTest {
    @Test
    public void publicLabelUsesTheServerCodePointAndCharacterLimits() {
        assertTrue(YkaAssetsActivity.validPublicLabel(""));
        assertTrue(YkaAssetsActivity.validPublicLabel("小号 🌟"));
        assertTrue(YkaAssetsActivity.validPublicLabel("🌟".repeat(60)));
        assertFalse(YkaAssetsActivity.validPublicLabel("🌟".repeat(61)));
        assertFalse(YkaAssetsActivity.validPublicLabel("小号\n备注"));
        assertFalse(YkaAssetsActivity.validPublicLabel("小号\u0085备注"));
        assertFalse(YkaAssetsActivity.validPublicLabel("小号\uD83D"));
    }

    @Test
    public void documentRequiresExactSyntheticOriginAndPath() {
        assertTrue(YkaAssetsActivity.isLocalDocument(Uri.parse("https://yka.invalid/yka/index.html")));
        for(String url : new String[] {
                "https://yka.invalid/yka/data.json",
                "https://yka.invalid/yka/index.html?redirect=1",
                "https://yka.invalid/yka/index.html#route",
                "https://yka.invalid:443/yka/index.html",
                "https://user@yka.invalid/yka/index.html",
                "https://outside.yka.invalid/yka/index.html",
                "https://yka.invalid.example/yka/index.html",
                "https://yka.invalid/yka/%69ndex.html",
                "https://yka.invalid/yka/../yka/index.html",
                "http://yka.invalid/yka/index.html",
                "file:///yka/index.html",
                "content://yka.invalid/yka/index.html"
        }) {
            assertFalse(url, YkaAssetsActivity.isLocalDocument(Uri.parse(url)));
        }
        assertEquals("/yka/style.css", YkaAssetsActivity.localRequestPath(
                Uri.parse("https://yka.invalid/yka/style.css")));
        assertNull(YkaAssetsActivity.localRequestPath(Uri.parse("https://example.test/yka/style.css")));
    }

    @SuppressWarnings("deprecation")
    @Test
    public void restoredAssetPageUsesTheLocalRouteAndDeniesUnknownOrExternalResources()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String canonical = "[[\"example\",0,0]]";
        Intent intent = YkaAssetsActivity.forExport(context, canonical, null);
        Bundle state = new Bundle();
        state.putBundle("assets.web", new Bundle());
        try(ActivityController<YkaAssetsActivity> controller =
                    Robolectric.buildActivity(YkaAssetsActivity.class, intent).setup(state)) {
            WebView web = awaitPage(controller.get());
            WebViewClient client = web.getWebViewClient();
            WebResourceResponse document = client.shouldInterceptRequest(web, YkaAssetsActivity.LOCAL_PAGE);
            assertEquals(200, document.getStatusCode());
            assertEquals("text/html", document.getMimeType());
            assertTrue(document.getResponseHeaders().get("Content-Security-Policy")
                    .contains("connect-src 'self'"));
            document.getData().close();

            WebResourceResponse data = client.shouldInterceptRequest(web, "https://yka.invalid/yka/data.json");
            assertEquals(200, data.getStatusCode());
            try(BufferedReader reader = new BufferedReader(new InputStreamReader(
                    data.getData(), StandardCharsets.UTF_8))) {
                JsonObject payload = JsonParser.parseReader(reader).getAsJsonObject();
                assertEquals("import", payload.get("source").getAsString());
                assertEquals(canonical, payload.get("canonical_json").getAsString());
            }
            assertEquals(404, client.shouldInterceptRequest(web,
                    "https://yka.invalid/yka/missing").getStatusCode());
            assertEquals(403, client.shouldInterceptRequest(web,
                    "https://outside.example/yka/index.html").getStatusCode());
            assertTrue(client.shouldOverrideUrlLoading(web, "https://outside.example/yka/index.html"));

            controller.recreate();
            assertNotNull(awaitPage(controller.get()));
        }
    }

    @Test
    public void callbacksFromTheDestroyedWebViewDoNotTouchTheActivity() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaAssetsActivity activity;
        WebView web;
        YkaAssetsActivity.HostBridge bridge;
        try(ActivityController<YkaAssetsActivity> controller = Robolectric.buildActivity(
                YkaAssetsActivity.class, YkaAssetsActivity.forExport(context, "[]", null)).setup()) {
            activity = controller.get();
            web = awaitPage(activity);
            bridge = activity.new HostBridge();
        }
        assertTrue(activity.isDestroyed());
        assertNull(web.getParent());
        assertTrue(Shadows.shadowOf(web).wasDestroyCalled());
        bridge.setDark(true);
        bridge.copyText("test text");
        Shadows.shadowOf(Looper.getMainLooper()).idle();
    }

    @SuppressWarnings("deprecation")
    @Test
    @Config(shadows = YkaAssetCatalogTest.ShadowRename.class)
    public void openPageKeepsItsCatalogAndNextPageUsesTheVerifiedReplacement() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String original = YkaAssetCatalog.load(context).version;
        String updated = "b".repeat(64);
        Intent intent = YkaAssetsActivity.forExport(context, "[]", null);
        try(ActivityController<YkaAssetsActivity> controller =
                    Robolectric.buildActivity(YkaAssetsActivity.class, intent).setup()) {
            WebView web = awaitPage(controller.get());
            WebViewClient client = web.getWebViewClient();
            YkaAssetCatalog.verify(YkaAssetCatalogTest.catalogBytes(updated), updated, null).save(context);
            assertEquals(original, catalogVersion(client.shouldInterceptRequest(web,
                    "https://yka.invalid/yka/catalog.json")));
            assertEquals(original, catalogVersion(client.shouldInterceptRequest(web,
                    "https://yka.invalid/yka/catalogs/" + original + ".json")));
            assertEquals(404, client.shouldInterceptRequest(web,
                    "https://yka.invalid/yka/catalogs/" + updated + ".json").getStatusCode());
            assertEquals(403, client.shouldInterceptRequest(web,
                    "https://yslzm.nyarot.com/yka/catalogs/" + updated + ".json").getStatusCode());
        }
        try(ActivityController<YkaAssetsActivity> controller =
                    Robolectric.buildActivity(YkaAssetsActivity.class, intent).setup()) {
            WebView web = awaitPage(controller.get());
            assertEquals(updated, catalogVersion(web.getWebViewClient().shouldInterceptRequest(web,
                    "https://yka.invalid/yka/catalog.json")));
        }
    }

    private static String catalogVersion(WebResourceResponse response) throws Exception {
        assertEquals(200, response.getStatusCode());
        try(BufferedReader reader = new BufferedReader(new InputStreamReader(
                response.getData(), StandardCharsets.UTF_8))) {
            return JsonParser.parseReader(reader).getAsJsonObject().get("version").getAsString();
        }
    }

    private static WebView awaitPage(YkaAssetsActivity activity) throws InterruptedException {
        ViewGroup container = activity.findViewById(R.id.yka_assets_page);
        WebView web = (WebView)container.getChildAt(0);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
        while(!YkaAssetsActivity.LOCAL_PAGE.equals(Shadows.shadowOf(web).getLastLoadedUrl())
                && System.nanoTime() < deadline) {
            Shadows.shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(20));
            Thread.sleep(5);
        }
        assertEquals(YkaAssetsActivity.LOCAL_PAGE, Shadows.shadowOf(web).getLastLoadedUrl());
        return web;
    }

    @Test
    public void exportRequiresTheSameReportAndCanonicalResult() {
        assertTrue(YkaAssetsActivity.matchesExport("first-report", "canonical",
                "first-report", "canonical"));
        assertFalse(YkaAssetsActivity.matchesExport(null, "canonical",
                "first-report", "canonical"));
        assertFalse(YkaAssetsActivity.matchesExport("", "canonical", "", "canonical"));
        assertFalse(YkaAssetsActivity.matchesExport("first-report", "canonical",
                "new-report", "canonical"));
        assertFalse(YkaAssetsActivity.matchesExport("first-report", "canonical",
                "first-report", "new-canonical"));
    }

    @Test
    @Config(shadows = RecordingFileProvider.class,
            instrumentedPackages = "androidx.core.content")
    public void largeExportHandoffUsesTheAppProviderWithoutWritePermission() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        String largeCanonical = "[" + " ".repeat(300_000) + "]";
        Intent intent = YkaAssetsActivity.forExport(context, largeCanonical, null);
        Uri uri = intent.getData();
        assertNotNull(uri);
        assertEquals("content", uri.getScheme());
        assertEquals(context.getPackageName() + ".fileprovider", uri.getAuthority());
        File expected = new File(new File(context.getCacheDir(), "yka-share"),
                uri.getLastPathSegment());
        assertEquals(largeCanonical, new String(Files.readAllBytes(expected.toPath()),
                StandardCharsets.UTF_8));
        assertNull(intent.getExtras());
        assertFalse((intent.getFlags() & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) != 0);
    }

    // AndroidX uses Android's '/' when comparing canonical paths. Host Windows paths
    // use '\', so record the provider call here and exercise the real provider on Android.
    @Implements(value = FileProvider.class, isInAndroidSdk = false)
    public static class RecordingFileProvider {
        @Implementation
        protected static Uri getUriForFile(Context context, String authority, File file) {
            assertEquals(new File(context.getCacheDir(), "yka-share"), file.getParentFile());
            return new Uri.Builder().scheme("content").authority(authority)
                    .appendPath("yka_reports").appendPath(file.getName()).build();
        }
    }
}
