package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Looper;
import android.view.View;
import android.widget.CheckBox;
import android.widget.TextView;

import androidx.core.content.FileProvider;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureStore;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.After;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowDialog;
import org.robolectric.util.ReflectionHelpers;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28, qualifiers = "zh")
public class YkaDataExportActivityTest {
    private static final String CANONICAL = "[[\"lx29\",0,0]]";

    /** FileProvider of androidx.core compares paths with "/" only and finds no root on Windows. */
    @BeforeClass public static void needsUnixPaths() {
        Assume.assumeTrue(File.separatorChar == '/');
    }

    /** FileProvider keeps its roots in a static map, but every test has a data directory of its own. */
    @Before @After public void forgetFileProviderRoots() {
        ReflectionHelpers.<Map<?, ?>>getStaticField(FileProvider.class, "sCache").clear();
    }

    @Before @After public void clearStoredCatalog() {
        YkaMiaomiaoCatalog.forget(ApplicationProvider.getApplicationContext());
    }

    @Test public void lizhiShowsTheImportCodeAndTheOldPageStaysReachable() throws Exception {
        ActivityController<YkaDataExportActivity> page = open(report(true, 3), List.of("w1"));
        YkaDataExportActivity activity = page.get();
        Assert.assertEquals(CANONICAL, text(activity, R.id.yka_data_export_output));
        Assert.assertTrue(status(activity).contains("w1"));

        activity.findViewById(R.id.yka_data_export_import).performClick();
        Intent next = Shadows.shadowOf(activity).getNextStartedActivity();
        Assert.assertEquals(YkaExportActivity.class.getName(), next.getComponent().getClassName());
        Assert.assertNull(next.getExtras());
        page.pause().stop().destroy();
    }

    /** Every part and background of the bundled catalog must resolve to a game ID. */
    @Test public void miaomiaoCoversTheBundledCatalogAlsoForAnOlderConfiguration()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        JsonObject web;
        try(InputStreamReader reader = new InputStreamReader(
                context.getAssets().open("yka/YKAWebExportCatalog.json"), StandardCharsets.UTF_8)) {
            web = JsonParser.parseReader(reader).getAsJsonObject();
        }
        TreeSet<Integer> ids = new TreeSet<>();
        for(Map.Entry<String, JsonElement> entry
                : web.getAsJsonObject("fashionIdsByName").entrySet())
            for(JsonElement id : entry.getValue().getAsJsonArray()) ids.add(id.getAsInt());
        JsonArray locks = new JsonArray();
        for(Map.Entry<String, JsonElement> entry : web.getAsJsonObject("extraBg").entrySet())
            locks.add(entry.getValue());
        JsonObject report = report(true, ids);
        report.getAsJsonObject("shot_src_unlocks").add("owned_tmp_ids", locks);
        report.getAsJsonObject("photo_info").getAsJsonArray("records").get(0).getAsJsonObject()
                .addProperty("complete", false);

        // The intent names a configuration that is not kept on this device.
        ActivityController<YkaDataExportActivity> page = open(report, List.of());
        YkaDataExportActivity activity = page.get();
        View button = activity.findViewById(R.id.yka_data_export_kind_miaomiao);
        Assert.assertEquals(View.VISIBLE, button.getVisibility());
        Assert.assertTrue(button.isEnabled());
        button.performClick();
        String status = status(activity);
        Assert.assertTrue(status, status.contains("211 套 · 1939 部件 · 211 齐套"));
        Assert.assertTrue(status, status.contains("背景 88"));
        // The photo list is incomplete, but Miaomiao does not use it.
        Assert.assertFalse(status, status.contains("没有抓全"));
        page.pause().stop().destroy();
    }

    @Test public void catalogButtonBelongsToMiaomiaoAndOpensADocumentPicker() throws Exception {
        ActivityController<YkaDataExportActivity> page = open(report(true, 3), List.of());
        YkaDataExportActivity activity = page.get();
        TextView button = activity.findViewById(R.id.yka_data_export_catalog);
        View reset = activity.findViewById(R.id.yka_data_export_catalog_reset);
        Assert.assertEquals(View.GONE, button.getVisibility());
        activity.findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertEquals(View.VISIBLE, button.getVisibility());
        Assert.assertEquals("导入喵喵目录", button.getText().toString());
        Assert.assertEquals(View.GONE, reset.getVisibility());
        Assert.assertTrue(status(activity), status(activity).contains("正在使用内置目录（20"));

        button.performClick();
        Intent pick = Shadows.shadowOf(activity).getNextStartedActivity();
        Assert.assertEquals(Intent.ACTION_OPEN_DOCUMENT, pick.getAction());
        page.pause().stop().destroy();
    }

    @Test public void importsACatalogKeepsItWhenAnotherFailsAndRestoresTheBundledOne()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        ActivityController<YkaDataExportActivity> page = open(report(true, 3), List.of());
        YkaDataExportActivity activity = page.get();
        TextView button = activity.findViewById(R.id.yka_data_export_catalog);
        View reset = activity.findViewById(R.id.yka_data_export_catalog_reset);
        String catalog = customCatalog("\"generated_at\":\"2020-01-02\",", "[]");
        pick(activity, catalog);
        await(activity, () -> status(activity).contains("正在使用导入的目录（2020-01-02）"));
        Assert.assertEquals("更换喵喵目录", button.getText().toString());
        Assert.assertEquals(View.VISIBLE, reset.getVisibility());
        Assert.assertTrue(status(activity), status(activity).contains("0 期 · 0 套"));
        Assert.assertTrue(status(activity), status(activity).contains("应用内置的目录更新（20"));
        Assert.assertTrue(text(activity, R.id.yka_data_export_output).contains("other_app"));

        // Neither a file without the catalog fields nor one that fails in the conversion
        // may take the place of the catalog that works.
        for(String bad : List.of("{\"pools\":{}}", customCatalog("", "[{\"parts\":[{}]}]"))) {
            pick(activity, bad);
            await(activity, () -> ShadowDialog.getLatestDialog() != null
                    && ShadowDialog.getLatestDialog().isShowing());
            ShadowDialog.getLatestDialog().dismiss();
            Assert.assertEquals(catalog, new String(Files.readAllBytes(
                    YkaMiaomiaoCatalog.file(context).toPath()), StandardCharsets.UTF_8));
            Assert.assertTrue(status(activity), status(activity).contains("（2020-01-02）"));
            Assert.assertTrue(button.isEnabled());
            Assert.assertTrue(activity.findViewById(R.id.yka_data_export_copy).isEnabled());
        }
        page.pause().stop().destroy();

        page = open(report(true, 3), List.of());
        YkaDataExportActivity reopened = page.get();
        reopened.findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertTrue(status(reopened), status(reopened).contains("（2020-01-02）"));
        reopened.findViewById(R.id.yka_data_export_catalog_reset).performClick();
        await(reopened, () -> status(reopened).contains("正在使用内置目录"));
        Assert.assertFalse(YkaMiaomiaoCatalog.file(context).exists());
        Assert.assertEquals(View.GONE,
                reopened.findViewById(R.id.yka_data_export_catalog_reset).getVisibility());
        Assert.assertEquals("导入喵喵目录", text(reopened, R.id.yka_data_export_catalog));
        page.pause().stop().destroy();
    }

    /** A stored catalog can still break, for example with the pools of a later configuration. */
    @Test public void aStoredCatalogThatFailsIsNamedAndCanBeDropped() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        YkaMiaomiaoCatalog.store(context, customCatalog("", "[{\"parts\":[{}]}]"));
        ActivityController<YkaDataExportActivity> page = open(report(true, 3), List.of());
        YkaDataExportActivity activity = page.get();
        activity.findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertTrue(status(activity), status(activity).contains("喵喵数据生成失败"));
        Assert.assertTrue(status(activity),
                status(activity).contains("正在使用导入的目录（没有写日期）"));
        Assert.assertFalse(activity.findViewById(R.id.yka_data_export_copy).isEnabled());

        // The reason also stays on screen when the page is built again.
        page.recreate();
        YkaDataExportActivity again = page.get();
        await(again, () -> status(again).contains("喵喵数据生成失败"));
        again.findViewById(R.id.yka_data_export_catalog_reset).performClick();
        await(again, () -> status(again).contains("喵喵数据：")
                && status(again).contains("正在使用内置目录"));
        page.pause().stop().destroy();
    }

    @Test public void rawDataNamesWhatWasNotCapturedAndCarriesTheWarnings() throws Exception {
        ActivityController<YkaDataExportActivity> page = open(report(false, 3), List.of("w1"));
        YkaDataExportActivity activity = page.get();
        activity.findViewById(R.id.yka_data_export_kind_raw).performClick();
        String status = status(activity);
        Assert.assertTrue(status, status.contains("w1"));
        Assert.assertTrue(status, status.contains("没有抓全：衣柜 · 抽数 · 拍照 · 背景和场景"));
        page.pause().stop().destroy();

        page = open(report(true, 3), List.of());
        page.get().findViewById(R.id.yka_data_export_kind_raw).performClick();
        Assert.assertFalse(status(page.get()).contains("没有抓全"));
        page.pause().stop().destroy();
    }

    @Test public void itemsAreCountedAndRechargeRecordsAreOnlyIncludedOnRequest()
            throws Exception {
        JsonObject report = report(true, 3);
        report.add("items", JsonParser.parseString("{"
                + "\"photo_locks\":{\"complete\":true,\"entries\":[[3948,1,0],[123409,1,0]]},"
                + "\"avatars\":{\"complete\":true,\"entries\":[[1,0]]},"
                + "\"avatar_frames\":{\"complete\":true,\"entries\":[]},"
                + "\"chat_bubbles\":{\"complete\":false,\"entries\":[]},"
                + "\"furniture\":{\"complete\":false,\"entries\":[]}}"));
        report.add("recharge", JsonParser.parseString("{\"limits\":{\"complete\":true,"
                + "\"entries\":[[83504,0,1]]}}"));
        ActivityController<YkaDataExportActivity> page = open(report, List.of());
        YkaDataExportActivity activity = page.get();
        CheckBox box = activity.findViewById(R.id.yka_data_export_recharge);
        CheckBox miaoBox = activity.findViewById(
                R.id.yka_data_export_miaomiao_recharge);
        Assert.assertEquals("raw data has its own recharge option", View.GONE,
                box.getVisibility());
        Assert.assertEquals(View.GONE, miaoBox.getVisibility());
        activity.findViewById(R.id.yka_data_export_kind_raw).performClick();
        Assert.assertEquals(View.VISIBLE, box.getVisibility());
        Assert.assertEquals(View.GONE, miaoBox.getVisibility());
        Assert.assertFalse(box.isChecked());
        String status = status(activity);
        Assert.assertTrue(status, status.contains(
                "物品：动作 2 · 相框 0 · 场景 0 · 萌拍 0 · 特效 0 · 头像 1 · 头像框 0\n"));
        Assert.assertTrue(status, status.contains("没有抓全：气泡"));
        Assert.assertTrue(status, status.contains("家具没有抓到"));
        Assert.assertTrue(text(activity, R.id.yka_data_export_output).contains("可爱攻势"));
        Assert.assertFalse(text(activity, R.id.yka_data_export_output).contains("recharge"));

        box.performClick();
        Assert.assertTrue(status(activity), status(activity).contains("购买过的礼包 1 种"));
        JsonObject raw = JsonParser.parseString(text(activity, R.id.yka_data_export_output))
                .getAsJsonObject();
        Assert.assertEquals(83504, raw.getAsJsonObject("recharge").getAsJsonObject("packages")
                .getAsJsonArray("bought").get(0).getAsJsonObject().get("limit_id").getAsInt());
        activity.findViewById(R.id.yka_data_export_copy).performClick();
        activity.findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertEquals(View.GONE, box.getVisibility());
        Assert.assertEquals(View.VISIBLE, miaoBox.getVisibility());
        Assert.assertFalse(miaoBox.isChecked());
        Assert.assertFalse(text(activity, R.id.yka_data_export_output).contains("recharge"));
        Assert.assertFalse(status(activity).contains("已包含充值记录"));
        // The backup has to say what it lacks as well: its deco items come from the same list.
        Assert.assertTrue(status(activity), status(activity).contains("没有抓全：气泡"));
        Assert.assertTrue(status(activity), status(activity).contains("家具没有抓到"));
        Assert.assertFalse(status(activity).contains("这份目录没有"));
        JsonObject backupOff = JsonParser.parseString(
                text(activity, R.id.yka_data_export_output)).getAsJsonObject();
        JsonObject miaoOff = backupOff.getAsJsonArray("accts").get(0).getAsJsonObject();
        Assert.assertEquals("[]", miaoOff.get("rc").toString());

        miaoBox.performClick();
        Assert.assertTrue(status(activity), status(activity).contains(
                "已包含充值记录：识别出 1 条网页充值档位"));
        JsonObject backupOn = JsonParser.parseString(
                text(activity, R.id.yka_data_export_output)).getAsJsonObject();
        JsonObject miaoOn = backupOn.getAsJsonArray("accts").get(0).getAsJsonObject();
        Assert.assertEquals("[\"rc031\"]", miaoOn.get("rc").toString());
        Assert.assertTrue("a record has a time", miaoOn.getAsJsonObject("records")
                .getAsJsonObject("b00").get("ts").getAsLong() > 0);
        miaoOn.add("rc", miaoOff.get("rc"));
        Assert.assertEquals("nothing else differs, the times included", backupOff, backupOn);
        Assert.assertFalse(text(activity, R.id.yka_data_export_output).contains("recharge"));

        // A catalog in the format before these lists still works; there is nothing to include.
        pick(activity, customCatalog("", "[]"));
        await(activity, () -> status(activity).contains("正在使用导入的目录"));
        Assert.assertTrue(status(activity), status(activity).contains("这份目录没有"));
        Assert.assertEquals(View.GONE, miaoBox.getVisibility());
        Assert.assertFalse(text(activity, R.id.yka_data_export_output).contains("rc031"));
        activity.findViewById(R.id.yka_data_export_catalog_reset).performClick();
        await(activity, () -> status(activity).contains("正在使用内置目录"));
        page.pause().stop().destroy();

        // Off again the next time on both tabs, and a result of Ver1.9-beta3 says what it lacks.
        page = open(report, List.of());
        page.get().findViewById(R.id.yka_data_export_kind_raw).performClick();
        Assert.assertFalse(((CheckBox)page.get().findViewById(
                R.id.yka_data_export_recharge)).isChecked());
        page.get().findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertFalse(((CheckBox)page.get().findViewById(
                R.id.yka_data_export_miaomiao_recharge)).isChecked());
        page.pause().stop().destroy();
        page = open(report(true, 3), List.of());
        page.get().findViewById(R.id.yka_data_export_kind_raw).performClick();
        Assert.assertTrue(status(page.get()).contains("这份结果是旧版本保存的"));
        Assert.assertEquals(View.GONE,
                page.get().findViewById(R.id.yka_data_export_recharge).getVisibility());
        page.get().findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertTrue(status(page.get()).contains("这份结果是旧版本保存的"));
        Assert.assertEquals(View.GONE,
                page.get().findViewById(R.id.yka_data_export_miaomiao_recharge).getVisibility());
        page.pause().stop().destroy();
    }

    @Test public void longRawDataIsShownInPartAndSharedInFull() throws Exception {
        ActivityController<YkaDataExportActivity> page = open(report(true, 4000), List.of());
        YkaDataExportActivity activity = page.get();
        activity.findViewById(R.id.yka_data_export_kind_raw).performClick();
        String shown = text(activity, R.id.yka_data_export_output);
        Assert.assertEquals(YkaDataExportActivity.MAX_PREVIEW_CHARS, shown.length());

        activity.findViewById(R.id.yka_data_export_save).performClick();
        Intent save = Shadows.shadowOf(activity).getNextStartedActivity();
        Assert.assertEquals("YKAPhone-raw.json", save.getStringExtra(Intent.EXTRA_TITLE));
        Assert.assertEquals("application/json", save.getType());

        activity.findViewById(R.id.yka_data_export_share).performClick();
        await(activity, () -> Shadows.shadowOf(activity).peekNextStartedActivity() != null);
        Intent chooser = Shadows.shadowOf(activity).getNextStartedActivity();
        Intent send = chooser.getParcelableExtra(Intent.EXTRA_INTENT);
        Uri uri = send.getParcelableExtra(Intent.EXTRA_STREAM);
        File file = new File(YkaShareFiles.directory(activity), uri.getLastPathSegment());
        String shared = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        Assert.assertTrue(shared.startsWith(shown));
        Assert.assertTrue(status(activity), status(activity).contains(
                "共 " + shared.length() + " 个"));
        Assert.assertEquals(4000, JsonParser.parseString(shared).getAsJsonObject()
                .getAsJsonObject("wardrobe").getAsJsonArray("fashions").size());
        Assert.assertFalse(shared.contains("100000000000001"));
        page.pause().stop().destroy();
    }

    @Test public void importCodeSurvivesAReportThatCannotBeStaged() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File directory = YkaShareFiles.directory(context);
        Files.write(directory.toPath(), new byte[0]);
        try {
            ActivityController<YkaDataExportActivity> page = open(report(true, 3), List.of());
            YkaDataExportActivity activity = page.get();
            Assert.assertEquals(CANONICAL, text(activity, R.id.yka_data_export_output));
            Assert.assertFalse(activity.findViewById(R.id.yka_data_export_kind_raw).isEnabled());
            Assert.assertTrue(status(activity), status(activity).contains("抓包报告读取失败"));
            page.pause().stop().destroy();
        } finally {
            Assert.assertTrue(directory.delete());
        }
    }

    /** The files serve the check on a device too; the result was saved from made-up rows. */
    @Test public void savedResultAndCatalogFilesGiveTheFiguresOfTheDeviceCheck()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        Files.write(new File(context.getFilesDir(), "yka-auto-result.json").toPath(),
                resource("saved-result-ver1.9/yka-auto-result.json"));
        YkaAutoCaptureStore.VerifiedArtifacts result =
                YkaAutoCaptureStore.readVerifiedArtifacts(context);
        JsonObject report = YkaAutoCaptureStore.readReportFor(context, result.canonicalJson);
        ActivityController<YkaDataExportActivity> page = open(report, result.warnings);
        YkaDataExportActivity activity = page.get();
        activity.findViewById(R.id.yka_data_export_kind_miaomiao).performClick();
        Assert.assertTrue(status(activity), status(activity).contains(
                "2 期 · 3 套 · 22 部件 · 2 齐套\n"
                        + "扩色 0 · 千幻 0 · 特姿 0 · 背景 3 · 图鉴 0 · 分解物 1"));

        pick(activity, text(resource("miaomiao-catalog/one-banner.json")));
        await(activity, () -> status(activity).contains("正在使用导入的目录（2026-01-02）"));
        Assert.assertTrue(status(activity), status(activity).contains(
                "1 期 · 2 套 · 17 部件 · 2 齐套\n"
                        + "扩色 0 · 千幻 0 · 特姿 0 · 背景 1 · 图鉴 0 · 分解物 1"));
        for(String name : List.of("not-a-catalog.json", "fails-in-conversion.json")) {
            pick(activity, text(resource("miaomiao-catalog/" + name)));
            await(activity, () -> ShadowDialog.getLatestDialog() != null
                    && ShadowDialog.getLatestDialog().isShowing());
            String message = ((TextView)ShadowDialog.getLatestDialog()
                    .findViewById(android.R.id.message)).getText().toString();
            Assert.assertTrue(message, message.contains("正在使用的目录没有改变"));
            Assert.assertTrue(message, message.contains(name.startsWith("not")
                    ? "\"banners\" is missing" : "an entry of the catalog has an unexpected type"));
            ShadowDialog.getLatestDialog().dismiss();
            Assert.assertTrue(status(activity), status(activity).contains("1 期 · 2 套"));
        }
        page.pause().stop().destroy();
    }

    private static byte[] resource(String name) throws Exception {
        try(java.io.InputStream input = YkaDataExportActivityTest.class
                .getResourceAsStream("/yka/" + name)) {
            return input.readAllBytes();
        }
    }

    private static String text(byte[] utf8) {
        return new String(utf8, StandardCharsets.UTF_8);
    }

    private static String customCatalog(String extra, String gallery) {
        return "{" + extra + "\"pools\":{},\"banners\":{\"g1\":{\"sets\":{}}},"
                + "\"fashionIdsByName\":{},\"fr\":" + gallery + ","
                + "\"account\":{\"id\":\"other_app\",\"name\":\"Other App\"}}";
    }

    private static void pick(YkaDataExportActivity activity, String content) {
        Uri uri = Uri.parse("content://yka.test/" + System.nanoTime());
        Shadows.shadowOf(activity.getContentResolver()).registerInputStream(uri,
                new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8)));
        ReflectionHelpers.callInstanceMethod(activity, "onCatalogPicked",
                ReflectionHelpers.ClassParameter.from(Uri.class, uri));
    }

    private static ActivityController<YkaDataExportActivity> open(JsonObject report,
                                                                  List<String> warnings)
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        Intent intent = YkaDataExportActivity.createIntent(context, CANONICAL, "", report,
                "test", new ArrayList<>(warnings), "100000000000001", "no-such-config", 1,
                "A".repeat(64), "no-such-dictionary", 1, "B".repeat(64));
        ActivityController<YkaDataExportActivity> page =
                Robolectric.buildActivity(YkaDataExportActivity.class, intent).setup();
        await(page.get(), () -> !text(page.get(), R.id.yka_data_export_output).isEmpty());
        return page;
    }

    private static JsonObject report(boolean complete, int fashions) {
        List<Integer> ids = new ArrayList<>();
        for(int index = 0; index < fashions; index++) ids.add(100 + index);
        return report(complete, ids);
    }

    private static JsonObject report(boolean complete, Iterable<Integer> fashions) {
        JsonObject report = JsonParser.parseString("{"
                + "\"account_identity\":{\"account_id\":\"100000000000001\","
                + "\"channel\":\"zulong\",\"server_id\":\"7\"},"
                + "\"data_coverage\":{\"wardrobe_presence\":{}},"
                + "\"lottery\":{\"draw_count\":{\"status\":\"observed_present\","
                + "\"by_pool_id\":{\"91\":38}}},"
                + "\"photo_info\":{\"records\":[{\"photo_ids\":[11]}]},"
                + "\"shot_src_unlocks\":{\"owned_tmp_ids\":[900]}}").getAsJsonObject();
        JsonObject wardrobe = report.getAsJsonObject("data_coverage")
                .getAsJsonObject("wardrobe_presence");
        JsonArray items = new JsonArray();
        for(int id : fashions) {
            JsonObject item = new JsonObject();
            item.addProperty("kind", "standard");
            item.addProperty("fashion_index", id);
            item.addProperty("owned", true);
            item.addProperty("ui_owned", true);
            item.addProperty("count", 1);
            items.add(item);
        }
        wardrobe.add("fashions", items);
        wardrobe.addProperty("snapshot_complete", complete);
        wardrobe.addProperty("standard_wardrobe_complete", complete);
        report.getAsJsonObject("lottery").getAsJsonObject("draw_count")
                .addProperty("snapshot_complete", complete);
        report.getAsJsonObject("photo_info").getAsJsonArray("records").get(0).getAsJsonObject()
                .addProperty("complete", complete);
        report.getAsJsonObject("shot_src_unlocks").addProperty("snapshot_complete", complete);
        return report;
    }

    private static String status(YkaDataExportActivity activity) {
        return text(activity, R.id.yka_data_export_status);
    }

    private static String text(YkaDataExportActivity activity, int id) {
        return ((TextView)activity.findViewById(id)).getText().toString();
    }

    private static void await(YkaDataExportActivity activity,
                              java.util.function.BooleanSupplier done) throws Exception {
        for(int round = 0; round < 400 && !done.getAsBoolean(); round++) {
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            Thread.sleep(25);
        }
        Assert.assertTrue(status(activity), done.getAsBoolean());
    }
}
