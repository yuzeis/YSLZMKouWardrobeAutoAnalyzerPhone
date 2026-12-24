package com.emanuelef.remote_capture.yka.compat;

import android.app.Application;
import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.File;
import java.nio.file.Files;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 35, application = Application.class, manifest = Config.NONE)
public class YkaRetiredDataTest {
    @Test public void deletesOnlyTheAssetPageFiles() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        File dataDir = new File(context.getApplicationInfo().dataDir);
        File[] retired = {
                file(context.getNoBackupFilesDir(), "yka-asset-shares/endpoint/record.json"),
                file(context.getNoBackupFilesDir(), "yka-display-catalog"),
                file(dataDir, "app_webview/Default/Local Storage/leveldb/LOG"),
                file(context.getCacheDir(), "yka-share/YKAPhone-assets-1.json")};
        File[] kept = {
                file(context.getNoBackupFilesDir(), "other"),
                file(context.getFilesDir(), "yka-auto-result.json"),
                file(context.getCacheDir(), "yka-share/YKAPhone-report-1.json")};

        YkaRetiredData.delete(context);
        for(File file : retired) Assert.assertFalse(file.getPath(), file.exists());
        Assert.assertFalse(new File(context.getNoBackupFilesDir(), "yka-asset-shares").exists());
        for(File file : kept) Assert.assertTrue(file.getPath(), file.exists());
        YkaRetiredData.delete(context);
    }

    private static File file(File parent, String path) throws Exception {
        File file = new File(parent, path);
        Files.createDirectories(file.getParentFile().toPath());
        Files.write(file.toPath(), new byte[]{1});
        return file;
    }
}
