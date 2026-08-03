package com.emanuelef.remote_capture;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import androidx.appcompat.app.AppCompatActivity;

import com.emanuelef.remote_capture.model.AppDescriptor;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;
import org.robolectric.shadows.ShadowPackageManager;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 35)
public class AppsLoaderTest {
    private static final String FIRST = "com.example.shared.first";
    private static final String SECOND = "com.zulong.yslzm.shared";
    private ActivityController<AppCompatActivity> controller;
    private AppCompatActivity activity;
    private ShadowPackageManager packageManager;

    @Before public void setUp() {
        controller = Robolectric.buildActivity(AppCompatActivity.class).setup();
        activity = controller.get();
        packageManager = Shadows.shadowOf(activity.getPackageManager());
        install(FIRST, 23456);
        install(SECOND, 23456);
    }

    @After public void tearDown() {
        packageManager.removePackage(FIRST);
        packageManager.removePackage(SECOND);
        controller.close();
    }

    @Test public void singleTargetSelectorKeepsEveryPackageForSharedUid() {
        ArrayList<AppDescriptor> apps = new AppsLoader(activity, true).asyncLoadAppsInfo();
        Set<String> packages = new HashSet<>();
        for(AppDescriptor app : apps)
            packages.add(app.getPackageName());
        Assert.assertTrue(packages.contains(FIRST));
        Assert.assertTrue(packages.contains(SECOND));
    }

    @SuppressWarnings("deprecation")
    private void install(String packageName, int uid) {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.uid = uid;
        info.applicationInfo.nonLocalizedLabel = packageName;
        packageManager.installPackage(info);
    }
}
