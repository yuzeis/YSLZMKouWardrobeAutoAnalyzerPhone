package com.emanuelef.remote_capture;

import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.util.Collections;

@RunWith(RobolectricTestRunner.class)
public class PCAPdroidAppFilterTest {
    @Test public void startupCleanupRemovesMissingTargetWithoutMutatingPreferenceSet() {
        PCAPdroid application = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(application);
        String missing = "com.example.missing.target";
        prefs.edit().putStringSet(Prefs.PREF_APP_FILTER,
                Collections.singleton(missing)).commit();

        application.removeUninstalledAppsFromAppFilter();

        Assert.assertTrue(Prefs.getAppFilter(prefs).isEmpty());
    }
}
