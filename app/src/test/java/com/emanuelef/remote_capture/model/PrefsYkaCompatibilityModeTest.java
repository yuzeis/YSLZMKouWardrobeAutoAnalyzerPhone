package com.emanuelef.remote_capture.model;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class PrefsYkaCompatibilityModeTest {
    private SharedPreferences prefs;

    @Before public void setUp() {
        Context context = ApplicationProvider.getApplicationContext();
        prefs = context.getSharedPreferences("yka-compatibility-mode-test", Context.MODE_PRIVATE);
        prefs.edit().clear().commit();
    }

    @After public void tearDown() {
        prefs.edit().clear().commit();
    }

    @Test public void missingPreferenceDefaultsToEnabled() {
        Assert.assertTrue(Prefs.isYkaCompatibilityMode(prefs));
    }

    @Test public void storedValueIsRespected() {
        prefs.edit().putBoolean(Prefs.PREF_YKA_COMPATIBILITY_MODE, false).commit();
        Assert.assertFalse(Prefs.isYkaCompatibilityMode(prefs));

        prefs.edit().putBoolean(Prefs.PREF_YKA_COMPATIBILITY_MODE, true).commit();
        Assert.assertTrue(Prefs.isYkaCompatibilityMode(prefs));
    }
}
