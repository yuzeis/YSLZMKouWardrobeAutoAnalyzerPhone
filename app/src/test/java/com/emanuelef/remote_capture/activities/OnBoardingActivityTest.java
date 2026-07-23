package com.emanuelef.remote_capture.activities;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class OnBoardingActivityTest {
    private SharedPreferences preferences;

    @Before public void setUp() {
        Context context = ApplicationProvider.getApplicationContext();
        preferences = context.getSharedPreferences(
                "yka-startup-notice-test", Context.MODE_PRIVATE);
        preferences.edit().clear().commit();
    }

    @After public void tearDown() {
        preferences.edit().clear().commit();
    }

    @Test public void noticesAreShownUntilCurrentRevisionIsAccepted() {
        Assert.assertTrue(OnBoardingActivity.shouldShowNotices(preferences));

        OnBoardingActivity.markNoticesAccepted(preferences);

        Assert.assertFalse(OnBoardingActivity.shouldShowNotices(preferences));
    }

    @Test public void olderAcceptedRevisionIsShownAgain() {
        preferences.edit().putInt("yka_startup_notice_revision",
                OnBoardingActivity.NOTICE_REVISION - 1).commit();

        Assert.assertTrue(OnBoardingActivity.shouldShowNotices(preferences));
    }
}
