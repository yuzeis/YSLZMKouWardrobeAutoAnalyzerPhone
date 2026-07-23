package com.emanuelef.remote_capture.yka.audio;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertFalse;

import android.content.res.AssetFileDescriptor;
import android.content.SharedPreferences;

import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.io.IOException;

@RunWith(RobolectricTestRunner.class)
public class YkaSoundAudioResourceTest {
    @Test
    public void rawAudioResourcesArePresentAndSized() throws IOException {
        var context = RuntimeEnvironment.getApplication();

        try (AssetFileDescriptor running = context.getResources().openRawResourceFd(R.raw.yka_capture_running);
             AssetFileDescriptor complete = context.getResources().openRawResourceFd(R.raw.yka_capture_complete)) {
            assertNotNull(running);
            assertNotNull(complete);

            long runningLength = running.getLength();
            long completeLength = complete.getLength();

            assertTrue(runningLength > completeLength);
            assertTrue(runningLength > 100_000L);
            assertTrue(completeLength > 10_000L);
        }
    }

    @Test
    public void ykaSoundToggleDefaultsToTrueAndCanPersistFalse() {
        var context = Robolectric.buildActivity(com.emanuelef.remote_capture.activities.MainActivity.class)
                .setup()
                .get()
                .getApplication();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        prefs.edit().clear().commit();

        assertTrue(Prefs.isYkaSoundEnabled(prefs));

        prefs.edit().putBoolean(Prefs.PREF_YKA_SOUND_ENABLED, false).commit();
        assertFalse(Prefs.isYkaSoundEnabled(prefs));
    }
}
