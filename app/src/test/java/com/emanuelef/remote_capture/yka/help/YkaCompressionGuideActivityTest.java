package com.emanuelef.remote_capture.yka.help;

import static org.junit.Assert.assertTrue;

import android.widget.TextView;

import com.emanuelef.remote_capture.R;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class YkaCompressionGuideActivityTest {
    @Test
    public void rendersTheImplementedFormatsAndLimits() {
        YkaCompressionGuideActivity activity = Robolectric
                .buildActivity(YkaCompressionGuideActivity.class)
                .setup()
                .get();

        String raw = ((TextView) activity.findViewById(
                R.id.yka_compression_guide_raw)).getText().toString();
        String compact = ((TextView) activity.findViewById(
                R.id.yka_compression_guide_compact)).getText().toString();
        String validation = ((TextView) activity.findViewById(
                R.id.yka_compression_guide_validation)).getText().toString();
        String boundary = ((TextView) activity.findViewById(
                R.id.yka_compression_guide_boundary)).getText().toString();

        assertTrue(raw.contains("canonical"));
        assertTrue(compact.contains("YSLZM-WIRE-2"));
        assertTrue(validation.contains("16 MiB"));
        assertTrue(validation.contains("2800"));
        assertTrue(boundary.contains("Compression is not encryption"));
    }
}
