package com.emanuelef.remote_capture.yka.export;

import android.content.Context;
import android.content.Intent;
import android.widget.EditText;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

import java.util.ArrayList;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27)
public class YkaExportActivityTest {
    @Test public void captureIntentCarriesRawJsonAndIdentity() {
        Context context = ApplicationProvider.getApplicationContext();
        ArrayList<String> warnings = new ArrayList<>();
        warnings.add("compatibility notice");

        Intent intent = YkaExportActivity.createIntent(context, "[[\"lx29\",0,0]]",
                "automatic capture", warnings, "100000000000001");

        Assert.assertEquals("[[\"lx29\",0,0]]",
                intent.getStringExtra(YkaExportActivity.EXTRA_CANONICAL_JSON));
        Assert.assertEquals("automatic capture",
                intent.getStringExtra(YkaExportActivity.EXTRA_SOURCE_NAME));
        Assert.assertEquals(warnings,
                intent.getStringArrayListExtra(YkaExportActivity.EXTRA_WARNINGS));
        Assert.assertEquals("100000000000001",
                intent.getStringExtra(YkaExportActivity.EXTRA_ACCOUNT_ID));
    }

    @Test public void openingCaptureIntentImmediatelyFillsRawJsonInput() {
        Context context = ApplicationProvider.getApplicationContext();
        String rawJson = "[[\"lx29\",0,0]]";
        Intent intent = YkaExportActivity.createIntent(context, rawJson,
                "automatic capture", new ArrayList<>(), "100000000000001");

        ActivityController<YkaExportActivity> controller =
                Robolectric.buildActivity(YkaExportActivity.class, intent).create();
        EditText input = controller.get().findViewById(R.id.yka_export_input);
        Assert.assertEquals(rawJson, input.getText().toString());
        controller.destroy();
    }
}
