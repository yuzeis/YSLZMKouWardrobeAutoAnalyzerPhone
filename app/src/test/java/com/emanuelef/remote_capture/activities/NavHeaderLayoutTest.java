package com.emanuelef.remote_capture.activities;

import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Rect;
import android.view.ContextThemeWrapper;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.TextView;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.GraphicsMode;

@RunWith(RobolectricTestRunner.class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = 35, qualifiers = "w411dp-h914dp-420dpi")
public class NavHeaderLayoutTest {
    @Test public void headerTextsNeverOverlap() {
        for(float fontScale : new float[] { 1f, 1.3f, 2f }) {
            View header = layout(fontScale);
            int[] ids = { R.id.app_logo, R.id.app_name, R.id.app_version, R.id.yka_dictionary_status };
            for(int first = 0; first < ids.length; first++) {
                Rect bounds = bounds(header, ids[first]);
                Assert.assertTrue(bounds.top >= 0 && bounds.bottom <= header.getHeight()
                        && bounds.left >= 0 && bounds.right <= header.getWidth());
                for(int second = first + 1; second < ids.length; second++)
                    Assert.assertFalse("font scale " + fontScale + ": " + first + " over " + second,
                            Rect.intersects(bounds, bounds(header, ids[second])));
            }
            int minimum = header.getResources().getDimensionPixelSize(R.dimen.drawer_header_height);
            Assert.assertTrue(header.getHeight() >= minimum);
            // A long version name may take a second line, which is less than 20 dp.
            if(fontScale == 1f) Assert.assertTrue("" + header.getHeight(),
                    header.getHeight() < minimum + Math.round(20 * header.getResources()
                            .getDisplayMetrics().density));
        }
    }

    static View layout(float fontScale) {
        Context base = ApplicationProvider.getApplicationContext();
        Configuration configuration = new Configuration(base.getResources().getConfiguration());
        configuration.fontScale = fontScale;
        Context context = new ContextThemeWrapper(
                base.createConfigurationContext(configuration), R.style.AppTheme);
        View header = LayoutInflater.from(context).inflate(R.layout.nav_header,
                new FrameLayout(context), false);
        ((TextView) header.findViewById(R.id.app_version))
                .setText("Ver1.9-beta4-experimental-GesegneteWeihnachten");
        ((TextView) header.findViewById(R.id.yka_dictionary_status)).setText("C2 dictionary v10 | bundled");
        float density = context.getResources().getDisplayMetrics().density;
        header.measure(View.MeasureSpec.makeMeasureSpec(Math.round(280 * density),
                        View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        header.layout(0, 0, header.getMeasuredWidth(), header.getMeasuredHeight());
        return header;
    }

    private static Rect bounds(View header, int id) {
        View view = header.findViewById(id);
        return new Rect(view.getLeft(), view.getTop(), view.getRight(), view.getBottom());
    }
}
