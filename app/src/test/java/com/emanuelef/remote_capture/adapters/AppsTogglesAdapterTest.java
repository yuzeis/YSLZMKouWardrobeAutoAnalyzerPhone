package com.emanuelef.remote_capture.adapters;

import android.content.Context;
import android.graphics.drawable.Drawable;
import android.view.ContextThemeWrapper;
import android.widget.FrameLayout;

import androidx.collection.ArraySet;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.model.AppDescriptor;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import java.util.Collections;

import static org.junit.Assert.assertNull;

@RunWith(RobolectricTestRunner.class)
public class AppsTogglesAdapterTest {
    @Test
    public void invalidPositionsReturnNullAndRecycledIconIsCleared() {
        Context context = new ContextThemeWrapper(
                ApplicationProvider.getApplicationContext(), R.style.AppTheme);
        AppsTogglesAdapter adapter = new AppsTogglesAdapter(context, new ArraySet<>());
        AppDescriptor app = new AppDescriptor("Test", () -> null, "com.example.test", 10001, false);
        adapter.setApps(Collections.singletonList(app));

        assertNull(adapter.getItem(-1));
        assertNull(adapter.getItem(adapter.getItemCount()));

        FrameLayout parent = new FrameLayout(context);
        AppsTogglesAdapter.AppViewHolder holder = adapter.onCreateViewHolder(parent, 0);
        adapter.onBindViewHolder(holder, 0);
        Drawable first = holder.icon.getDrawable();
        org.junit.Assert.assertNotNull(first);

        adapter.onViewRecycled(holder);
        assertNull(holder.icon.getDrawable());
    }
}
