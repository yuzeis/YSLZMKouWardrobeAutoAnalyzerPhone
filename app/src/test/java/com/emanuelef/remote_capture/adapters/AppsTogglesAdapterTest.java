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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

@RunWith(RobolectricTestRunner.class)
public class AppsTogglesAdapterTest {
    @Test
    public void singleSelectionRebuildsFilteredRowsBeforeNotifyingTheHost() {
        Context context = new ContextThemeWrapper(
                ApplicationProvider.getApplicationContext(), R.style.AppTheme);
        AppDescriptor old = new AppDescriptor("Game system", () -> null,
                "com.example.old", 10001, true);
        AppDescriptor first = new AppDescriptor("Game alpha", () -> null,
                "com.example.alpha", 10002, false);
        AppDescriptor last = new AppDescriptor("Game zeta", () -> null,
                "com.example.zeta", 10003, false);
        AppDescriptor unrelated = new AppDescriptor("Other", () -> null,
                "com.example.other", 10004, false);

        for(boolean showSystem : new boolean[]{false, true}) {
            for(String filter : new String[]{"", "game", "GaMe"}) {
                AppDescriptor newTarget = filter.isEmpty() ? unrelated : last;
                AppsTogglesAdapter adapter = new AppsTogglesAdapter(
                        context, Collections.singleton(old.getPackageName()));
                adapter.setSingleSelectionMode(true);
                adapter.setShowSystemApps(showSystem);
                adapter.setFilter(filter);
                adapter.setApps(new ArrayList<>(List.of(last, old, unrelated, first)));
                List<AppDescriptor> notifications = new ArrayList<>();
                adapter.setAppToggleListener((app, checked) -> {
                    if(checked) {
                        assertEquals(app, adapter.getItem(0));
                        notifications.add(app);
                    }
                });

                assertEquals(old, adapter.getItem(0));
                adapter.handleToggle(adapter.getItemCount() - 1, true);
                List<AppDescriptor> expected = new ArrayList<>(List.of(newTarget, first));
                if(showSystem)
                    expected.add(old);
                if(filter.isEmpty())
                    expected.add(last);
                List<AppDescriptor> visible = new ArrayList<>();
                for(int position = 0; position < adapter.getItemCount(); position++)
                    visible.add(adapter.getItem(position));
                assertEquals(expected, visible);

                adapter.handleToggle(1, true);
                assertEquals(first, adapter.getItem(0));
                assertEquals(List.of(newTarget, first), notifications);
            }
        }
    }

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
