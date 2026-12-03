package com.emanuelef.remote_capture.activities;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.collection.ArraySet;
import androidx.core.view.MenuProvider;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.fragments.AppsToggles;
import com.emanuelef.remote_capture.model.AppDescriptor;
import com.emanuelef.remote_capture.model.Prefs;

import java.util.Set;

public class AppFilterActivity extends BaseActivity implements MenuProvider {
    private static final String TAG = "AppFilterActivity";
    public static final String EXTRA_YKA_SINGLE_TARGET = "yka_single_target";
    private boolean mYkaSingleTarget;
    private AppFilterFragment mFragment;

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mYkaSingleTarget = getIntent().getBooleanExtra(EXTRA_YKA_SINGLE_TARGET, false);
        setTitle(R.string.target_apps);
        setContentView(R.layout.fragment_activity);
        addMenuProvider(this);
        displayBackAction();

        if (savedInstanceState != null)
            mFragment = (AppFilterFragment) getSupportFragmentManager().getFragment(savedInstanceState, "fragment");
        if (mFragment == null)
            mFragment = new AppFilterFragment();

        getSupportFragmentManager().beginTransaction()
                .replace(R.id.fragment, mFragment)
                .commit();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            overrideActivityTransition(OVERRIDE_TRANSITION_OPEN, 0, 0);
        else
            overridePendingTransition(0, 0);
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        getSupportFragmentManager().putFragment(outState, "fragment", mFragment);
    }

    @Override
    public void onCreateMenu(@NonNull Menu menu, MenuInflater inflater) {
        inflater.inflate(R.menu.hint_menu, menu);
    }

    @Override
    public boolean onMenuItemSelected(@NonNull MenuItem item) {
        int id = item.getItemId();

        if (id == R.id.show_hint) {
            Utils.showHelpDialog(this, mYkaSingleTarget
                    ? R.string.yka_custom_target_help : R.string.target_apps_help);
            return true;
        }

        return false;
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if(mFragment.onBackPressed())
            return;

        super.onBackPressed();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0);
        else
            overridePendingTransition(0, 0);
    }

    public static class AppFilterFragment extends AppsToggles {
        private final Set<String> mSelectedApps = new ArraySet<>();
        private @Nullable SharedPreferences mPrefs;
        private boolean mYkaSingleTarget;

        @Override
        public void onAttach(@NonNull Context context) {
            super.onAttach(context);
            mPrefs = PreferenceManager.getDefaultSharedPreferences(context);
            mYkaSingleTarget = requireActivity().getIntent()
                    .getBooleanExtra(EXTRA_YKA_SINGLE_TARGET, false);
            assert mPrefs != null;

            mSelectedApps.clear();

            Set<String> saved = Prefs.getStringSet(mPrefs, Prefs.PREF_APP_FILTER);
            if(!saved.isEmpty()) {
                Log.d(TAG, "Loading " + saved.size() + " target apps");
                mSelectedApps.addAll(saved);
            }
        }

        @Override
        public void onDetach() {
            super.onDetach();
            mPrefs = null;
        }

        @Override
        public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
            super.onViewCreated(view, savedInstanceState);
            mAdapter.setSingleSelectionMode(mYkaSingleTarget);
        }

        @Override
        protected Set<String> getCheckedApps() {
            return mSelectedApps;
        }

        @Override
        protected boolean includeSharedUidPackages() {
            return mYkaSingleTarget;
        }

        @Override
        public void onAppToggled(AppDescriptor app, boolean checked) {
            String packageName = app.getPackageName();
            if(mSelectedApps.contains(packageName) == checked)
                return; // nothing to do

            if(checked && mYkaSingleTarget)
                mSelectedApps.clear();
            if(checked)
                mSelectedApps.add(packageName);
            else
                mSelectedApps.remove(packageName);

            Log.d(TAG, "Saving " + mSelectedApps.size() + " target apps");

            if(mPrefs == null)
                return;

            SharedPreferences.Editor editor = mPrefs.edit()
                    .putStringSet(Prefs.PREF_APP_FILTER, new ArraySet<>(mSelectedApps));
            if(mYkaSingleTarget) {
                if(checked) {
                    editor.putString(Prefs.PREF_YKA_TARGET_SOURCE,
                            Prefs.YKA_TARGET_SOURCE_CUSTOM)
                            .putString(Prefs.PREF_YKA_CUSTOM_TARGET_CONFIRMED,
                                    packageName);
                } else {
                    editor.remove(Prefs.PREF_YKA_CUSTOM_TARGET_CONFIRMED);
                }
            }
            editor.apply();
        }
    }
}
