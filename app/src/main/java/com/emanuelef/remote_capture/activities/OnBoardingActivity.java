/*
 * This file is part of PCAPdroid.
 *
 * PCAPdroid is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * PCAPdroid is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with PCAPdroid.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Copyright 2020-22 - Emanuele Faranda
 */

package com.emanuelef.remote_capture.activities;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.text.method.LinkMovementMethod;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.model.Prefs;
import com.github.appintro.AppIntro;
import com.github.appintro.AppIntroBaseFragment;
import com.github.appintro.model.SliderPagerBuilder;

import org.jetbrains.annotations.Nullable;

public class OnBoardingActivity extends AppIntro {
    private static final String TAG = "OnBoardingActivity";
    private static final String ARG_NOTICE_BODY = "yka_notice_body";
    private static final String ARG_NOTICE_STEP = "yka_notice_step";
    private static final String ARG_NOTICE_TINT = "yka_notice_tint";
    private static final String PREF_NOTICE_REVISION = "yka_startup_notice_revision";
    public static final int NOTICE_REVISION = 1;
    public static final String ENABLE_BACK_BUTTON = "back_enabled";
    private boolean mBackEnabled;

    public static boolean shouldShowNotices(SharedPreferences preferences) {
        return preferences.getInt(PREF_NOTICE_REVISION, 0) < NOTICE_REVISION;
    }

    public static void markNoticesAccepted(SharedPreferences preferences) {
        preferences.edit().putInt(PREF_NOTICE_REVISION, NOTICE_REVISION).apply();
    }

    public static class OnBoardingFragment extends AppIntroBaseFragment {
        @Override
        protected int getLayoutId() {
            return R.layout.yka_startup_notice_slide;
        }

        public static OnBoardingFragment createInstance(CharSequence title,
                                                        CharSequence description,
                                                        CharSequence step,
                                                        int imageRes,
                                                        int semanticColor) {
            OnBoardingFragment fragment = new OnBoardingFragment();
            Bundle args = new SliderPagerBuilder()
                    .title(title)
                    .imageDrawable(imageRes)
                    .backgroundColorRes(R.color.backgroundColor)
                    .titleColorRes(semanticColor)
                    .descriptionColorRes(R.color.ykaText)
                    .build().toBundle();

            args.putCharSequence(ARG_NOTICE_BODY, description);
            args.putCharSequence(ARG_NOTICE_STEP, step);
            args.putInt(ARG_NOTICE_TINT, semanticColor);
            fragment.setArguments(args);

            return fragment;
        }

        @Nullable
        @Override
        public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
            View view = super.onCreateView(inflater, container, savedInstanceState);
            if(view == null)
                return null;

            Bundle args = getArguments();
            assert args != null;

            TextView tv = view.findViewById(R.id.description);
            tv.setAutoLinkMask(0);
            tv.setMovementMethod(LinkMovementMethod.getInstance());
            tv.setText(args.getCharSequence(ARG_NOTICE_BODY));

            TextView step = view.findViewById(R.id.yka_notice_step);
            step.setText(args.getCharSequence(ARG_NOTICE_STEP));

            ImageView image = view.findViewById(R.id.image);
            int tint = args.getInt(ARG_NOTICE_TINT);
            if(tint > 0)
                image.setColorFilter(ContextCompat.getColor(view.getContext(), tint));

            return view;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        setImmersiveMode();

        Intent intent = getIntent();
        if(intent != null)
            mBackEnabled = intent.getBooleanExtra(ENABLE_BACK_BUTTON, false);

        addSlide(OnBoardingFragment.createInstance(
                getString(R.string.yka_notice_risk_title),
                getText(R.string.yka_notice_risk_message),
                getString(R.string.yka_notice_step, 1, 3),
                R.drawable.ic_exclamation_triangle_solid,
                R.color.ykaRose));

        addSlide(OnBoardingFragment.createInstance(
                getString(R.string.yka_notice_license_title),
                getText(R.string.yka_notice_license_message),
                getString(R.string.yka_notice_step, 2, 3),
                R.drawable.ic_copyright,
                R.color.ykaGold));

        addSlide(OnBoardingFragment.createInstance(
                getString(R.string.yka_notice_free_title),
                getText(R.string.yka_notice_free_message),
                getString(R.string.yka_notice_step, 3, 3),
                R.drawable.ic_check_solid,
                R.color.ykaMint));

        showStatusBar(true);
        setSkipButtonEnabled(!mBackEnabled);
        setIndicatorEnabled(true);
        setSystemBackButtonLocked(!mBackEnabled);
        setSkipText(R.string.yka_notice_exit_button);
        setDoneText(R.string.yka_notice_agree_button);

        // Theme
        int colorAccent = ContextCompat.getColor(this, R.color.colorAccent);
        setIndicatorColor(colorAccent, ContextCompat.getColor(this, R.color.colorAccentLight));
        setBackArrowColor(colorAccent);
        setColorSkipButton(colorAccent);
        setNextArrowColor(colorAccent);
        setColorDoneText(colorAccent);
    }

    @Override
    protected void onSkipPressed(@Nullable Fragment currentFragment) {
        Log.d(TAG, "onSkipPressed");
        finishAffinity();
    }

    @Override
    protected void onDonePressed(@Nullable Fragment currentFragment) {
        Log.d(TAG, "onDonePressed");
        super.onDonePressed(currentFragment);
        markNoticesAccepted(PreferenceManager.getDefaultSharedPreferences(this));
        runMainActivity();
    }

    private void runMainActivity() {
        Prefs.refreshAppVersion(PreferenceManager.getDefaultSharedPreferences(this));

        if(mBackEnabled) {
            finish();
            return;
        }

        Intent intent = new Intent(this, MainActivity.class);
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(intent);
        finish();
    }
}
