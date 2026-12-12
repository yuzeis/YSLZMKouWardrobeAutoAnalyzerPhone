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
 * Copyright 2020-21 - Emanuele Faranda
 */

package com.emanuelef.remote_capture.activities.prefs;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.AttributeSet;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.graphics.Insets;
import androidx.core.os.LocaleListCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;
import androidx.fragment.app.FragmentTransaction;
import androidx.preference.DropDownPreference;
import androidx.preference.EditTextPreference;
import androidx.preference.ListPreference;
import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.BaseActivity;
import com.emanuelef.remote_capture.fragments.prefs.DnsSettings;
import com.emanuelef.remote_capture.fragments.prefs.GeoipSettings;
import com.emanuelef.remote_capture.interfaces.FragmentViewCreatedListener;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.upload.YkaCollectorEndpoint;
import com.emanuelef.remote_capture.R;

import java.util.Locale;

public class SettingsActivity extends BaseActivity implements PreferenceFragmentCompat.OnPreferenceStartFragmentCallback,
        FragmentManager.OnBackStackChangedListener,
        FragmentViewCreatedListener {
    private static final String TAG = "SettingsActivity";
    public static final String TARGET_PREF_EXTRA = "target_pref";
    private WindowInsetsCompat mInsets = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle(R.string.title_activity_settings); // note: setting via manifest does not honor custom locale
        displayBackAction();
        setContentView(R.layout.fragment_activity);

        if(savedInstanceState == null)
            getSupportFragmentManager().beginTransaction()
                    .replace(R.id.fragment, new SettingsFragment(), "root")
                    .commit();

        getSupportFragmentManager().addOnBackStackChangedListener(this);
    }

    @Nullable
    @Override
    public View onCreateView(@Nullable View parent, @NonNull String name, @NonNull Context context, @NonNull AttributeSet attrs) {
        View view = super.onCreateView(parent, name, context, attrs);
        if (view != null)
            ViewCompat.setOnApplyWindowInsetsListener(view, (v, windowInsets) -> {
                mInsets = windowInsets;
                return windowInsets;
            });

        return view;
    }

    @Override
    public void onFragmentViewCreated(@NonNull View view) {
        // necessary, otherwise insets are not dispatched after fragment replace
        if (mInsets != null)
            ViewCompat.dispatchApplyWindowInsets(view, mInsets);
    }

    @Override
    public boolean onPreferenceStartFragment(@NonNull PreferenceFragmentCompat caller, @NonNull Preference pref) {
        PreferenceFragmentCompat targetFragment = null;
        String prefKey = pref.getKey();

        Log.d(TAG, "startFragment: " + prefKey);

        if(prefKey.equals("geolocation")) {
            targetFragment = new GeoipSettings();
            setTitle(R.string.geolocation);
        } else if(prefKey.equals("dns_settings")) {
            targetFragment = new DnsSettings();
            setTitle(R.string.dns_servers);
        }

        if(targetFragment != null) {
            getSupportFragmentManager()
                    .beginTransaction()
                    .replace(R.id.fragment, targetFragment, pref.getKey())
                    .setTransition(FragmentTransaction.TRANSIT_FRAGMENT_OPEN)
                    .addToBackStack(pref.getKey())
                    .commit();
            return true;
        }

        return false;
    }

    @Override
    public void onBackStackChanged() {
        Fragment f = getSupportFragmentManager().findFragmentById(R.id.fragment);
        if(f instanceof SettingsFragment) {
            setTitle(R.string.title_activity_settings);

            var view = f.getView();
            if ((mInsets != null) && (view != null))
                ViewCompat.dispatchApplyWindowInsets(view, mInsets);
        }
    }

    public static class SettingsFragment extends PreferenceFragmentCompat {
        @Override
        public void onCreatePreferences(Bundle savedInstanceState, String rootKey) {
            Prefs.migrateYkaRemoteCollector(PreferenceManager.getDefaultSharedPreferences(requireContext()));
            setPreferencesFromResource(R.xml.root_preferences, rootKey);
            setupExporterPrefs();
            setupVpnExceptionsPref();
            setupOtherPrefs();

            Intent intent = requireActivity().getIntent();
            if(intent != null) {
                String target_pref = intent.getStringExtra(TARGET_PREF_EXTRA);
                if(target_pref != null)
                    scrollToPreference(target_pref);
            }
        }

        @Override
        public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
            super.onViewCreated(view, savedInstanceState);

            ViewCompat.setOnApplyWindowInsetsListener(view, (v, windowInsets) -> {
                Insets insets = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars() |
                        WindowInsetsCompat.Type.displayCutout());
                v.setPadding(insets.left, insets.top, insets.right, insets.bottom);

                return WindowInsetsCompat.CONSUMED;
            });
        }

        private @NonNull <T extends Preference> T requirePreference(String key) {
            T pref = findPreference(key);
            if(pref == null)
                throw new IllegalStateException();
            return pref;
        }

        private void setupExporterPrefs() {
            DropDownPreference routePref = requirePreference(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE);
            EditTextPreference hostPref = requirePreference(Prefs.PREF_COLLECTOR_IP_KEY);
            EditTextPreference portPref = requirePreference(Prefs.PREF_COLLECTOR_PORT_KEY);
            hostPref.setOnPreferenceChangeListener((preference, newValue) -> {
                String host = newValue.toString().trim();
                if(YkaCollectorEndpoint.isValidHostname(host))
                    hostPref.setText(host);
                // setText has already saved the normalized value and updated the summary.
                return false;
            });
            portPref.setOnBindEditTextListener(editText -> editText.setInputType(InputType.TYPE_CLASS_NUMBER));
            portPref.setOnPreferenceChangeListener((preference, newValue) -> {
                String port = newValue.toString().trim();
                if(Utils.validatePort(port))
                    portPref.setText(port);
                return false;
            });

            boolean manual = Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL.equals(routePref.getValue());
            hostPref.setVisible(manual);
            portPref.setVisible(manual);
            routePref.setOnPreferenceChangeListener((preference, newValue) -> {
                String route = newValue.toString();
                boolean custom = Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL.equals(route);
                if(!custom && Prefs.getYkaRemoteCollectorHost(route) == null)
                    return false;
                hostPref.setVisible(custom);
                portPref.setVisible(custom);
                return true;
            });
        }

        private void setupVpnExceptionsPref() {
            Preference vpnExceptions = requirePreference(Prefs.PREF_VPN_EXCEPTIONS);
            vpnExceptions.setOnPreferenceClickListener(preference -> {
                startActivity(new Intent(requireContext(), VpnExemptionsActivity.class));
                return true;
            });
        }

        private void setupAppLanguagePref() {
            ListPreference language = requirePreference(Prefs.PREF_APP_LANGUAGE);
            String[] tags = Utils.getSupportedLocales(requireContext());
            String[] values = new String[tags.length + 1];
            CharSequence[] labels = new CharSequence[values.length];
            values[0] = "system";
            labels[0] = getString(R.string.system_default);
            for(int i = 0; i < tags.length; i++) {
                Locale locale = Locale.forLanguageTag(tags[i]);
                values[i + 1] = tags[i];
                if("zh-Hans".equals(tags[i])) labels[i + 1] = "简体中文";
                else if("en-US".equals(tags[i])) labels[i + 1] = "English";
                else labels[i + 1] = locale.getDisplayName(locale);
            }
            language.setEntries(labels);
            language.setEntryValues(values);
            language.setOnPreferenceChangeListener((preference, newValue) -> {
                String tag = (String) newValue;
                if(Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(requireContext());
                    prefs.edit().putString(Prefs.PREF_APP_LANGUAGE, tag).apply();
                }
                Utils.applyAppLanguage(tag);
                return true;
            });
        }

        @Override public void onResume() {
            super.onResume();
            // The system per-app language can also change while this screen is in the background.
            ListPreference language = requirePreference(Prefs.PREF_APP_LANGUAGE);
            LocaleListCompat current = AppCompatDelegate.getApplicationLocales();
            String selected = "system";
            if(!current.isEmpty()) {
                Locale first = current.get(0);
                for(CharSequence tag : language.getEntryValues()) {
                    if(!"system".contentEquals(tag) && Locale.forLanguageTag(tag.toString())
                            .getLanguage().equals(first.getLanguage())) {
                        selected = tag.toString();
                        break;
                    }
                }
            }
            language.setValue(selected);
        }

        private void setupOtherPrefs() {
            setupAppLanguagePref();

            Preference portMapping = requirePreference(Prefs.PREF_PORT_MAPPING);
            portMapping.setOnPreferenceClickListener(preference -> {
                Intent intent = new Intent(requireContext(), PortMapActivity.class);
                startActivity(intent);
                return true;
            });

            Preference ctrlPerm = requirePreference("control_permissions");
            ctrlPerm.setOnPreferenceClickListener(preference -> {
                Intent intent = new Intent(requireContext(), EditCtrlPermissions.class);
                startActivity(intent);
                return true;
            });
        }
    }
}
