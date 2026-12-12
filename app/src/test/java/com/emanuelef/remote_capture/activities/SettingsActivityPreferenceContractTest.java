package com.emanuelef.remote_capture.activities;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.app.LocaleManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Looper;

import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.os.LocaleListCompat;
import androidx.preference.DropDownPreference;
import androidx.preference.EditTextPreference;
import androidx.preference.ListPreference;
import androidx.preference.PreferenceManager;
import androidx.preference.TwoStatePreference;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.activities.prefs.SettingsActivity;
import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 27, application = Application.class)
public class SettingsActivityPreferenceContractTest {
    @Test public void unsupportedCaptureControlsAreAbsentWhileAvailableSettingsRemain() {
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            SettingsActivity.SettingsFragment fragment = getSettingsFragment(controller.get());
            String[] unsupported = {
                    "http_server_port", "auto_block_private_dns", "tls_decryption",
                    "mitm_setup_wizard", "mitmproxy_opts", "block_quic_mode",
                    "socks5_settings", "root_capture", "capture_interface",
                    "restart_on_disconnect", "pcapng_format", "dump_extensions",
                    "malware_detection", "ip_mode"
            };
            for(String key : unsupported)
                assertNull("Unsupported setting: " + key, fragment.findPreference(key));
            String[] available = {
                    "geolocation", "full_payload", "dns_settings", "vpn_exceptions",
                    "app_language", "yka_sound_enabled", "port_mapping", "filename_prefix",
                    "control_permissions", "yka_compatibility_mode"
            };
            for(String key : available)
                assertNotNull("Available setting: " + key, fragment.findPreference(key));
            assertNull(fragment.findPreference("app_language_external"));
        } finally {
            controller.pause().stop().destroy();
        }
    }

    @Test public void commonSwitchesShareTheCapturePreferences() {
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            SettingsActivity.SettingsFragment fragment = getSettingsFragment(controller.get());
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(controller.get());
            TwoStatePreference sound = fragment.findPreference(Prefs.PREF_YKA_SOUND_ENABLED);
            TwoStatePreference compatibility = fragment.findPreference(Prefs.PREF_YKA_COMPATIBILITY_MODE);
            assertTrue(sound.isChecked());
            assertTrue(compatibility.isChecked());
            sound.performClick();
            assertFalse(Prefs.isYkaSoundEnabled(prefs));
            assertTrue(Prefs.isYkaCompatibilityMode(prefs));
            compatibility.performClick();
            assertFalse(Prefs.isYkaCompatibilityMode(prefs));
        } finally {
            controller.pause().stop().destroy();
        }
    }

    @Test @Config(sdk = {23, 27}, qualifiers = "zh-rSG")
    public void singaporeChineseUsesChineseResourcesByDefault() {
        Application app = ApplicationProvider.getApplicationContext();
        assertEquals("设置", app.getString(R.string.title_activity_settings));
        assertEquals("抓包分析", app.getString(R.string.yka_analyze_title));
        assertEquals("导入码", app.getString(R.string.yka_export_title));
    }

    @Test @Config(sdk = {23, 27}, qualifiers = "en-rSG")
    public void selectingChineseFromSingaporeEnglishUpdatesTheActivityAndService() {
        Application app = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(app);
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            ListPreference language = getSettingsFragment(controller.get())
                    .findPreference(Prefs.PREF_APP_LANGUAGE);
            assertEquals("system", language.getValue());
            assertEquals("en", Utils.getPrimaryLocale(controller.get()).getLanguage());
            assertEquals("简体中文", language.getEntries()[1]);
            assertEquals("English", language.getEntries()[2]);
            assertTrue(language.callChangeListener("zh-Hans"));
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            assertEquals("zh-Hans", Prefs.getAppLocale(prefs));
            assertEquals("zh", Utils.getPrimaryLocale(controller.get()).getLanguage());
            assertEquals("设置", controller.get().getTitle());
            assertEquals("YKAPhone 在线诊断", Utils.localizedContext(app)
                    .getString(R.string.yka_upload_notification_title));
        } finally {
            controller.pause().stop().destroy();
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.getEmptyLocaleList());
        }
    }

    // Robolectric shares Resources with the Application on these SDKs. Give the activity its
    // own resources so AppCompat can still read the system locale when clearing an override.
    public static class IsolatedSettingsActivity extends SettingsActivity {
        @Override protected void attachBaseContext(Context base) {
            Configuration config = new Configuration();
            config.setLocale(Utils.getPrimaryLocale(base));
            super.attachBaseContext(base.createConfigurationContext(config));
        }
    }

    @Test @Config(sdk = {23, 27}, qualifiers = "en-rSG")
    public void coldLaunchWithCustomTargetRestoresChineseAndCanReturnToSystem() {
        Application app = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(app);
        prefs.edit().putString(Prefs.PREF_APP_LANGUAGE, "zh-Hans")
                .putString(Prefs.PREF_YKA_TARGET_SOURCE, Prefs.YKA_TARGET_SOURCE_CUSTOM).apply();
        Utils.restoreAppLanguage(app);
        ActivityController<IsolatedSettingsActivity> controller =
                Robolectric.buildActivity(IsolatedSettingsActivity.class).setup();
        try {
            ListPreference language = getSettingsFragment(controller.get())
                    .findPreference(Prefs.PREF_APP_LANGUAGE);
            assertEquals("zh-Hans", language.getValue());
            assertEquals("设置", controller.get().getTitle());
            assertEquals("抓包分析", controller.get().getString(R.string.yka_analyze_title));
            assertEquals("System language before clearing the selection",
                    "en", Utils.getPrimaryLocale(app).getLanguage());
            assertTrue(language.callChangeListener("system"));
            Shadows.shadowOf(Looper.getMainLooper()).idle();
            assertNull(Prefs.getAppLocale(prefs));
            assertEquals(Prefs.YKA_TARGET_SOURCE_CUSTOM, Prefs.getYkaTargetSource(prefs));
            assertTrue(AppCompatDelegate.getApplicationLocales().isEmpty());
            assertEquals("Settings", controller.get().getTitle());
            assertEquals("Settings", Utils.localizedContext(app).getString(R.string.title_activity_settings));
        } finally {
            controller.pause().stop().destroy();
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.getEmptyLocaleList());
        }
    }

    @Test @Config(sdk = 35, qualifiers = "en-rSG")
    public void modernAndroidUsesTheSystemPerAppLanguageWithoutOpeningAnotherPage() {
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            SettingsActivity activity = controller.get();
            LocaleManager manager = activity.getSystemService(LocaleManager.class);
            ListPreference language = getSettingsFragment(activity).findPreference(Prefs.PREF_APP_LANGUAGE);
            assertTrue(language.isVisible());
            assertTrue(language.callChangeListener("zh-Hans"));
            assertEquals("zh-Hans", manager.getApplicationLocales().toLanguageTags());
            assertTrue(language.callChangeListener("en-US"));
            assertEquals("en-US", manager.getApplicationLocales().toLanguageTags());
            assertTrue(language.callChangeListener("system"));
            assertTrue(manager.getApplicationLocales().isEmpty());
        } finally {
            controller.pause().stop().destroy();
        }
    }

    @Test public void manualCollectorIsEditableAndStoresNormalizedValues() {
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            SettingsActivity activity = controller.get();
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(activity);
            SettingsActivity.SettingsFragment fragment = getSettingsFragment(activity);
            DropDownPreference route = fragment.findPreference(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE);
            EditTextPreference host = fragment.findPreference(Prefs.PREF_COLLECTOR_IP_KEY);
            EditTextPreference port = fragment.findPreference(Prefs.PREF_COLLECTOR_PORT_KEY);
            assertFalse(host.isVisible());
            assertFalse(port.isVisible());
            assertTrue(route.callChangeListener(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL));
            route.setValue(Prefs.YKA_REMOTE_COLLECTOR_ROUTE_MANUAL);
            assertTrue(host.isVisible());
            assertTrue(port.isVisible());

            // The preference dialog lets the listener persist and display the normalized value.
            assertFalse(host.callChangeListener(" collector.example "));
            assertFalse(port.callChangeListener(" 23456 "));
            assertEquals("collector.example", host.getText());
            assertEquals("23456", port.getText());
            assertEquals(host.getText(), prefs.getString(Prefs.PREF_COLLECTOR_IP_KEY, null));
            assertEquals(port.getText(), prefs.getString(Prefs.PREF_COLLECTOR_PORT_KEY, null));

            assertFalse(host.callChangeListener("invalid host"));
            assertFalse(port.callChangeListener("65536"));
            assertEquals("collector.example", host.getText());
            assertEquals("23456", port.getText());
        } finally {
            controller.pause().stop().destroy();
        }
    }

    @Test public void openingSettingsShowsOfficialRouteForAnOldSelection() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(
                ApplicationProvider.getApplicationContext());
        prefs.edit().putString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, "backup").commit();
        ActivityController<SettingsActivity> controller =
                Robolectric.buildActivity(SettingsActivity.class).setup();
        try {
            SettingsActivity.SettingsFragment fragment = getSettingsFragment(controller.get());
            DropDownPreference route = fragment.findPreference(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE);
            assertArrayEquals(new CharSequence[]{"official", "manual"}, route.getEntryValues());
            assertEquals("official", route.getValue());
            assertEquals("official", prefs.getString(Prefs.PREF_YKA_REMOTE_COLLECTOR_ROUTE, null));
        } finally {
            controller.pause().stop().destroy();
        }
    }

    private static SettingsActivity.SettingsFragment getSettingsFragment(SettingsActivity activity) {
        activity.getSupportFragmentManager().executePendingTransactions();
        return (SettingsActivity.SettingsFragment) activity.getSupportFragmentManager()
                .findFragmentByTag("root");
    }
}
