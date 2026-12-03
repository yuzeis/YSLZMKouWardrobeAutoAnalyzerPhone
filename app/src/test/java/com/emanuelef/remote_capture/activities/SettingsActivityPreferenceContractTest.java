package com.emanuelef.remote_capture.activities;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.Application;
import android.content.SharedPreferences;

import androidx.preference.DropDownPreference;
import androidx.preference.EditTextPreference;
import androidx.preference.PreferenceManager;
import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.activities.prefs.SettingsActivity;
import com.emanuelef.remote_capture.model.Prefs;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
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
                    "app_language", "app_language_external", "port_mapping", "filename_prefix",
                    "control_permissions", "yka_compatibility_mode"
            };
            for(String key : available)
                assertNotNull("Available setting: " + key, fragment.findPreference(key));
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
