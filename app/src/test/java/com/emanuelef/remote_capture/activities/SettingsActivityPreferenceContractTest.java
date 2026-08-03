package com.emanuelef.remote_capture.activities;

import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class SettingsActivityPreferenceContractTest {
    @Test public void everyRequiredSettingsPreferenceExistsInRootXml() throws Exception {
        String xml = new String(Files.readAllBytes(
                Path.of("src/main/res/xml/root_preferences.xml")), StandardCharsets.UTF_8);
        String[] requiredKeys = {
                "yka_remote_collector_route", "collector_ip_address", "collector_port",
                "http_server_port", "auto_block_private_dns", "tls_decryption",
                "pcapng_format", "full_payload", "block_quic_mode", "mitmproxy_opts",
                "mitm_setup_wizard", "socks5_settings", "capture_interface",
                "root_capture", "restart_on_disconnect", "dns_settings", "vpn_exceptions",
                "malware_detection", "app_language", "app_language_external",
                "port_mapping", "ip_mode", "control_permissions", "yka_compatibility_mode"
        };
        for(String key : requiredKeys) {
            boolean present = xml.contains("app:key=\"" + key + "\"")
                    || xml.contains("android:key=\"" + key + "\"");
            assertTrue("Missing SettingsActivity preference: " + key, present);
        }
    }
}
