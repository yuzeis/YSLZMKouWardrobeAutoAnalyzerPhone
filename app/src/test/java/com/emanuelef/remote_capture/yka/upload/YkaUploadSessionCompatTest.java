package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;

import androidx.test.core.app.ApplicationProvider;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.pcap.PcapNgReader;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;

import java.io.File;
import java.nio.file.Files;
import org.robolectric.shadows.ShadowPackageManager;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Constructor;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;

@RunWith(RobolectricTestRunner.class)
public class YkaUploadSessionCompatTest {
    @Test
    public void successfulSessionWritesJ1ToImportCodeInsteadOfCanonicalJson()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = uploadSettings(context);
        YkaUploadSession session = YkaUploadSession.create(context,
                "success-session-" + System.nanoTime());
        String canonical = "{\"format\":\"canonical-json\"}";
        String j1 = "J1:distinct-import-code";
        try {
            try(FileOutputStream output = new FileOutputStream(session.pcapFile())) {
                output.write(minimalPcapNg());
            }
            session.complete(context, settings, result(canonical, j1), "diagnostic");

            String savedCanonical = read(new File(session.directory(), "canonical.json"));
            String savedImportCode = read(new File(session.directory(), "import-code.json"));
            Assert.assertNotEquals(savedCanonical, savedImportCode);
            Assert.assertEquals(canonical, savedCanonical);
            Assert.assertEquals(j1, savedImportCode);

            File bundleRoot = java.nio.file.Files.createTempDirectory(
                    "yka-success-session-bundle").toFile();
            YkaUploadBundleBuilder builder = new YkaUploadBundleBuilder(
                    "success-session-bundle", 1L, new YkaPrivateUploadStore(bundleRoot));
            for (String path : builder.requiredPaths())
                builder.add(path, new File(session.directory(), path));
            YkaUploadBundle bundle = builder.build();
            try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(bundle.archive())) {
                java.util.zip.ZipEntry importEntry = zip.getEntry("import-code.json");
                Assert.assertNotNull(importEntry);
                try (java.io.InputStream input = zip.getInputStream(importEntry)) {
                    Assert.assertEquals(j1, new String(input.readAllBytes(),
                            StandardCharsets.UTF_8));
                }
            }
        } finally {
            deleteTree(session.directory());
        }
    }

    @Test
    public void failedAnalysisSessionKeepsRawEvidenceWithoutInventingAnImportCode()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = uploadSettings(context);
        YkaUploadSession session = YkaUploadSession.create(context,
                "failed-session-" + System.nanoTime());
        try {
            try(FileOutputStream output = new FileOutputStream(session.pcapFile())) {
                output.write(minimalPcapNgWithPacket());
            }
            session.completeFailure(context, settings, "no stable candidate", "diagnostic");

            byte[] retainedPcap = java.nio.file.Files.readAllBytes(
                    session.pcapFile().toPath());
            Assert.assertEquals(1, PcapNgReader.read(retainedPcap).packets.size());

            JsonObject report = JsonParser.parseString(read(
                    new File(session.directory(), "analysis-report.json"))).getAsJsonObject();
            JsonObject consent = JsonParser.parseString(read(
                    new File(session.directory(), "consent.json"))).getAsJsonObject();
            Assert.assertEquals("failed", report.get("analysis_status").getAsString());
            Assert.assertEquals("no stable candidate", report.get("failure_reason").getAsString());
            Assert.assertEquals("captured_data_present",
                    report.get("pcap_status").getAsString());
            Assert.assertTrue(report.get("pcap_complete").getAsBoolean());
            Assert.assertEquals(minimalPcapNgWithPacket().length,
                    report.get("pcap_bytes_packaged").getAsLong());
            Assert.assertFalse(consent.get("analysis_succeeded").getAsBoolean());
            Assert.assertEquals(4, consent.get("disclosure_version").getAsInt());
            Assert.assertFalse(consent.get("user_deletion_supported").getAsBoolean());
            Assert.assertFalse(new File(session.directory(), "canonical.json").exists());
            Assert.assertFalse(new File(session.directory(), "import-code.json").exists());
        } finally {
            deleteTree(session.directory());
        }
    }

    @Test
    public void forcedSealFailureDeclaresTruncatedPcapAndNeverWritesImportArtifacts()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = uploadSettings(context);
        YkaUploadSession session = YkaUploadSession.create(context,
                "forced-seal-session-" + System.nanoTime());
        try {
            try(FileOutputStream output = new FileOutputStream(session.pcapFile())) {
                output.write(minimalPcapNg());
            }
            session.completeFailure(context, settings,
                    "PCAP_SEAL_FAILED: capture could not be sealed without truncation",
                    "diagnostic");

            JsonObject report = JsonParser.parseString(read(
                    new File(session.directory(), "analysis-report.json"))).getAsJsonObject();
            Assert.assertEquals("truncated_prefix_forced_seal",
                    report.get("pcap_status").getAsString());
            Assert.assertFalse(report.get("pcap_complete").getAsBoolean());
            Assert.assertFalse(new File(session.directory(), "canonical.json").exists());
            Assert.assertFalse(new File(session.directory(), "import-code.json").exists());
        } finally {
            deleteTree(session.directory());
        }
    }

    @Test
    public void sharedUidCaptureScopeListsEveryPackageWithoutClaimingIsolation() {
        Context context = ApplicationProvider.getApplicationContext();
        ShadowPackageManager manager = Shadows.shadowOf(context.getPackageManager());
        installPackage(manager, "com.zulong.yslzm", 12345);
        installPackage(manager, "com.example.shared", 12345);

        JsonObject scope = YkaUploadSession.captureScope(context,
                Collections.singleton("com.zulong.yslzm"));

        Assert.assertEquals("resolved", scope.get("resolution_status").getAsString());
        Assert.assertEquals(12345, scope.get("selected_android_uid").getAsInt());
        Assert.assertTrue(scope.get("shared_uid_detected").getAsBoolean());
        Assert.assertEquals(2, scope.getAsJsonArray("packages_for_uid").size());
    }

    @Test
    public void api21CapabilityGatesRejectNewerPlatformQueries() {
        Assert.assertFalse(YkaUploadSession.supportsBatteryOptimizationProbe(21));
        Assert.assertFalse(YkaUploadSession.supportsBackgroundRestrictionProbe(21));
    }

    @Test
    @Config(sdk = 23)
    public void api23DeviceProbesAvoidApi28BackgroundCall() {
        Context context = ApplicationProvider.getApplicationContext();
        Assert.assertFalse(YkaUploadSession.safeBackgroundRestricted(context));
        YkaUploadSession.safeBatteryOptimizationIgnored(context);
        Assert.assertTrue(YkaUploadSession.safePageSizeBytes() >= 0L);
        Assert.assertNotNull(YkaUploadSession.safeAndroidId(context));
        Assert.assertTrue(YkaUploadSession.safeAvailableStorageBytes(context) >= -1L);
    }

    private static void installPackage(ShadowPackageManager manager, String packageName,
                                       int uid) {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo();
        info.applicationInfo.packageName = packageName;
        info.applicationInfo.uid = uid;
        manager.installPackage(info);
    }

    private static CaptureSettings uploadSettings(Context context) {
        CaptureSettings settings = new CaptureSettings(context,
                PreferenceManager.getDefaultSharedPreferences(context));
        settings.dump_mode = Prefs.DumpMode.TCP_EXPORTER;
        settings.collector_address = "m5.ctymc.cn";
        settings.collector_port = 23406;
        settings.app_filter = new HashSet<>(Collections.singleton(context.getPackageName()));
        YkaUploadConsent.bind(settings, System.currentTimeMillis(),
                "m5.ctymc.cn", 23406, "by.ctymc.cn", 23406,
                YkaUploadConsent.DISCLOSURE_VERSION);
        return settings;
    }

    @SuppressWarnings("unchecked")
    private static YkaAutoCaptureProcessor.Result result(String canonical, String j1)
            throws Exception {
        Constructor<YkaAutoCaptureProcessor.Result> constructor =
                (Constructor<YkaAutoCaptureProcessor.Result>)
                        YkaAutoCaptureProcessor.Result.class.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        JsonObject report = new JsonObject();
        report.add("capture", new JsonObject());
        String hash = String.join("", Collections.nCopies(64, "A"));
        return constructor.newInstance(report, canonical, j1, Collections.emptyList(),
                "123456", hash, hash, hash, hash, "profile", "built_in",
                "built_in", "config-id", 1L, hash, "dictionary-id", 1L, hash);
    }

    private static String read(File value) throws Exception {
        return new String(java.nio.file.Files.readAllBytes(value.toPath()),
                StandardCharsets.UTF_8);
    }

    private static byte[] minimalPcapNg() {
        return ByteBuffer.allocate(48).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0x0A0D0D0A).putInt(28).putInt(0x1A2B3C4D)
                .putShort((short)1).putShort((short)0)
                .putInt(-1).putInt(-1).putInt(28)
                .putInt(1).putInt(20).putShort((short)101).putShort((short)0)
                .putInt(0).putInt(20).array();
    }

    private static byte[] minimalPcapNgWithPacket() {
        return ByteBuffer.allocate(84).order(ByteOrder.LITTLE_ENDIAN)
                .put(minimalPcapNg())
                .putInt(6).putInt(36).putInt(0)
                .putInt(0).putInt(0)
                .putInt(1).putInt(1)
                .put((byte)0x45).put((byte)0).put((byte)0).put((byte)0)
                .putInt(36).array();
    }

    private static void deleteTree(File value) {
        if(value == null) return;
        File[] children = value.listFiles();
        if(children != null) for(File child : children) deleteTree(child);
        if(value.exists()) value.delete();
    }

    @Test public void emptyFailedCaptureCompletesWithHeaderOnlyEvidenceWhenNativeHeaderIsUnavailable()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = uploadSettings(context);
        YkaUploadSession session = YkaUploadSession.create(context,
                "header-only-session-" + System.nanoTime(), null);
        try {
            Assert.assertFalse(session.pcapFile().exists());
            session.completeFailure(context, settings,
                    "NO_FIRST_PACKET: no packet arrived", "diagnostic");

            byte[] capture = Files.readAllBytes(session.pcapFile().toPath());
            Assert.assertEquals(48, capture.length);
            Assert.assertTrue(YkaPrivatePcapDumper.isValidPcapNgHeader(capture));
            Assert.assertTrue(PcapNgReader.read(capture).packets.isEmpty());

            JsonObject report = JsonParser.parseString(read(
                    new File(session.directory(), "analysis-report.json"))).getAsJsonObject();
            Assert.assertEquals("failed", report.get("analysis_status").getAsString());
            Assert.assertEquals("header_only_no_packets",
                    report.get("pcap_status").getAsString());
            Assert.assertEquals(0L, report.get("pcap_bytes_before_seal").getAsLong());
            Assert.assertEquals(48L, report.get("pcap_bytes_packaged").getAsLong());
            Assert.assertFalse(new File(session.directory(), "canonical.json").exists());
            Assert.assertFalse(new File(session.directory(), "import-code.json").exists());
        } finally {
            deleteTree(session.directory());
        }
    }

    @Test public void stoppedDumperHeaderDoesNotClaimThatAnyPacketWasCaptured()
            throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        CaptureSettings settings = uploadSettings(context);
        byte[] header = minimalPcapNg();
        YkaUploadSession session = YkaUploadSession.create(context,
                "dumper-header-only-session-" + System.nanoTime(), header);
        YkaPrivatePcapDumper dumper = new YkaPrivatePcapDumper(session.pcapFile(), header);
        try {
            dumper.startDumper();
            dumper.stopDumper();
            Assert.assertEquals(header.length, session.pcapFile().length());

            session.completeFailure(context, settings,
                    "NO_FIRST_PACKET: no packet arrived", "diagnostic");

            JsonObject report = JsonParser.parseString(read(
                    new File(session.directory(), "analysis-report.json"))).getAsJsonObject();
            Assert.assertEquals("header_only_no_packets",
                    report.get("pcap_status").getAsString());
            Assert.assertEquals(header.length,
                    report.get("pcap_bytes_before_seal").getAsLong());
            Assert.assertEquals(header.length,
                    report.get("pcap_bytes_packaged").getAsLong());
        } finally {
            deleteTree(session.directory());
        }
    }
}
