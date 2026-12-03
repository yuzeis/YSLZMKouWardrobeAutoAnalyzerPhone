package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.res.XmlResourceParser;

import androidx.test.core.app.ApplicationProvider;

import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.R;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.xmlpull.v1.XmlPullParser;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 35)
public class YkaNetworkSecurityConfigTest {
    private static final String COLLECTOR_CA_SHA256 =
            "8B0D75570464722B53B13BA236242A77A183E7D5DEC0AFC3B9A63A2824328E00";

    @Test public void manifestUsesExactCollectorDomainTrustConfig() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        ApplicationInfo info = context.getPackageManager()
                .getApplicationInfo(context.getPackageName(), 0);
        java.lang.reflect.Field configField = ApplicationInfo.class
                .getDeclaredField("networkSecurityConfigRes");
        configField.setAccessible(true);
        Assert.assertEquals(R.xml.network_security_config, configField.getInt(info));

        Set<String> domains = new HashSet<>();
        int baseAnchorCount = 0;
        int collectorAnchorCount = 0;
        int baseDepth = -1;
        int collectorDepth = -1;
        try (XmlResourceParser parser = context.getResources().getXml(R.xml.network_security_config)) {
            for (int event = parser.getEventType(); event != XmlPullParser.END_DOCUMENT; event = parser.next()) {
                if (event == XmlPullParser.START_TAG) {
                    String name = parser.getName();
                    if ("base-config".equals(name)) {
                        baseDepth = parser.getDepth();
                        Assert.assertFalse(parser.getAttributeBooleanValue(null,
                                "cleartextTrafficPermitted", true));
                    } else if ("domain-config".equals(name)) {
                        collectorDepth = parser.getDepth();
                        Assert.assertFalse(parser.getAttributeBooleanValue(null,
                                "cleartextTrafficPermitted", true));
                    } else if ("domain".equals(name)) {
                        Assert.assertFalse(parser.getAttributeBooleanValue(null, "includeSubdomains", true));
                        domains.add(parser.nextText());
                    } else if ("certificates".equals(name)) {
                        int resource = parser.getAttributeResourceValue(null, "src", 0);
                        if (collectorDepth > 0 && parser.getDepth() > collectorDepth) {
                            collectorAnchorCount++;
                            Assert.assertEquals(R.raw.yka_collector_ca, resource);
                        } else if (baseDepth > 0 && parser.getDepth() > baseDepth) {
                            baseAnchorCount++;
                            Assert.assertEquals(0, resource);
                            Assert.assertEquals("system", parser.getAttributeValue(null, "src"));
                        }
                    }
                } else if (event == XmlPullParser.END_TAG) {
                    if (parser.getDepth() == collectorDepth && "domain-config".equals(parser.getName()))
                        collectorDepth = -1;
                    if (parser.getDepth() == baseDepth && "base-config".equals(parser.getName()))
                        baseDepth = -1;
                }
            }
        }

        String host = BuildConfig.YKA_COLLECTOR_HOST;
        Set<String> expectedDomains = host == null ? Set.of() : Set.of(host);
        Assert.assertTrue("collector trust must apply to exactly the build-configured domain",
                expectedDomains.equals(domains));
        Assert.assertEquals("non-collector domains must use only the system CA store",
                1, baseAnchorCount);
        Assert.assertEquals("collector domains must trust only the bundled CA",
                host == null ? 0 : 1, collectorAnchorCount);
    }

    @Test public void bundledCollectorCaIsARealPublicCaWithoutPrivateKeyMaterial() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        byte[] bytes;
        try (InputStream input = context.getResources().openRawResource(R.raw.yka_collector_ca);
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            for (int read; (read = input.read(buffer)) >= 0;) output.write(buffer, 0, read);
            bytes = output.toByteArray();
        }

        String text = new String(bytes, StandardCharsets.US_ASCII);
        Assert.assertFalse("private keys must never be packaged", text.contains("PRIVATE KEY"));
        X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(bytes));
        certificate.checkValidity();
        Assert.assertTrue("collector trust anchor must be a CA certificate",
                certificate.getBasicConstraints() >= 0);
        Assert.assertEquals("unexpected collector CA public certificate",
                COLLECTOR_CA_SHA256, hex(MessageDigest.getInstance("SHA-256")
                        .digest(certificate.getEncoded())));
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) out.append(String.format(java.util.Locale.ROOT, "%02X", value & 0xff));
        return out.toString();
    }
}
