package com.emanuelef.remote_capture.yka.assets;

import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 28, shadows = YkaAssetCatalogTest.ShadowRename.class)
public class YkaAssetCatalogTest {
    private static final String BUNDLED = "a".repeat(64);
    private static final String FIRST = "b".repeat(64);
    private static final String SECOND = "c".repeat(64);

    @Rule public TemporaryFolder files = new TemporaryFolder();

    @Test
    public void coldStartPrefersVerifiedCacheAndFallsBackWhenChecksumIsDamaged() throws Exception {
        File cache = new File(files.getRoot(), "catalog");
        assertEquals(BUNDLED, YkaAssetCatalog.load(cache, this::bundled).version);

        byte[] fresh = catalogBytes(FIRST);
        YkaAssetCatalog.verify(fresh, FIRST, null).save(cache);
        assertArrayEquals(fresh, YkaAssetCatalog.load(cache, () -> {
            throw new AssertionError("valid cache should be available offline");
        }).bytes);

        try(RandomAccessFile file = new RandomAccessFile(cache, "rw")) {
            file.seek(file.length() - 1);
            file.write(' '); // Keep JSON valid and alter only the exact byte hash.
        }
        assertEquals(BUNDLED, YkaAssetCatalog.load(cache, this::bundled).version);
    }

    @Test
    public void failedReplacementLeavesThePriorVerifiedCatalogReadable() throws Exception {
        File cache = new File(files.getRoot(), "catalog");
        YkaAssetCatalog previous = YkaAssetCatalog.verify(catalogBytes(FIRST), null, null);
        previous.save(cache);
        YkaAssetCatalog next = YkaAssetCatalog.verify(catalogBytes(SECOND), null, null);
        ShadowRename.fail = true;
        try {
            assertThrows(IOException.class, () -> next.save(cache));
        } finally {
            ShadowRename.fail = false;
        }
        assertArrayEquals(previous.bytes, YkaAssetCatalog.load(cache, this::bundled).bytes);
        next.save(cache);
        assertArrayEquals(next.bytes, YkaAssetCatalog.load(cache, this::bundled).bytes);
    }

    @Test
    public void verificationRejectsWrongVersionChecksumSizeAndMissingArrays() throws Exception {
        byte[] bytes = catalogBytes(FIRST);
        assertThrows(IOException.class, () -> YkaAssetCatalog.verify(bytes, SECOND, null));
        assertThrows(IOException.class, () -> YkaAssetCatalog.verify(bytes, FIRST, "0".repeat(64)));
        assertThrows(IOException.class, () -> YkaAssetCatalog.verify(
                new byte[YkaAssetCatalog.MAX_BYTES + 1], null, null));
        byte[] invalid = ("{\"version\":\"" + FIRST + "\",\"fashions\":{},\"pools\":[],\"scenes\":[]}").getBytes(
                StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> YkaAssetCatalog.verify(invalid, null, null));
    }

    private ByteArrayInputStream bundled() {
        return new ByteArrayInputStream(catalogBytes(BUNDLED));
    }

    static byte[] catalogBytes(String version) {
        return ("{\"version\":\"" + version + "\",\"fashions\":[],\"pools\":[],\"scenes\":[]}\n")
                .getBytes(StandardCharsets.UTF_8);
    }

    @Implements(Os.class)
    public static final class ShadowRename {
        static boolean fail;

        @Implementation
        protected static void rename(String source, String destination) throws ErrnoException {
            if(fail) throw new ErrnoException("rename", OsConstants.EIO);
            try {
                Files.move(Path.of(source), Path.of(destination), StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch(IOException error) {
                throw new ErrnoException("rename", OsConstants.EIO, error);
            }
        }
    }
}
