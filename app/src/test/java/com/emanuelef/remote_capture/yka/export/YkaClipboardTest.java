package com.emanuelef.remote_capture.yka.export;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;

import androidx.test.core.app.ApplicationProvider;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33)
public class YkaClipboardTest {
    @Test public void foregroundCopyPreservesRawJsonExactly() {
        Context context = ApplicationProvider.getApplicationContext();
        String canonicalJson = "[[\"lx29\",50,0],[\"bg126\",1]]"
                + " ".repeat(10_000);

        Assert.assertTrue(YkaClipboard.copyImportCode(
                context, canonicalJson, true));

        ClipboardManager clipboard = (ClipboardManager)context.getSystemService(
                Context.CLIPBOARD_SERVICE);
        Assert.assertNotNull(clipboard);
        ClipData primary = clipboard.getPrimaryClip();
        Assert.assertNotNull(primary);
        Assert.assertEquals(1, primary.getItemCount());
        Assert.assertEquals(canonicalJson,
                primary.getItemAt(0).getText().toString());
        Assert.assertNotNull(primary.getDescription().getExtras());
        Assert.assertTrue(primary.getDescription().getExtras().getBoolean(
                android.content.ClipDescription.EXTRA_IS_SENSITIVE));
    }

    @Test public void emptyClipboardPayloadFailsClosed() {
        Context context = ApplicationProvider.getApplicationContext();

        Assert.assertFalse(YkaClipboard.copyImportCode(context, "", true));
        Assert.assertFalse(YkaClipboard.copyImportCode(context, null, true));
    }

    @Test public void backgroundStyleWriteStoresExactTextWithoutReadBack() {
        Context context = ApplicationProvider.getApplicationContext();
        String canonicalJson = "[[\"lx29\",50,0],[\"bg126\",1]]";
        ClipboardManager clipboard = (ClipboardManager)context.getSystemService(
                Context.CLIPBOARD_SERVICE);
        Assert.assertNotNull(clipboard);
        clipboard.setPrimaryClip(ClipData.newPlainText(
                "Unrelated source", canonicalJson));
        Assert.assertTrue(YkaClipboard.isImportCodeCurrent(
                context, canonicalJson));

        Assert.assertTrue(YkaClipboard.writeImportCode(context, canonicalJson));
        Assert.assertTrue(YkaClipboard.isImportCodeCurrent(
                context, canonicalJson));
        Assert.assertFalse(YkaClipboard.isImportCodeCurrent(
                context, canonicalJson + " "));
    }

    @Test public void oversizedTextLeavesExistingClipboardIntact() {
        Context context = ApplicationProvider.getApplicationContext();
        Assert.assertTrue(YkaClipboard.writeCode(context, "Current text", "original"));
        Assert.assertFalse(YkaClipboard.writeCode(context, "Large text", "衣".repeat(200_001)));
        Assert.assertTrue(YkaClipboard.isCodeCurrent(context, "original"));
    }

    @Test public void genericCodeWriteCanBeVerifiedExactly() {
        Context context = ApplicationProvider.getApplicationContext();
        String caseCode = "YKA-0123456789ABCDEF01234567";

        Assert.assertTrue(YkaClipboard.writeCode(
                context, "YKAPhone upload case", caseCode));
        Assert.assertTrue(YkaClipboard.isCodeCurrent(context, caseCode));
        Assert.assertFalse(YkaClipboard.isCodeCurrent(
                context, caseCode.substring(0, caseCode.length() - 1)));
    }

    @Test public void unavailableClipboardServiceFailsClosed() {
        Context base = ApplicationProvider.getApplicationContext();
        Context noClipboard = new ContextWrapper(base) {
            @Override public Object getSystemService(String name) {
                if(Context.CLIPBOARD_SERVICE.equals(name))
                    return null;
                return super.getSystemService(name);
            }
        };

        Assert.assertFalse(YkaClipboard.copyImportCode(
                noClipboard, "[[\"lx29\",0,0]]", true));
        Assert.assertNull(YkaClipboard.readText(noClipboard));
    }
}
