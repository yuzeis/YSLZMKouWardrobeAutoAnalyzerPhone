/*
 * YKAPhone is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or any later version.
 */
package com.emanuelef.remote_capture.yka.export;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.PersistableBundle;
import android.util.Log;

import androidx.annotation.Nullable;

/** Exact-text clipboard handoff for verified YKA import data. */
public final class YkaClipboard {
    private static final String TAG = "YkaClipboard";
    private static final String IMPORT_LABEL = "YKAPhone raw JSON";
    // Binder parcels store strings as UTF-16 and share a process-wide buffer.
    private static final int MAX_TEXT_CHARS = 200_000;

    private YkaClipboard() {
    }

    public static boolean copyImportCode(Context context, String canonicalJson,
                                         boolean verifyReadBack) {
        return copy(context, IMPORT_LABEL, canonicalJson, verifyReadBack);
    }

    public static boolean writeImportCode(Context context, String canonicalJson) {
        return copy(context, IMPORT_LABEL, canonicalJson, false);
    }

    /**
     * Whether the clip on the clipboard is an import code from this app, or null when Android
     * hides the clipboard, as it does in the background since Android 10. Looks only at the
     * clip's label, which does not count as reading what the user copied.
     */
    @Nullable
    public static Boolean holdsImportCode(Context context) {
        try {
            ClipboardManager clipboard = (ClipboardManager)context.getSystemService(
                    Context.CLIPBOARD_SERVICE);
            ClipDescription current = clipboard == null ? null
                    : clipboard.getPrimaryClipDescription();
            return current == null ? null
                    : current.getLabel() != null && IMPORT_LABEL.contentEquals(current.getLabel());
        } catch(RuntimeException error) {
            Log.w(TAG, "Clipboard description unavailable: " + error);
            return null;
        }
    }

    public static boolean isImportCodeCurrent(Context context,
                                              String canonicalJson) {
        return isCodeCurrent(context, canonicalJson);
    }

    public static boolean copyCode(Context context, String label, String code) {
        return copy(context, label, code, true);
    }

    public static boolean writeCode(Context context, String label, String code) {
        return copy(context, label, code, false);
    }

    public static boolean isCodeCurrent(Context context, String code) {
        return code != null && code.equals(readText(context, false));
    }

    public static String readText(Context context) {
        return readText(context, true);
    }

    public static boolean fitsInline(CharSequence text) {
        return text != null && fitsInline(text.length());
    }

    static boolean fitsInline(int length) {
        return length <= MAX_TEXT_CHARS;
    }

    private static String readText(Context context, boolean coerce) {
        if(context == null)
            return null;
        try {
            ClipboardManager clipboard = (ClipboardManager)context.getSystemService(
                    Context.CLIPBOARD_SERVICE);
            if(clipboard == null)
                return null;
            ClipData primary = clipboard.getPrimaryClip();
            return readText(context, primary, coerce);
        } catch(RuntimeException error) {
            Log.e(TAG, "Clipboard read failed", error);
            return null;
        }
    }

    static boolean copy(Context context, String label, String contents,
                        boolean verifyReadBack) {
        if(context == null || !fitsInline(contents) || contents.isEmpty())
            return false;
        try {
            ClipboardManager clipboard = (ClipboardManager)context.getSystemService(
                    Context.CLIPBOARD_SERVICE);
            if(clipboard == null)
                return false;
            ClipData clip = ClipData.newPlainText(label, contents);
            markSensitive(clip);
            clipboard.setPrimaryClip(clip);
            if(!verifyReadBack)
                return true;
            return contents.equals(readText(context, false));
        } catch(RuntimeException error) {
            Log.e(TAG, "Clipboard handoff failed", error);
            return false;
        }
    }

    private static String readText(Context context, ClipData clip, boolean coerce) {
        if(clip == null || clip.getItemCount() == 0)
            return null;
        ClipData.Item item = clip.getItemAt(0);
        CharSequence text = item.getText();
        if(text == null && coerce)
            text = item.coerceToText(context);
        return text == null ? null : text.toString();
    }

    private static void markSensitive(ClipData clip) {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU)
            return;
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
        clip.getDescription().setExtras(extras);
    }
}
