/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.emanuelef.remote_capture.yka.compat;

import android.content.Context;

import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.yka.export.YkaShareFiles;

import java.io.File;

/** Removes what the asset page of Ver1.7.0-beta3 to Ver1.8-beta3 left in private storage. */
public final class YkaRetiredData {
    private static final String TAG = "YkaRetiredData";

    private YkaRetiredData() {}

    public static void deleteInBackground(Context context) {
        Context app = context.getApplicationContext();
        new Thread(() -> delete(app), "yka-retired-data").start();
    }

    static void delete(Context context) {
        File noBackup = context.getNoBackupFilesDir();
        delete(new File(noBackup, "yka-asset-shares"));
        delete(new File(noBackup, "yka-display-catalog"));
        delete(new File(noBackup, "yka-display-catalog.pending"));
        // The asset page was the app's only WebView.
        delete(new File(context.getApplicationInfo().dataDir, "app_webview"));
        delete(new File(context.getCacheDir(), "WebView"));
        File[] handoffs = YkaShareFiles.directory(context).listFiles((directory, name) ->
                name.startsWith("YKAPhone-assets-"));
        if(handoffs != null) {
            for(File file : handoffs) delete(file);
        }
    }

    private static void delete(File file) {
        File[] children = file.listFiles();
        if(children != null) {
            for(File child : children) delete(child);
        }
        if(file.exists() && !file.delete())
            Log.w(TAG, "Could not delete " + file.getName());
    }
}
