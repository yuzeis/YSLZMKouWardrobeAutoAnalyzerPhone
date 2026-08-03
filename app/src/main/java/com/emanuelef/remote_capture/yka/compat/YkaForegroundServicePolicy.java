package com.emanuelef.remote_capture.yka.compat;

import android.content.pm.ServiceInfo;

import androidx.annotation.RequiresApi;

/** Foreground-service types used only on Android 14+ after the API guard. */
public final class YkaForegroundServicePolicy {
    private YkaForegroundServicePolicy() { }

    @RequiresApi(34)
    public static int typeMask(boolean mediaPlaybackActive) {
        int type = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE;
        if(mediaPlaybackActive)
            type |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK;
        return type;
    }
}
