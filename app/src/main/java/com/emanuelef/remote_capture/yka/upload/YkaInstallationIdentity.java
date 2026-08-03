package com.emanuelef.remote_capture.yka.upload;

import android.content.Context;
import android.content.SharedPreferences;

import java.security.SecureRandom;

/** Stable random installation identity used only for collector authentication and quotas. */
public final class YkaInstallationIdentity {
    private static final String PREFS = "yka_upload_identity";
    private static final String KEY_TOKEN = "installation_token";
    private static final SecureRandom RANDOM = new SecureRandom();

    private YkaInstallationIdentity() { }

    public static synchronized String getOrCreate(Context context) {
        SharedPreferences preferences = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String existing = preferences.getString(KEY_TOKEN, null);
        if(isValid(existing))
            return existing;

        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        StringBuilder token = new StringBuilder(random.length * 2);
        for(byte value : random)
            token.append(String.format(java.util.Locale.ROOT, "%02x", value & 0xff));
        if(!preferences.edit().putString(KEY_TOKEN, token.toString()).commit())
            throw new IllegalStateException("could not persist upload installation identity");
        return token.toString();
    }

    static boolean isValid(String value) {
        return value != null && value.matches("[0-9a-f]{64}");
    }
}
