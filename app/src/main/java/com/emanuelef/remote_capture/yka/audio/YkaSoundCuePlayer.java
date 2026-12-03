package com.emanuelef.remote_capture.yka.audio;

import android.content.res.AssetFileDescriptor;
import android.content.Context;
import android.media.MediaPlayer;
import android.media.AudioAttributes;
import android.util.Log;

import androidx.annotation.RawRes;

import com.emanuelef.remote_capture.R;

import java.io.IOException;

/** Small process-wide audio cue manager shared by capture callbacks. */
public final class YkaSoundCuePlayer {
    private static final String TAG = "YkaSoundCuePlayer";
    private static final Object LOCK = new Object();
    private static final float RUNNING_VOLUME = 0.5f;
    private static MediaPlayer runningPlayer;
    private static MediaPlayer completionPlayer;
    private static Runnable completionFinished;
    private static boolean completionConsumed = false;

    private YkaSoundCuePlayer() {}

    public static void beginSession() {
        synchronized (LOCK) {
            releaseLocked(completionPlayer);
            completionPlayer = null;
            completionFinished = null;
            completionConsumed = false;
        }
    }

    public static void startRunning(Context context) {
        synchronized (LOCK) {
            if (runningPlayer != null)
                return;
            runningPlayer = create(context, R.raw.yka_capture_running, true, null);
            if (runningPlayer != null)
                Log.i(TAG, "Running cue started");
        }
    }

    public static void stopRunning() {
        synchronized (LOCK) {
            if (runningPlayer != null)
                Log.i(TAG, "Running cue stopped");
            releaseLocked(runningPlayer);
            runningPlayer = null;
        }
    }

    /** Plays the completion cue once for the current capture session. */
    public static boolean playCompletion(Context context, Runnable onFinished) {
        synchronized (LOCK) {
            if (completionConsumed)
                return false;
            releaseLocked(runningPlayer);
            runningPlayer = null;
            releaseLocked(completionPlayer);
            completionConsumed = true;
            completionFinished = onFinished;
            completionPlayer = create(context, R.raw.yka_capture_complete, false,
                    YkaSoundCuePlayer::finishCompletion);
            if (completionPlayer != null) {
                Log.i(TAG, "Completion cue started");
            } else {
                completionFinished = null;
            }
            return completionPlayer != null;
        }
    }

    public static void cancelCompletion() {
        synchronized (LOCK) {
            releaseLocked(completionPlayer);
            completionPlayer = null;
            completionFinished = null;
        }
    }

    private static MediaPlayer create(Context context, @RawRes int resource, boolean looping,
                                      MediaPlayer.OnCompletionListener onCompletion) {
        MediaPlayer player = null;
        try {
            player = new MediaPlayer();
            try (AssetFileDescriptor afd = context.getResources().openRawResourceFd(resource)) {
                player.setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                        .build());
                player.setDataSource(afd.getFileDescriptor(),
                        afd.getStartOffset(),
                        afd.getLength());
                player.setLooping(looping);
                player.setVolume(looping ? RUNNING_VOLUME : 1.0f,
                        looping ? RUNNING_VOLUME : 1.0f);
                if (onCompletion != null)
                    player.setOnCompletionListener(onCompletion);
                player.setOnErrorListener((ignored, what, extra) -> {
                    Log.w(TAG, "Audio cue failed: " + what + "/" + extra);
                    Runnable onFinished = null;
                    synchronized (LOCK) {
                        if (ignored == runningPlayer)
                            runningPlayer = null;
                        if (ignored == completionPlayer) {
                            completionPlayer = null;
                            onFinished = completionFinished;
                            completionFinished = null;
                        }
                        releaseLocked(ignored);
                    }
                    if (onFinished != null)
                        onFinished.run();
                    return true;
                });
                player.prepare();
                player.start();
            }
            return player;
        } catch (RuntimeException | IOException error) {
            releaseLocked(player);
            Log.w(TAG, "Could not start audio cue", error);
            return null;
        }
    }

    private static void finishCompletion(MediaPlayer player) {
        Runnable onFinished;
        synchronized (LOCK) {
            if (player != completionPlayer)
                return;
            Log.i(TAG, "Completion cue finished");
            releaseLocked(completionPlayer);
            completionPlayer = null;
            onFinished = completionFinished;
            completionFinished = null;
        }
        if (onFinished != null)
            onFinished.run();
    }

    private static void releaseLocked(MediaPlayer player) {
        if (player == null)
            return;
        try {
            if (player.isPlaying())
                player.stop();
        } catch (RuntimeException ignored) {
            // A failed decoder is already unusable; release it below.
        }
        try {
            player.release();
        } catch (RuntimeException ignored) {
            // Audio errors must never affect capture or JSON delivery.
        }
    }
}
