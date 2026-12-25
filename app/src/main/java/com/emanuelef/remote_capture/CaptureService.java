/*
 * This file is part of PCAPdroid.
 *
 * PCAPdroid is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * PCAPdroid is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with PCAPdroid.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Copyright 2020-26 - Emanuele Faranda
 */

package com.emanuelef.remote_capture;

import android.annotation.TargetApi;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Pair;
import android.util.SparseArray;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;
import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.LifecycleOwner;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.Observer;
import androidx.preference.PreferenceManager;

import com.emanuelef.remote_capture.activities.CaptureCtrl;
import com.emanuelef.remote_capture.activities.ConnectionsActivity;
import com.emanuelef.remote_capture.activities.FirewallActivity;
import com.emanuelef.remote_capture.activities.MainActivity;
import com.emanuelef.remote_capture.fragments.ConnectionsFragment;
import com.emanuelef.remote_capture.model.AppDescriptor;
import com.emanuelef.remote_capture.model.BlacklistDescriptor;
import com.emanuelef.remote_capture.model.Blocklist;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.ConnectionDescriptor;
import com.emanuelef.remote_capture.model.ConnectionUpdate;
import com.emanuelef.remote_capture.model.FilterDescriptor;
import com.emanuelef.remote_capture.model.MatchList;
import com.emanuelef.remote_capture.model.PortMapping;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.model.CaptureStats;
import com.emanuelef.remote_capture.pcap_dump.FileDumper;
import com.emanuelef.remote_capture.pcap_dump.HTTPServer;
import com.emanuelef.remote_capture.interfaces.PcapDumper;
import com.emanuelef.remote_capture.pcap_dump.TCPDumper;
import com.emanuelef.remote_capture.pcap_dump.UDPDumper;
import com.emanuelef.remote_capture.yka.capture.YkaTargetApps;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureController;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureProcessor;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureStore;
import com.emanuelef.remote_capture.yka.audio.YkaSoundCuePlayer;
import com.emanuelef.remote_capture.yka.compat.YkaForegroundServicePolicy;
import com.emanuelef.remote_capture.yka.compat.YkaZeroByteWatchdog;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.config.YkaConfigUpdater;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticManager;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticState;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.emanuelef.remote_capture.yka.upload.YkaPrivatePcapDumper;
import com.emanuelef.remote_capture.yka.upload.YkaUploadConsent;
import com.emanuelef.remote_capture.yka.upload.YkaUploadManifest;
import com.emanuelef.remote_capture.yka.upload.YkaUploadService;
import com.emanuelef.remote_capture.yka.upload.YkaUploadSession;
import com.emanuelef.remote_capture.yka.upload.YkaUploadTooLargeException;
import com.pcapdroid.mitm.MitmAPI;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

public class CaptureService extends VpnService implements Runnable {
    private static final String TAG = "CaptureService";
    private static final String VpnSessionName = "YKAPhone VPN";
    private static final String NOTIFY_CHAN_VPNSERVICE = "VPNService";
    private static final String NOTIFY_CHAN_MALWARE_DETECTION = "Malware detection";
    private static final String NOTIFY_CHAN_OTHER = "Other";
    private static final String NOTIFY_CHAN_YKA_COMPLETE = "YKA_CAPTURE_COMPLETE";
    private static final int VPN_MTU = 10000;
    public static final int NOTIFY_ID_VPNSERVICE = 1;
    public static final int NOTIFY_ID_LOW_MEMORY = 2;
    public static final int NOTIFY_ID_APP_BLOCKED = 3;
    public static final int NOTIFY_ID_YKA_CAPTURE_COMPLETE = 4;
    private static final int YKA_DUMP_QUEUE_CAPACITY = 16;
    private static final long YKA_AUTO_STOP_TIMEOUT_MS = 10_000;
    private static final long YKA_ZERO_BYTE_SOFT_TIMEOUT_MS = 10_000;
    private static final long YKA_ZERO_BYTE_HARD_TIMEOUT_MS = 120_000;
    private static final long YKA_WARDROBE_HINT_DELAY_MS = 60_000;
    private static final long[] YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS = {
            150L, 350L, 750L
    };
    private static final long YKA_BACKGROUND_CLIPBOARD_STOP_GRACE_MS = 900L;
    private static final boolean NATIVE_LIBRARY_LOADED;
    private static CaptureService INSTANCE;
    private static boolean HAS_ERROR = false;
    final ReentrantLock mLock = new ReentrantLock();
    final Condition mCaptureStopped = mLock.newCondition();
    private ParcelFileDescriptor mParcelFileDescriptor;
    private boolean mIsAlwaysOnVPN;
    private boolean mRevoked;
    private SharedPreferences mPrefs;
    private CaptureSettings mSettings;
    private Billing mBilling;
    private Handler mHandler;
    private Thread mCaptureThread;
    private Thread mBlacklistsUpdateThread;
    private Thread mConnUpdateThread;
    private Thread mDumperThread;
    private volatile Thread mYkaDumperStopThread;
    private MitmReceiver mMitmReceiver;
    private final LinkedBlockingDeque<Pair<ConnectionDescriptor[], ConnectionUpdate[]>> mPendingUpdates = new LinkedBlockingDeque<>(32);
    private AtomicInteger mNumUpdatesInProgress = new AtomicInteger();
    private LinkedBlockingDeque<byte[]> mDumpQueue;
    private volatile boolean mDumperStopSent;
    private String vpn_ipv4;
    private String vpn_dns;
    private String dns_server;
    private long last_bytes;
    private int last_connections;
    private int[] mAppFilterUids;
    private PcapDumper mDumper;
    private volatile YkaAutoCaptureController mYkaAutoCapture;
    private volatile YkaConfigDictionaryPairStore.Snapshot mYkaConfigPair;
    private volatile long mYkaSelectedGameVersion;
    private volatile long mYkaAutoCaptureGeneration;
    private volatile boolean mYkaCaptureCompleted;
    private volatile YkaUploadSession mYkaUploadSession;
    private volatile boolean mYkaUploadPreparationStarted;
    private volatile AtomicBoolean mYkaPcapSealFailed = new AtomicBoolean();
    private final Object mYkaDumpBoundaryLock = new Object();
    private final ExecutorService mYkaExportWorker = Executors.newSingleThreadExecutor();
    private volatile boolean mYkaSoundEnabledForSession;
    private volatile boolean mYkaSoundSessionActive;
    private volatile boolean mYkaFirstPacketSeen;
    private volatile boolean mYkaFirstTargetPacketSeen;
    private volatile boolean mYkaFirstFrameSeen;
    private volatile CaptureStats mYkaLastStats;
    private volatile long mYkaLastDiagnosticStatsAt;
    private long mYkaBackgroundClipboardGeneration;
    private long mYkaClipboardStopNotBeforeElapsedRealtime;
    private final YkaZeroByteWatchdog mYkaTrafficWatchdog =
            new YkaZeroByteWatchdog(YKA_ZERO_BYTE_SOFT_TIMEOUT_MS,
                    YKA_ZERO_BYTE_HARD_TIMEOUT_MS);

    private static final class YkaUploadPreparation {
        final YkaUploadSession session;
        final CaptureSettings settings;
        final String diagnosticSessionId;
        final String diagnosticJson;
        final Thread dumperThread;
        final PcapDumper dumper;
        final LinkedBlockingDeque<byte[]> dumpQueue;
        final AtomicBoolean pcapSealFailed;

        YkaUploadPreparation(YkaUploadSession session, CaptureSettings settings,
                             String diagnosticSessionId, String diagnosticJson,
                             Thread dumperThread, PcapDumper dumper,
                             LinkedBlockingDeque<byte[]> dumpQueue,
                             AtomicBoolean pcapSealFailed) {
            this.session = session;
            this.settings = settings;
            this.diagnosticSessionId = diagnosticSessionId;
            this.diagnosticJson = diagnosticJson;
            this.dumperThread = dumperThread;
            this.dumper = dumper;
            this.dumpQueue = dumpQueue;
            this.pcapSealFailed = pcapSealFailed;
        }
    }

    private static final class YkaLocalHandoff {
        private final CountDownLatch completed = new CountDownLatch(1);
        private final AtomicBoolean resolved = new AtomicBoolean();
        private volatile boolean succeeded;
        private volatile String failureReason = "LOCAL_HANDOFF_TIMEOUT: local export did not finish";

        boolean succeed() {
            if(resolved.compareAndSet(false, true)) {
                succeeded = true;
                completed.countDown();
                return true;
            }
            return false;
        }

        void fail(String reason) {
            if(resolved.compareAndSet(false, true)) {
                succeeded = false;
                if(reason != null && !reason.trim().isEmpty())
                    failureReason = reason;
                completed.countDown();
            }
        }

        boolean await(long timeout, TimeUnit unit) throws InterruptedException {
            return completed.await(timeout, unit);
        }
    }
    private final Runnable mYkaZeroByteWatchdog = () -> {
        if(!mSettings.yka_capture || mYkaCaptureCompleted)
            return;
        YkaZeroByteWatchdog.State state =
                mYkaTrafficWatchdog.poll(SystemClock.elapsedRealtime());
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        if(state == YkaZeroByteWatchdog.State.WAITING_FOR_PACKET_EXTENDED) {
            if(NATIVE_LIBRARY_LOADED)
                askStatsDump();
            recordYkaWatchdogTraffic(diagnosticSessionId);
            Map<String, Object> traffic = new LinkedHashMap<>();
            traffic.put("no_first_packet_after_soft_timeout", true);
            traffic.put("first_packet_soft_timeout_ms", YKA_ZERO_BYTE_SOFT_TIMEOUT_MS);
            traffic.put("native_stats_requested_after_soft_timeout", true);
            YkaDiagnosticManager.putAllForSession(this, diagnosticSessionId,
                    "traffic", traffic);
            YkaDiagnosticManager.refreshCompatibilityForSession(this,
                    diagnosticSessionId, "waiting_for_first_packet_after_soft_timeout");
            Utils.showToastLong(this, R.string.yka_zero_bytes_waiting);
            scheduleYkaZeroByteHardTimeout();
            return;
        }
        if(state == YkaZeroByteWatchdog.State.NO_YKA_FRAME) {
            Map<String, Object> traffic = new LinkedHashMap<>();
            traffic.put("no_yka_frame_after_10s", true);
            YkaDiagnosticManager.putAllForSession(this, diagnosticSessionId,
                    "traffic", traffic);
            YkaDiagnosticManager.refreshCompatibilityForSession(this,
                    diagnosticSessionId, "no_yka_frame_after_10s");
            return;
        }
        if(state != YkaZeroByteWatchdog.State.NO_FIRST_PACKET)
            return;
        recordYkaWatchdogTraffic(diagnosticSessionId);
        String failureMessage = "No packet reached the YKAPhone native dump callback within "
                + (YKA_ZERO_BYTE_HARD_TIMEOUT_MS / 1000L) + " seconds";
        YkaDiagnosticManager.failForSession(this, diagnosticSessionId,
                "NO_FIRST_PACKET", failureMessage, null);
        Utils.showToastLong(this, R.string.yka_zero_bytes_failure);
        if(mYkaAutoCapture != null)
            failYkaAutoCapture(failureMessage, mYkaAutoCaptureGeneration);
        else
            CaptureService.stopService();
    };

    /** Game traffic is being decoded, but no wardrobe result followed. Capture goes on. */
    private final Runnable mYkaWardrobeHint = () -> {
        if(mSettings == null || !mSettings.yka_capture || mYkaCaptureCompleted
                || mYkaAutoCapture == null)
            return;
        YkaDiagnosticManager.putForSession(this, currentYkaDiagnosticSessionId(),
                "traffic", "wardrobe_hint_shown", true);
        Utils.showToastLong(this, R.string.yka_auto_capture_wardrobe_hint_message);
    };

    private void scheduleYkaZeroByteHardTimeout() {
        mHandler.postDelayed(mYkaZeroByteWatchdog,
                YKA_ZERO_BYTE_HARD_TIMEOUT_MS - YKA_ZERO_BYTE_SOFT_TIMEOUT_MS);
    }

    private void recordYkaWatchdogTraffic(String diagnosticSessionId) {
        CaptureStats stats = mYkaLastStats;
        if(stats != null)
            YkaDiagnosticManager.recordTrafficStatsForSession(this,
                    diagnosticSessionId, stats, false);
        YkaDiagnosticManager.putAllForSession(this, diagnosticSessionId,
                "traffic", mYkaTrafficWatchdog.trafficStats());
    }
    private final Runnable mYkaStartRunningSound = () -> {
        if(mYkaSoundSessionActive && !mYkaCaptureCompleted && mYkaSoundEnabledForSession
                && updateYkaForegroundServiceType(true)) {
            YkaSoundCuePlayer.startRunning(this);
        }
    };
    private final Runnable mYkaStopAfterCompletion = this::stopAfterYkaCompletion;
    private final SharedPreferences.OnSharedPreferenceChangeListener mYkaSoundPreferenceListener =
            (preferences, key) -> {
                if(Prefs.PREF_YKA_SOUND_ENABLED.equals(key)
                        && !Prefs.isYkaSoundEnabled(preferences)) {
                    mYkaSoundEnabledForSession = false;
                    if(mHandler != null)
                        mHandler.removeCallbacks(mYkaStartRunningSound);
                    YkaSoundCuePlayer.stopRunning();
                    updateYkaForegroundServiceType(false);
                }
            };
    private ConnectionsRegister conn_reg;
    private HttpLog mHttpLog;
    private Uri mPcapUri;
    private String mPcapFname;
    private NotificationCompat.Builder mStatusBuilder;
    private NotificationCompat.Builder mMalwareBuilder;
    private long mMonitoredNetwork;
    private Network mUnderlyingNetwork;
    private ConnectivityManager.NetworkCallback mNetworkCallback;
    private AppsResolver mNativeAppsResolver; // can only be accessed by native code to avoid concurrency issues
    private Geolocation mNativeGeolocation;   // only native
    private boolean mMalwareDetectionEnabled;
    private boolean mBlacklistsUpdateRequested;
    private boolean mFirewallEnabled;
    private boolean mBlockPrivateDns;
    private boolean mDnsEncrypted;
    private boolean mStrictDnsNoticeShown;
    private boolean mQueueFull;
    private volatile boolean mStopping;
    private volatile byte[] mSessionPcapHeader;
    private Blacklists mBlacklists;
    private Blocklist mBlocklist;
    private MatchList mMalwareWhitelist;
    private MatchList mFirewallWhitelist;
    private MatchList mDecryptionList;
    private SparseArray<String> mIfIndexToName;
    private boolean mSocks5Enabled;
    private String mSocks5Address;
    private int mSocks5Port;
    private String mSocks5Auth;
    private static final MutableLiveData<CaptureStats> lastStats = new MutableLiveData<>();
    private static final MutableLiveData<ServiceStatus> serviceStatus = new MutableLiveData<>();
    private boolean mLowMemory;
    private BroadcastReceiver mNewAppsInstallReceiver;
    private Utils.PrivateDnsMode mPrivateDnsMode;

    /* The maximum connections to log into the ConnectionsRegister. Older connections are dropped.
     * Max estimated memory usage: less than 4 MB (+8 MB with payload mode minimal). */
    public static final int CONNECTIONS_LOG_SIZE = 8192;

    /* The IP address of the virtual network interface */
    public static final String VPN_IP_ADDRESS = "10.215.173.1";
    public static final String VPN_IP6_ADDRESS = "fd00:2:fd00:1:fd00:1:fd00:1";

    /* The DNS server IP address to use to internally analyze the DNS requests.
     * It must be in the same subnet of the VPN network interface.
     * After the analysis, requests will be routed to the primary DNS server. */
    public static final String VPN_VIRTUAL_DNS_SERVER = "10.215.173.2";

    public enum ServiceStatus {
        STOPPED,
        STARTED
    }

    static {
        /* Load native library */
        boolean loaded = false;
        try {
            System.loadLibrary("capture");
            CaptureService.initPlatformInfo(Utils.getAppVersionString(), Utils.getDeviceModel(), Utils.getOsVersion());
            loaded = true;
        } catch (UnsatisfiedLinkError e) {
            // This should only happen while running tests
            //e.printStackTrace();
        }
        NATIVE_LIBRARY_LOADED = loaded;
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(Utils.localizedContext(base));
    }

    @Override
    public void onCreate() {
        Log.d(CaptureService.TAG, "onCreate");
        AppsResolver.clearMappedApps();
        mNativeAppsResolver = new AppsResolver(this);
        mNativeGeolocation = new Geolocation(this);
        mPrefs = PreferenceManager.getDefaultSharedPreferences(this);
        mPrefs.registerOnSharedPreferenceChangeListener(mYkaSoundPreferenceListener);
        mSettings = new CaptureSettings(this, mPrefs); // initialize to prevent NULL pointer exceptions in methods (e.g. isRootCapture)

        INSTANCE = this;
        super.onCreate();
    }

    private int abortStart() {
        if(mCaptureThread == null && mYkaUploadSession != null
                && !mYkaUploadPreparationStarted) {
            YkaUploadService.releasePreparingSession(mYkaUploadSession.directory());
            YkaUploadSession.deleteIfNotPending(mYkaUploadSession.directory());
        }
        stopService();
        updateServiceStatus(ServiceStatus.STOPPED);
        return START_NOT_STICKY;
    }

    private int abortStartWithYkaFailure(String code, String message,
                                         @Nullable Throwable error) {
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        YkaDiagnosticManager.failForSession(this, diagnosticSessionId,
                code, message, error);
        if(mSettings != null && mSettings.yka_capture
                && mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER
                && mYkaUploadSession != null) {
            YkaUploadPreparation upload = snapshotYkaUploadPreparation();
            String failureReason = code + ": " + message;
            requestYkaDumperStop();
            startOnlineUploadPreparation(upload, null, failureReason,
                    "YkaStartupFailureUpload");
        }
        return abortStart();
    }

    private static boolean alwaysOnVpnErrorLogged = false;

    // Android does not provide a reliable API to track the always-on VPN state
    // This function tries to detect but may fail to do so
    private boolean isAlwaysOnVpnDetected() {
        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            return isAlwaysOn();

        try {
            String always_on_vpn_app = Settings.Secure.getString(getContentResolver(), "always_on_vpn_app");
            return always_on_vpn_app.equals(getPackageName());
        } catch (Exception e) {
            if (!alwaysOnVpnErrorLogged) {
                Log.w(TAG, "Querying the always-on VPN state failed: " + e);
                alwaysOnVpnErrorLogged = true;
            }
            return false;
        }
    }

    private boolean isLockdownVpnDetected() {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.Q)
            return false;
        try {
            return isLockdownEnabled();
        } catch(RuntimeException error) {
            Log.w(TAG, "Querying the VPN lockdown state failed: " + error);
            return false;
        }
    }

    private synchronized boolean updateYkaForegroundServiceType(boolean mediaPlaybackActive) {
        if(mStopping)
            return false;
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            return true;
        try {
            startForeground(NOTIFY_ID_VPNSERVICE, getStatusNotification(),
                    YkaForegroundServicePolicy.typeMask(mediaPlaybackActive));
            return true;
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not update YKAPhone foreground-service type: " + error);
            YkaDiagnosticManager.put(this, "compatibility",
                    "foreground_type_update_error", error.toString());
            return false;
        }
    }

    @Override
    public int onStartCommand(@Nullable Intent intent, int flags, int startId) {
        // startForeground must always be called since the Service is being started with
        // ContextCompat.startForegroundService.
        // NOTE: since Android 12, startForeground cannot be called when the app is in background
        // (unless invoked via an Intent).
        try {
            setupNotifications();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFY_ID_VPNSERVICE, getStatusNotification(),
                        YkaForegroundServicePolicy.typeMask(false));
            } else {
                startForeground(NOTIFY_ID_VPNSERVICE, getStatusNotification());
            }
            YkaDiagnosticManager.transition(this, YkaDiagnosticState.FGS_STARTED,
                    "foreground_service_started");
        } catch(RuntimeException error) {
            Log.e(TAG, "Could not enter foreground capture state: " + error);
            YkaDiagnosticManager.fail(this, "FGS_START_FAILED",
                    "Capture foreground service could not start", error);
            serviceStatus.postValue(ServiceStatus.STOPPED);
            stopSelf(startId);
            return START_NOT_STICKY;
        }

        // NOTE: onStartCommand may be called when the capture is already running, e.g. if the user
        // turns on the always-on VPN while the capture is running in root mode
        if(mCaptureThread != null) {
            // Restarting the capture requires calling stopAndJoinThreads, which is blocking.
            // Choosing not to support this right now.
            Log.e(TAG, "Restarting the capture is not supported");
            return abortStart();
        }

        mStopping = false;
        mSessionPcapHeader = null;
        YkaSoundCuePlayer.beginSession();
        mYkaCaptureCompleted = false;
        mYkaFirstPacketSeen = false;
        mYkaFirstTargetPacketSeen = false;
        mYkaFirstFrameSeen = false;
        mYkaLastStats = null;
        mYkaLastDiagnosticStatsAt = 0L;
        mYkaSoundSessionActive = false;
        mYkaSoundEnabledForSession = Prefs.isYkaSoundEnabled(mPrefs);
        mYkaUploadPreparationStarted = false;
        mYkaPcapSealFailed = new AtomicBoolean();
        mHandler = new Handler(Looper.getMainLooper());
        mBilling = Billing.newInstance(this);

        Log.d(CaptureService.TAG, "onStartCommand");

        // NOTE: a null intent may be delivered due to START_STICKY
        // It can be simulated by starting the capture, putting PCAPdroid in the background and then running:
        //  adb shell ps | grep remote_capture | awk '{print $2}' | xargs adb shell run-as com.emanuelef.remote_capture.debug kill
        CaptureSettings settings = ((intent == null) ? null : Utils.getSerializableExtra(intent, "settings", CaptureSettings.class));
        if(settings == null) {
            Log.e(CaptureService.TAG, "Missing explicit YKAPhone capture settings");
            return abortStart();
        }

        mSettings = settings;
        mIsAlwaysOnVPN = false;
        boolean alwaysOn = isAlwaysOnVpnDetected();
        boolean lockdown = isLockdownVpnDetected();
        if(mSettings.yka_capture)
            YkaDiagnosticManager.setAlwaysOn(this, alwaysOn, lockdown);
        if(alwaysOn) {
            Log.e(CaptureService.TAG, "Always-on VPN capture is not supported by YKAPhone");
            YkaDiagnosticManager.fail(this, "ALWAYS_ON_VPN_CONFLICT",
                    "Android reports YKAPhone as an always-on VPN", null);
            Utils.showToastLong(this, R.string.yka_always_on_vpn_failure);
            return abortStart();
        }

        if(mSettings.yka_capture)
            YkaDiagnosticManager.setNativeLoaded(this, NATIVE_LIBRARY_LOADED);
        if(mSettings.yka_capture && !NATIVE_LIBRARY_LOADED) {
            YkaDiagnosticManager.fail(this, "NATIVE_LOAD_FAILED",
                    "The native capture library could not be loaded for this ABI", null);
            Utils.showToastLong(this, R.string.yka_native_load_failure);
            return abortStart();
        }

        if(!mSettings.readFromPcap()) {
            String targetConfirmationError = YkaTargetApps.validateCustomTargetConfirmation(
                    mSettings.yka_target_source,
                    Prefs.getYkaCustomTargetConfirmed(mPrefs), mSettings.app_filter);
            if(targetConfirmationError != null) {
                Log.e(CaptureService.TAG, "Custom target confirmation failed: "
                        + targetConfirmationError);
                YkaDiagnosticManager.fail(this, "CUSTOM_TARGET_CONFIRMATION_MISSING",
                        targetConfirmationError, null);
                return abortStart();
            }
            String targetError = YkaTargetApps.validateInstalledTargets(this,
                    mSettings.app_filter,
                    Prefs.YKA_TARGET_SOURCE_CUSTOM.equals(mSettings.yka_target_source));
            if(targetError != null) {
                Log.e(CaptureService.TAG, "Target validation failed: " + targetError);
                YkaDiagnosticManager.fail(this, "TARGET_VALIDATION_FAILED",
                        targetError, null);
                return abortStart();
            }

            String compatibilityWarning = YkaTargetApps.inspectCompatibility(this,
                    mSettings.app_filter);
            if(compatibilityWarning != null) {
                Log.w(CaptureService.TAG, "Continuing with target compatibility warning: "
                        + compatibilityWarning);
                YkaDiagnosticManager.putForSession(this, currentYkaDiagnosticSessionId(),
                        "target", "compatibility_warning", compatibilityWarning);
            }

            // Enforce the privacy boundary again inside the service, not only in the UI.
            if(mSettings.dump_mode != Prefs.DumpMode.NONE
                    && mSettings.dump_mode != Prefs.DumpMode.PCAP_FILE
                    && mSettings.dump_mode != Prefs.DumpMode.TCP_EXPORTER)
                mSettings.dump_mode = Prefs.DumpMode.NONE;
            if(mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER
                    && !YkaUploadConsent.isValid(mSettings)) {
                Log.e(CaptureService.TAG, "Online upload consent does not match this session endpoint/schema");
                YkaDiagnosticManager.fail(this, "UPLOAD_CONSENT_MISSING",
                        "Online upload requires consent bound to this session endpoint and disclosure schema",
                        null);
                return abortStart();
            }
            mSettings.socks5_enabled = false;
            mSettings.tls_decryption = false;
            mSettings.root_capture = false;
            mSettings.block_quic_mode = Prefs.BlockQuicMode.NEVER;
            mSettings.auto_block_private_dns = false;
            mSettings.pcapng_format = true;
            mSettings.full_payload = false;
            mSettings.max_dump_size =
                    YkaAutoCaptureController.maxDumpBytes(mSettings.dump_mode);
            // Keep the complete game capture on disk. The live analyzer filters service
            // packets before retaining them in Java heap.
            mSettings.pcap_dump_tcp_port = 0;
        }

        if(mSettings.readFromPcap()) {
            // Disable incompatible settings
            mSettings.dump_mode = Prefs.DumpMode.NONE;
            mSettings.app_filter.clear();
            mSettings.socks5_enabled = false;
            mSettings.tls_decryption = false;
            mSettings.root_capture = false;
            mSettings.auto_block_private_dns = false;
            mSettings.capture_interface = mSettings.input_pcap_path;
        }

        // Retrieve DNS server
        String fallbackDnsV4 = Prefs.getDnsServerV4(mPrefs);
        dns_server = fallbackDnsV4;
        mBlockPrivateDns = false;
        mStrictDnsNoticeShown = false;
        mDnsEncrypted = false;
        setPrivateDnsBlocked(false);

        // Map network interfaces
        mIfIndexToName = new SparseArray<>();

        Enumeration<NetworkInterface> ifaces = Utils.getNetworkInterfaces();
        while(ifaces.hasMoreElements()) {
            NetworkInterface iface = ifaces.nextElement();

            Log.d(TAG, "ifidx " + iface.getIndex() + " -> " + iface.getName());
            mIfIndexToName.put(iface.getIndex(), iface.getName());
        }

        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Service.CONNECTIVITY_SERVICE);
            Network net = cm.getActiveNetwork();
            mUnderlyingNetwork = net;

            if(net != null) {
                handleLinkProperties(cm.getLinkProperties(net));

                if(Prefs.useSystemDns(mPrefs) || mSettings.root_capture) {
                    dns_server = Utils.getDnsServer(cm, net);
                    if (dns_server == null)
                        dns_server = fallbackDnsV4;
                    else {
                        mMonitoredNetwork = net.getNetworkHandle();
                        registerNetworkCallbacks();
                    }
                } else
                    dns_server = fallbackDnsV4;
            }
        }

        vpn_dns = VPN_VIRTUAL_DNS_SERVER;
        vpn_ipv4 = VPN_IP_ADDRESS;
        last_bytes = 0;
        last_connections = 0;
        mLowMemory = false;
        conn_reg = new ConnectionsRegister(this, CONNECTIONS_LOG_SIZE);
        mHttpLog = mSettings.full_payload ? new HttpLog() : null;
        mDumper = null;
        mDumpQueue = null;
        mDumperStopSent = false;
        mPendingUpdates.clear();
        mPcapFname = null;
        mYkaUploadSession = null;
        mYkaConfigPair = null;
        mYkaSelectedGameVersion = 0;
        HAS_ERROR = false;

        if(!mSettings.readFromPcap() && mSettings.yka_capture) {
            long snapshotStartedAt = SystemClock.elapsedRealtime();
            try {
                // Main thread: use the pair this process already verified (drawer refresh
                // and the update check produce it right after the app opens) instead of
                // re-verifying under FILE_LOCK, which those background tasks may hold.
                YkaConfigDictionaryPairStore pairStore =
                        YkaConfigDictionaryPairStore.open(this, mSettings.app_filter);
                mYkaConfigPair = pairStore.latestOrSnapshot();
                Map<String, Object> startup = new LinkedHashMap<>();
                startup.put("config_snapshot_ms",
                        SystemClock.elapsedRealtime() - snapshotStartedAt);
                startup.put("config_id", mYkaConfigPair.config().configId());
                startup.put("dictionary_version",
                        mYkaConfigPair.dictionary().dictionaryVersion());
                YkaDiagnosticManager.putAllForSession(this,
                        mSettings.yka_diagnostic_session_id, "startup", startup);
            } catch(RuntimeException error) {
                Log.e(TAG, "Could not snapshot the YKA configuration pair: " + error);
                return abortStartWithYkaFailure("AUTO_ANALYZER_INIT_FAILED",
                        "Could not snapshot the verified YKA configuration pair", error);
            }
            // Start the background check only after this thread holds its snapshot, so
            // the main thread never waits on the pair-store lock behind an activation.
            YkaConfigUpdater.scheduleIfDue(this);
        }

        // Possibly allocate the dumper
        if(mSettings.dump_mode == Prefs.DumpMode.HTTP_SERVER)
            mDumper = new HTTPServer(this, mSettings.http_server_port, mSettings.pcapng_format);
        else if(mSettings.dump_mode == Prefs.DumpMode.PCAP_FILE) {
            mPcapFname = !mSettings.pcap_name.isEmpty() ? mSettings.pcap_name : Utils.getUniquePcapFileName(this, mSettings.pcapng_format);

            if(!mSettings.pcap_uri.isEmpty())
                mPcapUri = Uri.parse(mSettings.pcap_uri);
            else
                mPcapUri = Utils.getDownloadsUri(this, mPcapFname);

            if(mPcapUri == null)
                return abortStart();

            mDumper = new FileDumper(this, mPcapUri);
        } else if(mSettings.dump_mode == Prefs.DumpMode.UDP_EXPORTER) {
            InetAddress addr;

            try {
                addr = InetAddress.getByName(mSettings.collector_address);
            } catch (UnknownHostException e) {
                reportError(e.getLocalizedMessage());
                e.printStackTrace();
                return abortStart();
            }

            mDumper = new UDPDumper(new InetSocketAddress(addr, mSettings.collector_port), mSettings.pcapng_format);
        } else if(mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER
                && mSettings.yka_capture) {
            try {
                if(mSettings.yka_diagnostic_session_id == null
                        || mSettings.yka_diagnostic_session_id.trim().isEmpty())
                    throw new IOException("online upload diagnostic session id is missing");
                byte[] uploadPcapHeader = YkaPrivatePcapDumper.snapshotPcapNgHeader();
                mYkaUploadSession = YkaUploadSession.create(this,
                        mSettings.yka_diagnostic_session_id, uploadPcapHeader,
                        mYkaConfigPair);
                YkaUploadService.protectPreparingSession(mYkaUploadSession.directory());
                mPcapFname = mYkaUploadSession.pcapFile().getName();
                mDumper = new YkaPrivatePcapDumper(mYkaUploadSession.pcapFile(),
                        uploadPcapHeader);
            } catch(IOException error) {
                Log.e(TAG, "Could not create private online-upload session: " + error);
                return abortStartWithYkaFailure("UPLOAD_SESSION_CREATE_FAILED",
                        "Could not create the private upload session", error);
            }
        } else if(mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER) {
            InetAddress addr;

            try {
                addr = InetAddress.getByName(mSettings.collector_address);
            } catch (UnknownHostException e) {
                reportError(e.getLocalizedMessage());
                e.printStackTrace();
                return abortStart();
            }

            mDumper = new TCPDumper(new InetSocketAddress(addr, mSettings.collector_port), mSettings.pcapng_format);
        }

        if(mDumper != null) {
            int queueCapacity = !mSettings.readFromPcap() && mSettings.yka_capture
                    ? YKA_DUMP_QUEUE_CAPACITY : 64;
            mDumpQueue = new LinkedBlockingDeque<>(queueCapacity);
        }

        if(!mSettings.readFromPcap() && mSettings.yka_capture) {
            try {
                YkaAutoCaptureController previousController = mYkaAutoCapture;
                mYkaAutoCapture = null;
                if(previousController != null)
                    previousController.close();
                long generation = ++mYkaAutoCaptureGeneration;
                String analysisSessionId = currentYkaDiagnosticSessionId();
                mYkaAutoCapture = new YkaAutoCaptureController(this,
                        new YkaAutoCaptureController.Listener() {
                            @Override
                            public void onFirstYkaFrame() {
                                observeFirstYkaFrame(generation);
                            }

                            @Override
                            public void onAnalysisOutcome(String outcome) {
                                mHandler.post(() -> YkaDiagnosticManager.putForSession(
                                        CaptureService.this, analysisSessionId,
                                        "analysis", "last_outcome", outcome));
                            }

                            @Override
                            public void onAnalysisFinished(Map<String, Object> diagnostics) {
                                try {
                                    YkaDiagnosticManager.putAllForSession(CaptureService.this,
                                            analysisSessionId, "analysis", diagnostics);
                                } catch(RuntimeException error) {
                                    Log.w(TAG, "Could not record terminal YKA analysis diagnostics: "
                                            + error.getClass().getSimpleName());
                                }
                            }

                            @Override
                            public void onDecodableRangeExceeded() {
                                noteYkaDecodableRangeExceeded(generation);
                            }

                            @Override
                            public void onWaitingForHome() {
                                noteYkaWaitingForHome(generation);
                            }

                            @Override
                            public void onSuccess(YkaAutoCaptureProcessor.Result result) {
                                completeYkaAutoCapture(result, generation);
                            }

                            @Override
                            public void onFailure(String reason) {
                                failYkaAutoCapture(reason, generation);
                            }
                        }, mYkaConfigPair, YkaTargetApps.isSeaTarget(mSettings.app_filter));
                Log.i(TAG, "Automatic YKA analysis locator port: "
                        + mYkaAutoCapture.primaryServicePort()
                        + "; full capture limit: " + mSettings.max_dump_size);
            } catch(IOException | RuntimeException error) {
                Log.e(TAG, "Could not initialize automatic YKA analysis: " + error);
                return abortStartWithYkaFailure("AUTO_ANALYZER_INIT_FAILED",
                        "Could not initialize automatic YKA analysis", error);
            }
        }

        mSocks5Address = "";
        mSocks5Enabled = mSettings.socks5_enabled || mSettings.tls_decryption;
        if(mSocks5Enabled) {
            if(mSettings.tls_decryption) {
                // Built-in decryption
                mSocks5Address = "127.0.0.1";
                mSocks5Port = MitmReceiver.TLS_DECRYPTION_PROXY_PORT;
                mSocks5Auth = Utils.genRandomString(8) + ":" + Utils.genRandomString(8);

                mMitmReceiver = new MitmReceiver(this, mSettings, mSocks5Auth);
                try {
                    if(!mMitmReceiver.start())
                        return abortStart();
                } catch (IOException e) {
                    e.printStackTrace();
                    return abortStart();
                }
            } else {
                // SOCKS5 proxy
                mSocks5Address = mSettings.socks5_proxy_address;
                mSocks5Port = mSettings.socks5_proxy_port;

                if(!mSettings.socks5_username.isEmpty() && !mSettings.socks5_password.isEmpty())
                    mSocks5Auth = mSettings.socks5_username + ":" + mSettings.socks5_password;
                else
                    mSocks5Auth = null;
            }
        }

        if(mSettings.tls_decryption && !mSettings.root_capture && !mSettings.readFromPcap())
            mDecryptionList = PCAPdroid.getInstance().getDecryptionList();
        else
            mDecryptionList = null;

        if ((mSettings.app_filter != null) && (!mSettings.app_filter.isEmpty())) {
            ArrayList<Integer> uids = new ArrayList<>();

            for (String package_name: mSettings.app_filter) {
                int uid;

                try {
                    uid = Utils.getPackageUid(getPackageManager(), package_name, 0);
                } catch (PackageManager.NameNotFoundException e) {
                    e.printStackTrace();
                    continue;
                }

                uids.add(uid);
            }

            // populate the array only with resolved UIDs
            mAppFilterUids = new int[uids.size()];

            int i = 0;
            for (Integer uid: uids)
                mAppFilterUids[i++] = uid;
        } else
            mAppFilterUids = new int[0];

        if(mSettings.yka_capture) {
            int selectedUid = mAppFilterUids.length == 1 ? mAppFilterUids[0] : -1;
            String[] packagesForUid = selectedUid >= 0
                    ? getPackageManager().getPackagesForUid(selectedUid) : null;
            YkaDiagnosticManager.setTargetUid(this, selectedUid, packagesForUid);
            if(selectedUid < 0) {
                return abortStartWithYkaFailure("TARGET_UID_MISSING",
                        "The selected Life Makeover package UID could not be resolved", null);
            }
            String selectedPackage = mSettings.app_filter.iterator().next();
            if(YkaTargetApps.hasOtherPackagesForUid(selectedPackage, packagesForUid)) {
                Log.w(CaptureService.TAG, "Selected target shares its Android UID; "
                        + "continuing with the explicitly selected package");
                YkaDiagnosticManager.put(this, "target", "shared_uid_warning", true);
                Utils.showToastLong(this, R.string.yka_target_shared_uid_failure);
            }
            try {
                android.content.pm.PackageInfo targetInfo = getPackageManager().getPackageInfo(selectedPackage, 0);
                long targetVersion = android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P
                        ? targetInfo.getLongVersionCode() : targetInfo.versionCode;
                mYkaSelectedGameVersion = targetVersion;
                CharSequence targetLabel = targetInfo.applicationInfo == null ? ""
                        : getPackageManager().getApplicationLabel(targetInfo.applicationInfo);
                YkaDiagnosticManager.setTargetIdentity(this,
                        mSettings.yka_target_source, selectedPackage,
                        targetLabel == null ? "" : targetLabel.toString(), targetVersion);
            } catch (android.content.pm.PackageManager.NameNotFoundException | RuntimeException ignored) {
                YkaDiagnosticManager.setTargetIdentity(this,
                        mSettings.yka_target_source, selectedPackage, "", -1L);
            }
        }

        mMalwareDetectionEnabled = !mSettings.readFromPcap() && Prefs.isMalwareDetectionEnabled(this, mPrefs);
        mFirewallEnabled = !mSettings.readFromPcap() && Prefs.isFirewallEnabled(this, mPrefs);

        if(!mSettings.root_capture && !mSettings.readFromPcap()) {
            Log.i(TAG, "Using DNS server " + dns_server);

            // VPN
            /* In order to see the DNS packets into the VPN we must set an internal address as the DNS
             * server. */
            Builder builder = new Builder()
                    .setMtu(VPN_MTU);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                builder.setMetered(false);

            if (getIPv4Enabled() == 1) {
                builder.addAddress(vpn_ipv4, 30)
                        .addRoute("0.0.0.0", 1)
                        .addRoute("128.0.0.0", 1)
                        .addDnsServer(vpn_dns);
            }

            if (getIPv6Enabled() == 1) {
                builder.addAddress(VPN_IP6_ADDRESS, 128);

                // Route unicast IPv6 addresses
                builder.addRoute("2000::", 3);
                builder.addRoute("fc00::", 7);

                try {
                    builder.addDnsServer(InetAddress.getByName(Prefs.getDnsServerV6(mPrefs)));
                } catch (UnknownHostException | IllegalArgumentException e) {
                    Log.w(TAG, "Could not set IPv6 DNS server");
                }
            }

            if ((mSettings.app_filter != null) && (!mSettings.app_filter.isEmpty())) {
                Log.d(TAG, "Setting app filter: " + mSettings.app_filter);

                try {
                    // NOTE: the API requires a package name, however it is converted to a UID
                    // (see Vpn.java addUserToRanges). This means that vpn routing happens on a UID basis,
                    // not on a package-name basis!
                    for (String package_name: mSettings.app_filter)
                        builder.addAllowedApplication(package_name);
                } catch (PackageManager.NameNotFoundException e) {
                    String msg = String.format(getResources().getString(R.string.app_not_found), mSettings.app_filter);
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
                    return abortStartWithYkaFailure("TARGET_DISAPPEARED_DURING_SETUP",
                            msg, e);
                }
            } else {
                // VPN exceptions
                Set<String> exceptions = mPrefs.getStringSet(Prefs.PREF_VPN_EXCEPTIONS, new HashSet<>());
                for(String packageName: exceptions) {
                    try {
                        builder.addDisallowedApplication(packageName);
                    } catch (PackageManager.NameNotFoundException e) {
                        e.printStackTrace();
                    }
                }

                if(mSettings.tls_decryption) {
                    // Exclude the mitm addon traffic in case system-wide decryption is performed
                    // Important: cannot call addDisallowedApplication with addAllowedApplication
                    try {
                        builder.addDisallowedApplication(MitmAPI.PACKAGE_NAME);
                    } catch (PackageManager.NameNotFoundException e) {
                        e.printStackTrace();
                    }
                }
            }

            // Port mappings are loaded in resolveHosts() to allow domain resolution

            try {
                mParcelFileDescriptor = builder.setSession(CaptureService.VpnSessionName).establish();
            } catch (IllegalArgumentException | IllegalStateException | SecurityException e) {
                e.printStackTrace();
                Utils.showToast(this, R.string.vpn_setup_failed);
                return abortStartWithYkaFailure("TUN_ESTABLISH_FAILED",
                        "VpnService.Builder.establish failed", e);
            }
            if(mParcelFileDescriptor == null) {
                Log.e(TAG, "VpnService.Builder.establish returned null");
                Utils.showToast(this, R.string.vpn_setup_failed);
                return abortStartWithYkaFailure("TUN_ESTABLISH_NULL",
                        "VpnService.Builder.establish returned null", null);
            }
            YkaDiagnosticManager.transition(this, YkaDiagnosticState.TUN_ESTABLISHED,
                    "tun_fd=" + mParcelFileDescriptor.getFd());
        }

        mMalwareWhitelist = PCAPdroid.getInstance().getMalwareWhitelist();
        mBlacklists = PCAPdroid.getInstance().getBlacklists();
        if(mMalwareDetectionEnabled && !mBlacklists.needsUpdate(true))
            reloadBlacklists();
        checkBlacklistsUpdates(true);

        mBlocklist = PCAPdroid.getInstance().getBlocklist();
        mFirewallWhitelist = PCAPdroid.getInstance().getFirewallWhitelist();

        mNumUpdatesInProgress.set(0);
        mConnUpdateThread = new Thread(this::connUpdateWork, "UpdateListener");
        mConnUpdateThread.start();

        if(mDumper != null) {
            mDumperThread = new Thread(this::dumpWork, "DumperThread");
            mDumperThread.start();
        }

        if(mFirewallEnabled) {
            mNewAppsInstallReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    // executed on the main thread
                    if (Intent.ACTION_PACKAGE_ADDED.equals(intent.getAction())) {
                        boolean newInstall = !intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
                        String packageName = intent.getData().getSchemeSpecificPart();

                        if(newInstall && Prefs.blockNewApps(mPrefs)) {
                            if(!mBlocklist.addApp(packageName))
                                return;

                            mBlocklist.save();
                            reloadBlocklist();

                            AppDescriptor app = AppsResolver.resolveInstalledApp(getPackageManager(), packageName, 0);
                            String label = (app != null) ? app.getName() : packageName;

                            Log.i(TAG, "Blocking newly installed app: " + packageName + ((app != null) ? " - " + app.getUid() : ""));

                            PendingIntent pi = PendingIntent.getActivity(CaptureService.this, 0,
                                    new Intent(CaptureService.this, FirewallActivity.class), Utils.getIntentFlags(0));

                            PendingIntent unblockIntent = PendingIntent.getBroadcast(CaptureService.this, 0,
                                    new Intent(CaptureService.this, ActionReceiver.class)
                                            .putExtra(ActionReceiver.EXTRA_UNBLOCK_APP, packageName), Utils.getIntentFlags(PendingIntent.FLAG_UPDATE_CURRENT));

                            // Notify the user
                            Notification notification = new NotificationCompat.Builder(CaptureService.this, NOTIFY_CHAN_OTHER)
                                    .setContentIntent(pi)
                                    .setSmallIcon(R.drawable.ic_logo)
                                    .setColor(ContextCompat.getColor(CaptureService.this, R.color.colorPrimary))
                                    .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                                    .setCategory(NotificationCompat.CATEGORY_STATUS)
                                    .setContentTitle(getString(R.string.app_blocked))
                                    .setContentText(getString(R.string.app_blocked_info, label))
                                    .setAutoCancel(true)
                                    .addAction(R.drawable.ic_check_solid, getString(R.string.action_unblock), unblockIntent)
                                    .build();

                            Utils.postNotification(CaptureService.this,
                                    NOTIFY_ID_APP_BLOCKED, notification);
                        }
                    }
                }
            };

            IntentFilter filter = new IntentFilter();
            filter.addAction(Intent.ACTION_PACKAGE_ADDED);
            filter.addDataScheme("package");
            registerReceiver(mNewAppsInstallReceiver, filter);
        }

        // Start the native capture thread
        mQueueFull = false;
        mCaptureThread = new Thread(this, "PacketCapture");
        if(mSettings.yka_capture)
            mYkaTrafficWatchdog.start(SystemClock.elapsedRealtime());
        mCaptureThread.start();
        if(mSettings.yka_capture) {
            mHandler.postDelayed(mYkaZeroByteWatchdog, YKA_ZERO_BYTE_SOFT_TIMEOUT_MS);
        }

        return START_NOT_STICKY;
    }

    @Override
    public void onRevoke() {
        Log.d(CaptureService.TAG, "onRevoke");
        mRevoked = true;
        stopService();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        Log.d(CaptureService.TAG, "onDestroy");
        mStopping = true;

        // Do not nullify INSTANCE to allow its settings and the connections register to be accessible
        // after the capture is stopped
        //INSTANCE = null;

        unregisterNetworkCallbacks();

        if(mBlacklists != null)
            mBlacklists.abortUpdate();

        // An accepted online result owns a bounded graceful PCAP seal. Interrupting the capture
        // cleanup here turns a normal FIFO drain into a forced close and can drop its tail.
        if(mCaptureThread != null && !mYkaUploadPreparationStarted)
            mCaptureThread.interrupt();
        if(mBlacklistsUpdateThread != null)
            mBlacklistsUpdateThread.interrupt();

        mYkaSoundSessionActive = false;
        mYkaCaptureCompleted = true;
        if(mHandler != null)
            mHandler.removeCallbacks(mYkaStartRunningSound);
        if(mHandler != null)
            mHandler.removeCallbacks(mYkaStopAfterCompletion);
        if(mHandler != null)
            mHandler.removeCallbacks(mYkaZeroByteWatchdog);
        if(mHandler != null)
            mHandler.removeCallbacks(mYkaWardrobeHint);
        mYkaBackgroundClipboardGeneration++;
        mYkaClipboardStopNotBeforeElapsedRealtime = 0L;
        mYkaAutoCaptureGeneration++;
        YkaSoundCuePlayer.stopRunning();
        YkaSoundCuePlayer.cancelCompletion();
        mPrefs.unregisterOnSharedPreferenceChangeListener(mYkaSoundPreferenceListener);
        if(mYkaAutoCapture != null) {
            mYkaAutoCapture.close();
            mYkaAutoCapture = null;
        }
        mYkaConfigPair = null;
        mYkaExportWorker.shutdown();
        // The dumper-stop worker is bounded and holds the evidence hand-off. Let it finish even
        // after the Android Service lifecycle has ended.

        if(mNewAppsInstallReceiver != null) {
            unregisterReceiver(mNewAppsInstallReceiver);
            mNewAppsInstallReceiver = null;
        }

        super.onDestroy();
    }

    private void setupNotifications() {
        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);

            // VPN running notification channel
            NotificationChannel chan = new NotificationChannel(NOTIFY_CHAN_VPNSERVICE,
                    NOTIFY_CHAN_VPNSERVICE, NotificationManager.IMPORTANCE_LOW); // low: no sound
            chan.setShowBadge(false);
            nm.createNotificationChannel(chan);

            // Blacklisted connection notification channel
            chan = new NotificationChannel(NOTIFY_CHAN_MALWARE_DETECTION,
                    getString(R.string.malware_detection), NotificationManager.IMPORTANCE_HIGH);
            nm.createNotificationChannel(chan);

            // Other notifications
            chan = new NotificationChannel(NOTIFY_CHAN_OTHER,
                    getString(R.string.other_prefs), NotificationManager.IMPORTANCE_DEFAULT);
            nm.createNotificationChannel(chan);

            chan = new NotificationChannel(NOTIFY_CHAN_YKA_COMPLETE,
                    getString(R.string.yka_capture_complete_channel), NotificationManager.IMPORTANCE_LOW);
            chan.setSound(null, null);
            chan.enableVibration(false);
            chan.setShowBadge(false);
            nm.createNotificationChannel(chan);
        }

        // Status notification builder
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class), Utils.getIntentFlags(PendingIntent.FLAG_UPDATE_CURRENT));
        mStatusBuilder = new NotificationCompat.Builder(this, NOTIFY_CHAN_VPNSERVICE)
                .setSmallIcon(R.drawable.ic_logo)
                .setColor(ContextCompat.getColor(this, R.color.colorPrimary))
                .setContentIntent(pi)
                .setOngoing(true)
                .setAutoCancel(false)
                .setContentTitle(getResources().getString(R.string.capture_running))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setPriority(NotificationCompat.PRIORITY_LOW); // see IMPORTANCE_LOW

        // Malware notification builder
        mMalwareBuilder = new NotificationCompat.Builder(this, NOTIFY_CHAN_MALWARE_DETECTION)
                .setSmallIcon(R.drawable.ic_skull)
                .setAutoCancel(true)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setPriority(NotificationCompat.PRIORITY_HIGH); // see IMPORTANCE_HIGH
    }

    private Notification getStatusNotification() {
        String msg = String.format(getString(R.string.notification_msg),
                Utils.formatBytes(last_bytes), Utils.formatNumber(this, last_connections));

        mStatusBuilder.setContentText(msg);

        return mStatusBuilder.build();
    }

    private void updateNotification() {
        if(mStopping)
            return;

        Notification notification = getStatusNotification();
        Utils.postNotification(this, NOTIFY_ID_VPNSERVICE, notification);
    }

    public void notifyBlacklistedConnection(ConnectionDescriptor conn) {
        int uid = conn.uid;

        AppsResolver resolver = new AppsResolver(this);
        AppDescriptor app = resolver.getAppByUid(conn.uid, 0);
        if(app == null)
            return;

        FilterDescriptor filter = new FilterDescriptor();
        filter.onlyBlacklisted = true;

        Intent intent = new Intent(this, ConnectionsActivity.class)
                .putExtra(ConnectionsFragment.FILTER_EXTRA, filter)
                .putExtra(ConnectionsFragment.QUERY_EXTRA, app.getPackageName());
        PendingIntent pi = PendingIntent.getActivity(this, 0,
                intent, Utils.getIntentFlags(PendingIntent.FLAG_UPDATE_CURRENT));

        String rule_label;
        if(conn.isBlacklistedHost())
            rule_label = MatchList.getRuleLabel(this, MatchList.RuleType.HOST, conn.info);
        else
            rule_label = MatchList.getRuleLabel(this, MatchList.RuleType.IP, conn.dst_ip);
        String content = String.format(
                getResources().getString(R.string.malicious_connection_description),
                app.getName(),
                rule_label);

        mMalwareBuilder
                .setContentIntent(pi)
                .setWhen(System.currentTimeMillis())
                .setContentTitle(getResources().getString(R.string.malware_detection))
                .setStyle(new NotificationCompat.BigTextStyle().bigText(content))
                .setContentText(content);
        Notification notification = mMalwareBuilder.build();

        // Use the UID as the notification ID to group alerts from the same app
        mHandler.post(() -> Utils.sendImportantNotification(this, uid, notification));
    }

    public void notifyLowMemory(CharSequence msg) {
        Notification notification = new NotificationCompat.Builder(this, NOTIFY_CHAN_OTHER)
                .setAutoCancel(true)
                .setSmallIcon(R.drawable.ic_logo)
                .setColor(ContextCompat.getColor(this, R.color.colorPrimary))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setWhen(System.currentTimeMillis())
                .setContentTitle(getString(R.string.low_memory))
                .setContentText(msg)
                .build();

        mHandler.post(() -> Utils.sendImportantNotification(this, NOTIFY_ID_LOW_MEMORY, notification));
    }

    @RequiresApi(api = Build.VERSION_CODES.M)
    private void registerNetworkCallbacks() {
        if(mNetworkCallback != null)
            return;

        String fallbackDns = Prefs.getDnsServerV4(mPrefs);
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Service.CONNECTIVITY_SERVICE);
        mNetworkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLost(@NonNull Network network) {
                Log.d(TAG, "onLost " + network);

                // If the network goes offline we roll back to the fallback DNS server to
                // avoid possibly using a private IP DNS server not reachable anymore
                if(network.getNetworkHandle() == mMonitoredNetwork) {
                    Log.i(TAG, "Main network " + network + " lost, using fallback DNS " + fallbackDns);
                    dns_server = fallbackDns;
                    mMonitoredNetwork = 0;
                    unregisterNetworkCallbacks();

                    // change native
                    setDnsServer(dns_server);
                }
            }

            @RequiresApi(api = Build.VERSION_CODES.O)
            @Override
            public void onLinkPropertiesChanged(@NonNull Network network, @NonNull LinkProperties linkProperties) {
                Log.d(TAG, "onLinkPropertiesChanged " + network);

                if(network.getNetworkHandle() == mMonitoredNetwork)
                    handleLinkProperties(linkProperties);
            }
        };

        try {
            Log.d(TAG, "registerNetworkCallback");
            cm.registerNetworkCallback(
                    new NetworkRequest.Builder()
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),
                    mNetworkCallback);
        } catch (SecurityException e) {
            // this is a bug in Android 11 - https://issuetracker.google.com/issues/175055271?pli=1
            e.printStackTrace();

            Log.w(TAG, "registerNetworkCallback failed, DNS server detection disabled");
            dns_server = fallbackDns;
            mNetworkCallback = null;
        }
    }

    private void unregisterNetworkCallbacks() {
        if(mNetworkCallback != null) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Service.CONNECTIVITY_SERVICE);

            try {
                Log.d(TAG, "unregisterNetworkCallback");
                cm.unregisterNetworkCallback(mNetworkCallback);
            } catch(IllegalArgumentException e) {
                Log.w(TAG, "unregisterNetworkCallback failed: " + e);
            }

            mNetworkCallback = null;
        }
    }

    private void handleLinkProperties(LinkProperties linkProperties) {
        if(linkProperties == null)
            return;

        if(android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            mPrivateDnsMode = Utils.getPrivateDnsMode(linkProperties);
            Log.i(TAG, "Private DNS: " + mPrivateDnsMode);

            if(mSettings.readFromPcap()) {
                mDnsEncrypted = false;
                setPrivateDnsBlocked(false);
            } else if(!mSettings.root_capture && mSettings.auto_block_private_dns) {
                mDnsEncrypted = mPrivateDnsMode.equals(Utils.PrivateDnsMode.STRICT);
                boolean opportunistic_mode = mPrivateDnsMode.equals(Utils.PrivateDnsMode.OPPORTUNISTIC);

                /* Private DNS can be in one of these modes:
                 *  1. Off
                 *  2. Automatic (default): also called "opportunistic", only use it if not blocked
                 *  3. Strict: private DNS is enforced, Internet unavailable if blocked. User must set a specific DNS server.
                 * When in opportunistic mode, PCAPdroid will block private DNS connections to force the use of plain-text
                 * DNS queries, which can be extracted by PCAPdroid. */
                if (mBlockPrivateDns != opportunistic_mode) {
                    mBlockPrivateDns = opportunistic_mode;
                    setPrivateDnsBlocked(mBlockPrivateDns);
                }
            } else {
                // in root capture we don't block private DNS requests in opportunistic mode
                mDnsEncrypted = !mPrivateDnsMode.equals(Utils.PrivateDnsMode.DISABLED);
                setPrivateDnsBlocked(false);
            }

            if(mDnsEncrypted && !mStrictDnsNoticeShown) {
                mStrictDnsNoticeShown = true;
                Utils.showToastLong(this, R.string.private_dns_message_notice);
            }
        }
    }

    private void signalServicesTermination() {
        mPendingUpdates.offer(new Pair<>(null, null));
        stopPcapDump();
    }

    // NOTE: do not call this on the main thread, otherwise it will be an ANR
    private void stopAndJoinThreads() {
        signalServicesTermination();

        Log.d(TAG, "Joining threads...");

        while((mConnUpdateThread != null) && (mConnUpdateThread.isAlive())) {
            try {
                Log.d(TAG, "Joining conn update thread...");
                mConnUpdateThread.join();
            } catch (InterruptedException ignored) {
                mPendingUpdates.offer(new Pair<>(null, null));
            }
        }
        mConnUpdateThread = null;

        while((mDumperThread != null) && (mDumperThread.isAlive())) {
            try {
                Log.d(TAG, "Joining dumper thread...");
                mDumperThread.join();
            } catch (InterruptedException ignored) {
                stopPcapDump();
            }
        }
        mDumperThread = null;
        mDumper = null;

        if(mYkaUploadSession != null && !mYkaUploadPreparationStarted) {
            YkaUploadService.releasePreparingSession(mYkaUploadSession.directory());
            YkaUploadSession.deleteIfNotPending(mYkaUploadSession.directory());
        }

        if(mMitmReceiver != null) {
            try {
                mMitmReceiver.stop();
            } catch (IOException e) {
                e.printStackTrace();
            }
            mMitmReceiver = null;
        }
    }

    /* Stops the running Service. The SERVICE_STATUS_STOPPED notification is sent asynchronously
     * when mCaptureThread terminates. */
    @SuppressWarnings("deprecation")
    public static void stopService() {
        CaptureService captureService = INSTANCE;
        Log.d(TAG, "stopService called (instance? " + (captureService != null) + ")");

        if(captureService == null)
            return;

        if(captureService.finishYkaHomeWait()) {
            // The saved result ends the service through the usual completion.
            Log.i(TAG, "Saving the captured wardrobe without the furniture");
            return;
        }

        synchronized(captureService) {
            captureService.mStopping = true;
        }
        stopPacketLoop();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            captureService.stopForeground(STOP_FOREGROUND_REMOVE);
        else
            captureService.stopForeground(true);

        captureService.stopSelf();
    }

    /* Check if the VPN service was launched */
    public static boolean isServiceActive() {
        return((INSTANCE != null) &&
                (INSTANCE.mCaptureThread != null));
    }

    public static MitmReceiver.Status getMitmProxyStatus() {
        if((INSTANCE == null) || (INSTANCE.mMitmReceiver == null))
            return MitmReceiver.Status.NOT_STARTED;

        return INSTANCE.mMitmReceiver.getProxyStatus();
    }

    public static boolean isLowMemory() {
        return((INSTANCE != null) && (INSTANCE.mLowMemory));
    }

    public static boolean isAlwaysOnVPN() {
        return((INSTANCE != null) && INSTANCE.mIsAlwaysOnVPN);
    }

    public static boolean checkAlwaysOnVpnActivated() {
        CaptureService instance = INSTANCE;
        if (instance == null)
            return false;

        if (!instance.mIsAlwaysOnVPN && instance.isAlwaysOnVpnDetected()) {
            Log.i(TAG, "Always-on VPN was activated");
            instance.mIsAlwaysOnVPN = true;
            return true;
        }

        return false;
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    public static boolean isLockdownVPN() {
        return ((INSTANCE != null) && INSTANCE.isLockdownEnabled());
    }

    private void checkBlacklistsUpdates(boolean firstUpdate) {
        if(!mMalwareDetectionEnabled || (mBlacklistsUpdateThread != null))
            return;

        if(mBlacklistsUpdateRequested || mBlacklists.needsUpdate(firstUpdate)) {
            mBlacklistsUpdateThread = new Thread(this::updateBlacklistsWork, "Blacklists Update");
            mBlacklistsUpdateThread.start();
        }
    }

    private void updateBlacklistsWork() {
        mBlacklistsUpdateRequested = false;
        mBlacklists.update();
        reloadBlacklists();
        mBlacklistsUpdateThread = null;
    }

    private String getIfname(int ifidx) {
        if(ifidx <= 0)
            return "";

        String rv = mIfIndexToName.get(ifidx);
        if(rv != null)
            return rv;

        // Not found, try to retrieve it
        NetworkInterface iface = null;
        try {
            iface = NetworkInterface.getByIndex(ifidx);
        } catch (SocketException ignored) {}
        rv = (iface != null) ? iface.getName() : "";

        // store it even if not found, to avoid looking up it again
        mIfIndexToName.put(ifidx, rv);
        return rv;
    }

    public static Set<String> getAppFilter() {
        return((INSTANCE != null) ? INSTANCE.mSettings.app_filter : null);
    }

    public static Uri getPcapUri() {
        return ((INSTANCE != null) ? INSTANCE.mPcapUri : null);
    }

    public static String getPcapFname() {
        return ((INSTANCE != null) ? INSTANCE.mPcapFname : null);
    }

    public static boolean isUserDefinedPcapUri() {
        return (INSTANCE == null || !INSTANCE.mSettings.pcap_uri.isEmpty());
    }

    public static long getBytes() {
        return((INSTANCE != null) ? INSTANCE.last_bytes : 0);
    }

    public static String getCollectorAddress() {
        return((INSTANCE != null) ? INSTANCE.mSettings.collector_address : "");
    }

    public static int getCollectorPort() {
        return((INSTANCE != null) ? INSTANCE.mSettings.collector_port : 0);
    }

    public static int getHTTPServerPort() {
        return((INSTANCE != null) ? INSTANCE.mSettings.http_server_port : 0);
    }

    public static Prefs.DumpMode getDumpMode() {
        return((INSTANCE != null) ? INSTANCE.mSettings.dump_mode : Prefs.DumpMode.NONE);
    }

    public static String getDNSServer() {
        return((INSTANCE != null) ? INSTANCE.getDnsServer() : "");
    }

    public static boolean isDNSEncrypted() {
        return((INSTANCE != null) && INSTANCE.mDnsEncrypted);
    }

    public static @NonNull CaptureService requireInstance() {
        CaptureService inst = INSTANCE;
        assert(inst != null);
        return(inst);
    }

    public static @Nullable ConnectionsRegister getConnsRegister() {
        return((INSTANCE != null) ? INSTANCE.conn_reg : null);
    }

    public static @Nullable HttpLog getHttpLog() {
        return((INSTANCE != null) ? INSTANCE.mHttpLog : null);
    }

    public static @NonNull ConnectionsRegister requireConnsRegister() {
        ConnectionsRegister reg = getConnsRegister();

        assert(reg != null);

        return reg;
    }

    public static boolean isCapturingAsRoot() {
        return((INSTANCE != null) &&
                (INSTANCE.isRootCapture() == 1));
    }

    public static boolean isDecryptingTLS() {
        return((INSTANCE != null) &&
                (INSTANCE.isTlsDecryptionEnabled() == 1));
    }

    public static boolean isReadingFromPcapFile() {
        return((INSTANCE != null) &&
                (INSTANCE.isPcapFileCapture() == 1));
    }

    public static boolean isIPv6Enabled() {
        return((INSTANCE != null) &&
                (INSTANCE.getIPv6Enabled() == 1));
    }

    public static boolean isDecryptionListEnabled() {
        return(INSTANCE != null && (INSTANCE.mDecryptionList != null));
    }

    public static Prefs.PayloadMode getCurPayloadMode() {
        if(INSTANCE == null)
            return Prefs.PayloadMode.MINIMAL;

        return INSTANCE.mSettings.full_payload ? Prefs.PayloadMode.FULL : Prefs.PayloadMode.MINIMAL;
    }

    public static void requestBlacklistsUpdate() {
        if(INSTANCE != null) {
            INSTANCE.mBlacklistsUpdateRequested = true;

            // Wake the update thread to run the blacklist thread
            INSTANCE.mPendingUpdates.offer(new Pair<>(new ConnectionDescriptor[0], new ConnectionUpdate[0]));
        }
    }

    public static String getInterfaceName(int ifidx) {
        String ifname = null;

        if(INSTANCE != null)
            ifname = INSTANCE.getIfname(ifidx);
        return (ifname != null) ? ifname : "";
    }

    public static CaptureSettings getCaptureSettings() {
        return((INSTANCE != null) ? INSTANCE.mSettings : null);
    }

    private String resolveHost(String host) {
        if((Build.VERSION.SDK_INT < Build.VERSION_CODES.M) || (mUnderlyingNetwork == null))
            return null;

        try {
            return mUnderlyingNetwork.getByName(host).getHostAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    // Resolve hostnames that the native code needs as IPs.
    // Uses the underlying (non-VPN) network to avoid routing through the VPN tunnel.
    private boolean resolveHosts() {
        if(mSocks5Enabled && !mSettings.tls_decryption && !mSocks5Address.isEmpty()
                && !Utils.validateIpAddress(mSocks5Address))
        {
            String resolved = resolveHost(mSocks5Address);
            if(resolved == null) {
                Log.e(TAG, "Could not resolve SOCKS5 proxy: " + mSocks5Address);
                mHandler.post(() -> Utils.showToastLong(this, R.string.host_resolution_failed, mSocks5Address));
                return false;
            }
            Log.i(TAG, "Resolved SOCKS5 proxy: " + mSocks5Address + " -> " + resolved);
            mSocks5Address = resolved;
        }

        if(Prefs.isPortMappingEnabled(mPrefs)) {
            PortMapping portMap = new PortMapping(this);
            Iterator<PortMapping.PortMap> it = portMap.iter();

            while(it.hasNext()) {
                PortMapping.PortMap mapping = it.next();
                String ip = mapping.redirect_host;

                if(!Utils.validateIpAddress(ip)) {
                    String resolved = resolveHost(ip);
                    if(resolved == null) {
                        Log.e(TAG, "Could not resolve port mapping host: " + ip);
                        final String failedHost = ip;
                        mHandler.post(() -> Utils.showToastLong(this, R.string.host_resolution_failed, failedHost));
                        return false;
                    }
                    Log.i(TAG, "Resolved port mapping host: " + ip + " -> " + resolved);
                    ip = resolved;
                }

                addPortMapping(mapping.ipproto, mapping.orig_port, mapping.redirect_port, ip);
            }
        }

        return true;
    }

    // Inside the mCaptureThread
    @Override
    public void run() {
        boolean hostResolved = resolveHosts();
        mUnderlyingNetwork = null;

        if(!hostResolved) {
            // fall through to cleanup
        } else if(mSettings.root_capture || mSettings.readFromPcap()) {
            // Check for INTERACT_ACROSS_USERS, required to query apps of other users/work profiles
            if(mSettings.root_capture && (checkCallingOrSelfPermission(Utils.INTERACT_ACROSS_USERS) != PackageManager.PERMISSION_GRANTED)) {
                boolean success = Utils.rootGrantPermission(this, Utils.INTERACT_ACROSS_USERS);
                mHandler.post(() -> Utils.showToast(this, success ? R.string.permission_granted : R.string.permission_grant_fail, "INTERACT_ACROSS_USERS"));
            }

            runPacketLoop(-1, this, Build.VERSION.SDK_INT);
        } else {
            if(mParcelFileDescriptor != null) {
                int fd = mParcelFileDescriptor.getFd();
                int fd_setsize = getFdSetSize();

                if((fd > 0) && (fd < fd_setsize)) {
                    Log.d(TAG, "VPN fd: " + fd + " - FD_SETSIZE: " + fd_setsize);
                    if(mSettings.yka_capture)
                        YkaDiagnosticManager.transitionForSession(this,
                                currentYkaDiagnosticSessionId(),
                                YkaDiagnosticState.NATIVE_LOOP,
                                "native_packet_loop_entered");
                    runPacketLoop(fd, this, Build.VERSION.SDK_INT);

                    // if always-on VPN is stopped, it's not an always-on anymore
                    mIsAlwaysOnVPN = false;
                } else {
                    Log.e(TAG, "Invalid VPN fd: " + fd);
                    if(mSettings.yka_capture) {
                        String message = "The VPN file descriptor is outside FD_SETSIZE";
                        YkaDiagnosticManager.failForSession(this,
                                currentYkaDiagnosticSessionId(),
                                "NATIVE_LOOP_FD_INVALID", message, null);
                        failYkaAutoCapture("NATIVE_LOOP_FD_INVALID: " + message,
                                mYkaAutoCaptureGeneration);
                    }
                }
            }
        }

        // After the capture is stopped
        CaptureStats finalYkaStats = mYkaLastStats;
        if(mSettings.yka_capture && finalYkaStats != null)
            YkaDiagnosticManager.recordTrafficStatsForSession(this,
                    currentYkaDiagnosticSessionId(), finalYkaStats, true);
        if(mMalwareDetectionEnabled)
            mBlacklists.save();

        // Important: the fd must be closed to properly terminate the VPN
        if(mParcelFileDescriptor != null) {
            try {
                mParcelFileDescriptor.close();
            } catch (IOException e) {
                e.printStackTrace();
            }
            mParcelFileDescriptor = null;
        }

        // NOTE: join the threads here instead in onDestroy to avoid ANR
        stopAndJoinThreads();

        stopService();

        mLock.lock();
        mCaptureThread = null;
        mCaptureStopped.signalAll();
        mLock.unlock();

        // Notify
        mHandler.post(() -> {
            updateServiceStatus(ServiceStatus.STOPPED);
            CaptureCtrl.notifyCaptureStopped(this, getStats());
        });
    }

    private void connUpdateWork() {
        while(true) {
            Pair<ConnectionDescriptor[], ConnectionUpdate[]> item;
            try {
                item = mPendingUpdates.take();
            } catch (InterruptedException e) {
                continue;
            }

            if(item.first == null) { // termination request
                Log.i(TAG, "Connection update thread exit requested");
                break;
            }

            ConnectionDescriptor[] new_conns = item.first;
            ConnectionUpdate[] conns_updates = item.second;

            checkBlacklistsUpdates(false);
            if(mBlocklist.checkGracePeriods())
                mHandler.post(this::reloadBlocklist);

            if(!mLowMemory)
                checkAvailableHeap();

            // synchronize the conn_reg to ensure that newConnections and connectionsUpdates run atomically
            // thus preventing the ConnectionsAdapter from interleaving other operations
            synchronized (conn_reg) {
                if(new_conns.length > 0)
                    conn_reg.newConnections(new_conns);

                if(conns_updates.length > 0)
                    conn_reg.connectionsUpdates(conns_updates);
            }

            int val = mNumUpdatesInProgress.decrementAndGet();
            assert(val >= 0);

            if ((val == 0) && (mHttpLog != null))
                mHttpLog.stopConnectionsUpdates();
        }
    }

    private void dumpWork() {
        Log.d(TAG, "Starting the dumper");

        try {
            mDumper.startDumper();
        } catch (IOException | SecurityException e) {
            e.printStackTrace();
            reportError(e.getLocalizedMessage());
            handleYkaDumperFailure("PCAP_DUMPER_START_FAILED",
                    "The private PCAP dumper could not start", e);
            return;
        }

        Log.d(TAG, "Dumper running");

        while(true) {
            byte[] data;
            try {
                data = mDumpQueue.take();
            } catch (InterruptedException e) {
                if(mDumperStopSent)
                    break;
                continue;
            }

            if(data.length == 0) // termination request
                break;

            try {
                mDumper.dumpData(data);
            } catch (IOException | RuntimeException e) {
                // Stop the capture
                e.printStackTrace();
                reportError(e.getLocalizedMessage());
                handleYkaDumperFailure("PCAP_DUMPER_WRITE_FAILED",
                        "The private PCAP dumper could not write capture data", e);
                break;
            }
        }

        try {
            mDumper.stopDumper();
        } catch (IOException | RuntimeException e) {
            e.printStackTrace();
            handleYkaDumperFailure("PCAP_DUMPER_CLOSE_FAILED",
                    "The private PCAP dumper could not close cleanly", e);
        }
    }

    private void handleYkaDumperFailure(String code, String message, Throwable error) {
        // Publish the terminal producer state before acquiring the analysis boundary. A native
        // callback waiting for queue capacity can then leave immediately even if this failure
        // originated from the only consumer thread.
        mDumperStopSent = true;
        mYkaPcapSealFailed.set(true);
        LinkedBlockingDeque<byte[]> queue = mDumpQueue;
        if(queue != null)
            queue.clear();
        if(mSettings != null && mSettings.yka_capture
                && mYkaAutoCapture != null && !mYkaCaptureCompleted) {
            String diagnosticSessionId = currentYkaDiagnosticSessionId();
            YkaDiagnosticManager.failForSession(this, diagnosticSessionId,
                    code, message, error);
            failYkaAutoCapture(code + ": " + message, mYkaAutoCaptureGeneration);
        } else {
            mHandler.post(CaptureService::stopPacketLoop);
        }
    }

    private void checkAvailableHeap() {
        // This does not account per-app jvm limits
        long availableHeap = Utils.getAvailableHeap();

        if(availableHeap <= Utils.LOW_HEAP_THRESHOLD) {
            Log.w(TAG, "Detected low HEAP memory: " + Utils.formatBytes(availableHeap));
            handleLowMemory();
        }
    }

    // NOTE: this is only called on low system memory (e.g. obtained via getMemoryInfo). The app
    // may still run out of heap memory, whose monitoring requires polling (see checkAvailableHeap)
    @Override
    @SuppressWarnings("deprecation")
    public void onTrimMemory(int level) {
        // NOTE: most trim levels are not available anymore since API 34
        String lvlStr = Utils.trimlvl2str(level);
        boolean lowMemory = (level != TRIM_MEMORY_UI_HIDDEN) && (level >= TRIM_MEMORY_RUNNING_LOW);
        boolean critical = lowMemory && (level >= TRIM_MEMORY_COMPLETE);

        Log.d(TAG, "onTrimMemory: " + lvlStr + " - low=" + lowMemory + ", critical=" + critical);

        if(critical && !mLowMemory)
            handleLowMemory();
    }

    private void handleLowMemory() {
        Log.w(TAG, "handleLowMemory called");
        mLowMemory = true;
        boolean fullPayload = getCurPayloadMode() == Prefs.PayloadMode.FULL;

        if(fullPayload) {
            Log.w(TAG, "Disabling full payload");

            // Disable full payload for new connections
            mSettings.full_payload = false;
            setPayloadMode(Prefs.PayloadMode.NONE.ordinal());

            if(mSettings.tls_decryption) {
                // TLS decryption without payload has little use, stop the capture all together
                stopService();
                notifyLowMemory(getString(R.string.capture_stopped_low_memory));
            } else {
                // Release memory for existing connections
                if(conn_reg != null) {
                    conn_reg.releasePayloadMemory();

                    // *possibly* call the gc
                    System.gc();

                    Log.i(TAG, "Memory stats full payload release:\n" + Utils.getMemoryStats(this));
                }

                notifyLowMemory(getString(R.string.full_payload_disabled));
            }
        } else {
            // TODO lower memory consumption (e.g. reduce connections register size)
            Log.w(TAG, "low memory detected, expect crashes");
            notifyLowMemory(getString(R.string.low_memory_info));
        }
    }

    /* The following methods are called from native code */

    public String getVpnIPv4() {
        return(vpn_ipv4);
    }

    public String getVpnDns() {
        return(vpn_dns);
    }

    public String getDnsServer() {
        return(dns_server);
    }

    public String getIpv6DnsServer() { return(Prefs.getDnsServerV6(mPrefs)); }

    public int getSocks5Enabled() { return mSocks5Enabled ? 1 : 0; }

    public String getSocks5ProxyAddress() {  return(mSocks5Address); }

    public int getSocks5ProxyPort() {  return(mSocks5Port);  }

    public String getSocks5ProxyAuth() {  return(mSocks5Auth);  }

    public int getIPv4Enabled() { return((mSettings.ip_mode != Prefs.IpMode.IPV6_ONLY) ? 1 : 0); }

    public int getIPv6Enabled() { return((mSettings.ip_mode != Prefs.IpMode.IPV4_ONLY) ? 1 : 0); }

    public int isVpnCapture() { return (isRootCapture() | isPcapFileCapture()) == 1 ? 0 : 1; }

    public int isRootCapture() { return(mSettings.root_capture ? 1 : 0); }

    public int isPcapFileCapture() { return(mSettings.readFromPcap() ? 1 : 0); }

    public int isTlsDecryptionEnabled() { return mSettings.tls_decryption ? 1 : 0; }

    public int malwareDetectionEnabled() { return(mMalwareDetectionEnabled ? 1 : 0); }

    public int firewallEnabled() { return(mFirewallEnabled ? 1 : 0); }

    public int dumpExtensionsEnabled() { return(mSettings.dump_extensions ? 1 : 0); }

    public int isPcapngEnabled() { return(mSettings.pcapng_format ? 1 : 0); }

    public int[] getAppFilterUids() { return(mAppFilterUids); }

    public int getMitmAddonUid() {
        return MitmAddon.getUid(this);
    }

    public String getCaptureInterface() { return(mSettings.capture_interface); }

    public int getSnaplen() {  return mSettings.snaplen; }

    public int getMaxPktsPerFlow() {  return mSettings.max_pkts_per_flow; }

    public int getMaxDumpSize() {  return mSettings.max_dump_size; }

    public int getPcapDumpTcpPort() { return mSettings.pcap_dump_tcp_port; }

    public int getPayloadMode() { return getCurPayloadMode().ordinal(); }

    public int getVpnMTU()      { return VPN_MTU; }

    public int getBlockQuickMode() { return mSettings.block_quic_mode.ordinal(); }

    // returns 1 if dumpPcapData should be called
    public int pcapDumpEnabled() {
        return((mSettings.yka_capture || mSettings.dump_mode != Prefs.DumpMode.NONE)
                ? 1 : 0);
    }

    public String getPcapDumperBpf() { return((mDumper != null) ? mDumper.getBpf() : ""); }

    @Override
    public boolean protect(int socket) {
        // Do not call protect in root mode
        if(mSettings.root_capture)
            return true;

        return super.protect(socket);
    }

    // from NetGuard
    @TargetApi(Build.VERSION_CODES.Q)
    public int getUidQ(int protocol, String saddr, int sport, String daddr, int dport) {
        if (protocol != 6 /* TCP */ && protocol != 17 /* UDP */)
            return Utils.UID_UNKNOWN;

        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null)
            return Utils.UID_UNKNOWN;

        InetSocketAddress local = new InetSocketAddress(saddr, sport);
        InetSocketAddress remote = new InetSocketAddress(daddr, dport);

        Log.d(TAG, "Get uid local=" + local + " remote=" + remote);
        return cm.getConnectionOwnerUid(protocol, local, remote);
    }

    public void startConnectionsUpdate() {
        int val = mNumUpdatesInProgress.incrementAndGet();
        assert(val >= 0);

        if ((val == 1) && (mHttpLog != null))
            mHttpLog.startConnectionsUpdates();
    }

    public void updateConnections(ConnectionDescriptor[] new_conns, ConnectionUpdate[] conns_updates) {
        if(mQueueFull)
            // if the queue is full, stop receiving updates to avoid inconsistent incr_ids
            return;

        // Put the update into a queue to avoid performing much work on the capture thread.
        // This will be processed by mConnUpdateThread.
        if(!mPendingUpdates.offer(new Pair<>(new_conns, conns_updates))) {
            Log.e(TAG, "The updates queue is full, this should never happen!");
            mQueueFull = true;
            mHandler.post(CaptureService::stopPacketLoop);
        }
    }

    public static boolean isUsharkAvailable(Context ctx) {
        return new File(getLibprogPath(ctx, "ushark")).exists();
    }

    // called from native
    public void sendStatsDump(CaptureStats stats) {
        //Log.d(TAG, "sendStatsDump");

        last_bytes = stats.bytes_sent + stats.bytes_rcvd;
        last_connections = stats.tot_conns;
        if(mSettings.yka_capture) {
            mYkaLastStats = stats;
            long now = SystemClock.elapsedRealtime();
            if(now - mYkaLastDiagnosticStatsAt >= 2_000L) {
                mYkaLastDiagnosticStatsAt = now;
                YkaDiagnosticManager.recordTrafficStatsForSession(this,
                        currentYkaDiagnosticSessionId(), stats, false);
            }
        }
        mHandler.post(this::updateNotification);

        // notify the observers
        lastStats.postValue(stats);
    }

    // called from native
    private void sendServiceStatus(String cur_status) {
        boolean started = "started".equals(cur_status);
        if(started && pcapDumpEnabled() != 0) {
            // Both capture loops announce STARTED before delivering the first packet.
            // The header remains usable while queued data drains after native shutdown.
            byte[] header = readNativePcapHeader();
            mSessionPcapHeader = header;
            if(mDumper instanceof FileDumper)
                ((FileDumper)mDumper).setHeader(header);
        }
        updateServiceStatus(started ? ServiceStatus.STARTED : ServiceStatus.STOPPED);
    }

    private void updateServiceStatus(ServiceStatus cur_status) {
        // notify the observers
        // NOTE: new subscribers will receive the STOPPED status right after their registration
        serviceStatus.postValue(cur_status);

        if(cur_status == ServiceStatus.STARTED) {
            mYkaSoundSessionActive = true;
            if(!mYkaCaptureCompleted && mYkaSoundEnabledForSession) {
                mHandler.removeCallbacks(mYkaStartRunningSound);
                mHandler.post(mYkaStartRunningSound);
            }
            if(mMalwareDetectionEnabled)
                reloadMalwareWhitelist();
            if(mDecryptionList != null)
                reloadDecryptionList();
            reloadBlocklist();
            reloadFirewallWhitelist();
        } else {
            mYkaSoundSessionActive = false;
            mHandler.removeCallbacks(mYkaStartRunningSound);
            YkaSoundCuePlayer.stopRunning();
        }
    }

    // NOTE: to be invoked only by the native code
    public String getApplicationByUid(int uid) {
        AppDescriptor dsc = mNativeAppsResolver.getAppByUid(uid, 0);

        if(dsc == null)
            return "";

        return dsc.getName();
    }

    public String getPackageNameByUid(int uid) {
        AppDescriptor dsc = mNativeAppsResolver.getAppByUid(uid, 0);

        if(dsc == null)
            return "";

        return dsc.getPackageName();
    }

    public void loadUidMapping(int uid, String package_name, String app_name) {
        if (uid < 0)
            return;

        AppDescriptor dsc = mNativeAppsResolver.getAppByUid(uid, 0);

        if ((dsc == null) || !dsc.getPackageName().equals(package_name)) {
            // This uid corresponds to a different app than the one on the Pcapng
            AppsResolver.addMappedApp(uid, package_name, app_name);
        }
    }

    public String getCountryCode(String host) {
        if (mNativeGeolocation.isAvailable()) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                return mNativeGeolocation.getCountryCode(addr);
            } catch (UnknownHostException ignored) {}
        }

        return "";
    }

    /* Exports a PCAP data chunk */
    public void dumpPcapData(byte[] data) {
        mYkaTrafficWatchdog.onNativeDumpCallback(data == null ? 0 : data.length);
        if(data == null || data.length == 0)
            return;
        if(mSettings.yka_capture) {
            boolean resumedAfterSoftTimeout = mYkaTrafficWatchdog.onPacket();
            if(resumedAfterSoftTimeout) {
                mHandler.removeCallbacks(mYkaZeroByteWatchdog);
                String diagnosticSessionId = currentYkaDiagnosticSessionId();
                YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                        "traffic", "first_packet_after_soft_timeout", true);
                recordYkaWatchdogTraffic(diagnosticSessionId);
            }
            if(!mYkaFirstPacketSeen) {
                mYkaFirstPacketSeen = true;
                String diagnosticSessionId = currentYkaDiagnosticSessionId();
                int firstChunkBytes = data.length;
                mHandler.post(() -> {
                    YkaDiagnosticManager.transitionForSession(this,
                            diagnosticSessionId,
                            YkaDiagnosticState.FIRST_PACKET,
                            "native_pcapng_chunk_bytes=" + firstChunkBytes);
                    YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                            "traffic", "first_chunk_bytes", firstChunkBytes);
                });
            }
        }
        while(true) {
            boolean queueFull = false;
            synchronized(mYkaDumpBoundaryLock) {
                if(mYkaCaptureCompleted || mDumperStopSent)
                    return;
                YkaAutoCaptureController autoCapture = mYkaAutoCapture;

                // Queue first and analyze second while holding the same short boundary lock. A
                // successful result can therefore never seal the PCAP before the decisive chunk
                // is queued. Never wait for queue capacity while holding this lock: the dumper's
                // failure path needs it to stop producers and cannot make progress otherwise.
                if(mDumper != null && mDumpQueue != null && !mDumpQueue.offer(data)) {
                    queueFull = true;
                } else {
                    YkaAutoCaptureController.OfferResult offerResult = null;
                    if(autoCapture != null)
                        offerResult = autoCapture.offerResult(data);
                    if(mSettings.yka_capture && shouldReportFirstTargetPacket(
                            mYkaFirstTargetPacketSeen,
                            offerResult != null && offerResult.matchedTarget)) {
                        mYkaTrafficWatchdog.onFirstTargetPortChunk();
                        mYkaFirstTargetPacketSeen = true;
                        String diagnosticSessionId = currentYkaDiagnosticSessionId();
                        mHandler.post(() -> YkaDiagnosticManager.transitionForSession(this,
                                diagnosticSessionId,
                                YkaDiagnosticState.FIRST_TARGET_PACKET,
                                "first_configured_service_packet"));
                    }
                    return;
                }
            }
            if(queueFull) {
                try {
                    Thread.sleep(10L);
                } catch(InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    static boolean shouldReportFirstTargetPacket(boolean alreadySeen, boolean matchedTarget) {
        return !alreadySeen && matchedTarget;
    }

    private void observeFirstYkaFrame(long generation) {
        synchronized(mYkaDumpBoundaryLock) {
            if(generation != mYkaAutoCaptureGeneration || mYkaCaptureCompleted
                    || mYkaFirstFrameSeen)
                return;
            mYkaFirstFrameSeen = true;
            mYkaTrafficWatchdog.onYkaFrame();
        }
        mHandler.removeCallbacks(mYkaZeroByteWatchdog);
        mHandler.removeCallbacks(mYkaWardrobeHint);
        mHandler.postDelayed(mYkaWardrobeHint, YKA_WARDROBE_HINT_DELAY_MS);
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        mHandler.post(() -> {
            if(!mYkaFirstTargetPacketSeen) {
                mYkaFirstTargetPacketSeen = true;
                YkaDiagnosticManager.transitionForSession(this,
                        diagnosticSessionId,
                        YkaDiagnosticState.FIRST_TARGET_PACKET,
                        "inferred_from_decoded_yka_frame");
            }
            YkaDiagnosticManager.transitionForSession(this, diagnosticSessionId,
                    YkaDiagnosticState.FIRST_YKA_FRAME,
                    "first_complete_decoded_compact_frame");
        });
    }

    private void noteYkaDecodableRangeExceeded(long generation) {
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        mHandler.post(() -> {
            if(generation != mYkaAutoCaptureGeneration || mYkaCaptureCompleted)
                return;
            mHandler.removeCallbacks(mYkaWardrobeHint);
            YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                    "traffic", "decodable_range_exceeded", true);
            Utils.showToastLong(this, R.string.yka_auto_capture_range_exceeded_message);
        });
    }

    private void noteYkaWaitingForHome(long generation) {
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        mHandler.post(() -> {
            if(generation != mYkaAutoCaptureGeneration || mYkaCaptureCompleted)
                return;
            mHandler.removeCallbacks(mYkaWardrobeHint);
            YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                    "analysis", "waiting_for_home", true);
            Utils.showToastLong(this, R.string.yka_auto_capture_home_message);
            showYkaNotification(R.string.yka_auto_capture_home_title,
                    R.string.yka_auto_capture_home_message, NotificationCompat.CATEGORY_STATUS);
        });
    }

    /** Whether a finished result was only waiting for the furniture and is now being saved. */
    private boolean finishYkaHomeWait() {
        YkaAutoCaptureController controller = mYkaAutoCapture;
        // Without the VPN the service ends at once, which would cancel the export.
        return !mRevoked && !mYkaCaptureCompleted && controller != null
                && controller.finishWithoutHome();
    }

    private static final int PCAP_DUMP_STOP_NORMAL = 0;
    private static final int PCAP_DUMP_STOP_MAX_SIZE = 1;
    private static final int PCAP_DUMP_STOP_ERROR = 2;

    public synchronized void stopPcapDump() {
        stopPcapDump(PCAP_DUMP_STOP_NORMAL);
    }

    public synchronized void stopPcapDump(int stopReason) {
        if(mSettings != null && mSettings.yka_capture
                && !mYkaCaptureCompleted && mYkaAutoCapture != null) {
            if(stopReason == PCAP_DUMP_STOP_MAX_SIZE)
                mYkaAutoCapture.onNativeSessionLimitReached();
            else if(stopReason == PCAP_DUMP_STOP_ERROR)
                mYkaAutoCapture.onNativeDumpFailure();
        }
        if(mDumperStopSent || mDumpQueue == null || mDumperThread == null)
            return;

        byte[] stopMarker = new byte[0];
        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while(mDumperThread.isAlive()) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if(remainingNanos <= 0) {
                Log.e(TAG, "Timed out while sealing the PCAP dumper");
                forceStopPcapDump();
                return;
            }
            try {
                // Never lose the FIFO terminator when the bounded queue is full. Waiting here
                // also lets the dumper flush every packet queued before the stop request.
                if(mDumpQueue.offer(stopMarker,
                        Math.min(remainingNanos, TimeUnit.MILLISECONDS.toNanos(250)),
                        TimeUnit.NANOSECONDS)) {
                    mDumperStopSent = true;
                    return;
                }
            } catch(InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                Log.e(TAG, "Interrupted while sealing the PCAP dumper");
                forceStopPcapDump();
                return;
            }
        }
    }

    private void forceStopPcapDump() {
        mDumperStopSent = true;
        forceStopPcapDump(mDumperThread, mDumper, mDumpQueue, mYkaPcapSealFailed);
    }

    private void forceStopPcapDump(@Nullable Thread dumperThread,
                                   @Nullable PcapDumper dumper,
                                   @Nullable LinkedBlockingDeque<byte[]> dumpQueue,
                                   AtomicBoolean sealFailed) {
        sealFailed.set(true);
        if(dumpQueue != null)
            dumpQueue.clear();
        if(dumperThread != null)
            dumperThread.interrupt();
        if(dumper != null) {
            try {
                if(dumper instanceof YkaPrivatePcapDumper)
                    ((YkaPrivatePcapDumper) dumper).forceClose();
                else
                    dumper.stopDumper();
            } catch(IOException | RuntimeException error) {
                Log.e(TAG, "Could not force-close the PCAP dumper: " + error);
            }
        }
    }

    private void completeYkaAutoCapture(YkaAutoCaptureProcessor.Result result,
                                        long generation) {
        final YkaConfigDictionaryPairStore.Snapshot pair;
        final long selectedGameVersion;
        synchronized(mYkaDumpBoundaryLock) {
            if(generation != mYkaAutoCaptureGeneration
                    || mYkaAutoCapture == null || mYkaCaptureCompleted)
                return;
            // Seal before clipboard/UI work: each chunk is either queued and analyzed or rejected.
            mYkaCaptureCompleted = true;
            pair = mYkaConfigPair;
            selectedGameVersion = mYkaSelectedGameVersion;
        }
        mHandler.removeCallbacks(mYkaZeroByteWatchdog);
        mHandler.removeCallbacks(mYkaWardrobeHint);
        final String diagnosticSessionId = currentYkaDiagnosticSessionId();
        final YkaUploadPreparation upload = mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER
                && mSettings.yka_capture ? snapshotYkaUploadPreparation() : null;
        final YkaLocalHandoff handoff = upload == null ? null : new YkaLocalHandoff();
        requestYkaDumperStop();
        if(upload != null)
            startOnlineUploadAfterLocalHandoff(upload, result, handoff);
        mYkaExportWorker.execute(() -> {
            try {
                YkaAutoCaptureStore.PreparedArtifacts prepared =
                        YkaAutoCaptureStore.prepareArtifacts(this, result, pair, selectedGameVersion);
                if(!mHandler.post(() -> completeYkaAutoCaptureOnMain(result, prepared,
                        generation, diagnosticSessionId, handoff))) {
                    prepared.close();
                    if(handoff != null)
                        handoff.fail("LOCAL_HANDOFF_POST_FAILED: export could not be committed");
                }
            } catch(IOException | RuntimeException error) {
                if(handoff != null)
                    handoff.fail("EXPORT_HANDOFF_FAILED: could not prepare verified result");
                mHandler.post(() -> reportYkaExportFailure(generation, diagnosticSessionId, error));
            }
        });
    }

    private YkaUploadPreparation snapshotYkaUploadPreparation() {
        mYkaUploadPreparationStarted = true;
        CaptureSettings settings = mSettings;
        String diagnosticSessionId = settings == null
                ? "" : settings.yka_diagnostic_session_id;
        return new YkaUploadPreparation(mYkaUploadSession, settings,
                diagnosticSessionId,
                YkaDiagnosticManager.currentJsonForSession(this, diagnosticSessionId),
                mDumperThread, mDumper, mDumpQueue, mYkaPcapSealFailed);
    }

    private String currentYkaDiagnosticSessionId() {
        CaptureSettings settings = mSettings;
        return settings == null || settings.yka_diagnostic_session_id == null
                ? "" : settings.yka_diagnostic_session_id;
    }

    private void prepareOnlineUpload(YkaUploadPreparation upload,
                                     @Nullable YkaAutoCaptureProcessor.Result result,
                                     @Nullable String failureReason) {
        boolean failedAnalysis = result == null;
        String uploadFailureReason = failedAnalysis && (failureReason == null
                || failureReason.trim().isEmpty()) ? "automatic YKA analysis failed"
                : failureReason;
        Thread dumper = upload.dumperThread;
        if(dumper != null && dumper != Thread.currentThread()) {
            try {
                dumper.join(TimeUnit.SECONDS.toMillis(6));
            } catch(InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                Log.e(TAG, "Interrupted while sealing online-upload PCAP");
                recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                        "PCAP_SEAL_INTERRUPTED",
                        "Interrupted while sealing the online-upload PCAP", interrupted);
                deferOnlineUploadPreparation(upload, dumper, result,
                        uploadFailureReason);
                return;
            }
            if(dumper.isAlive()) {
                Log.e(TAG, "Online-upload PCAP did not seal before the deadline");
                recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                        "PCAP_SEAL_TIMEOUT",
                        "Online-upload PCAP did not seal before the deadline", null);
                deferOnlineUploadPreparation(upload, dumper, result,
                        uploadFailureReason);
                return;
            }
        }

        packageAndEnqueueOnlineUpload(upload, result, uploadFailureReason);
    }

    private void packageAndEnqueueOnlineUpload(YkaUploadPreparation upload,
                                                @Nullable YkaAutoCaptureProcessor.Result result,
                                                @Nullable String uploadFailureReason) {
        boolean sealFailed = upload.pcapSealFailed.get();
        boolean failedAnalysis = result == null || sealFailed;
        String effectiveFailureReason = sealFailed
                ? "PCAP_SEAL_FAILED: capture could not be sealed without truncation"
                : uploadFailureReason;
        YkaUploadSession session = upload.session;
        CaptureSettings settings = upload.settings;

        if(session == null) {
            Log.e(TAG, "Online-upload session disappeared before packaging");
            recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                    "UPLOAD_SESSION_MISSING",
                    "Online-upload session disappeared before packaging", null);
            return;
        }
        if(settings == null) {
            recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                    "UPLOAD_SETTINGS_MISSING",
                    "Capture settings disappeared before packaging", null);
            YkaUploadService.releasePreparingSession(session.directory());
            return;
        }
        String primary = settings.collector_address;
        String fallback = settings.yka_upload_consented_fallback_host;
        try {
            String diagnosticJson = YkaDiagnosticManager.currentJsonForSession(this,
                    upload.diagnosticSessionId);
            if(diagnosticJson.isEmpty()) diagnosticJson = upload.diagnosticJson;
            if(failedAnalysis)
                session.completeFailure(this, settings, effectiveFailureReason,
                        diagnosticJson);
            else
                session.complete(this, settings, result, diagnosticJson);
            YkaUploadService.enqueue(this, session.directory(), primary, fallback,
                    settings.collector_port, upload.diagnosticSessionId,
                     failedAnalysis ? YkaUploadManifest.ANALYSIS_STATUS_FAILED
                             : YkaUploadManifest.ANALYSIS_STATUS_SUCCESS,
                    effectiveFailureReason);
        } catch(Exception | OutOfMemoryError error) {
            Log.e(TAG, "Could not prepare secure online upload: " + error);
            recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                    error instanceof YkaUploadTooLargeException
                            ? "UPLOAD_TOO_LARGE" : "UPLOAD_PREPARATION_FAILED",
                    "Could not prepare the secure online upload", error);
            YkaUploadService.abandonPreparation(this, session.directory(), error);
            return;
        } finally {
            YkaUploadService.releasePreparingSession(session.directory());
        }
        Map<String, Object> queued = new LinkedHashMap<>();
        queued.put("state", "queued");
        queued.put("primary_host", primary);
        queued.put("fallback_host", fallback);
        YkaDiagnosticManager.putAllForSession(this, upload.diagnosticSessionId,
                "upload", queued);
    }

    private void deferOnlineUploadPreparation(YkaUploadPreparation upload, Thread dumper,
                                              @Nullable YkaAutoCaptureProcessor.Result result,
                                              @Nullable String uploadFailureReason) {
        YkaUploadSession session = upload.session;
        if(session == null) return;
        Thread deferred = new Thread(() -> {
            boolean packageStarted = false;
            boolean interrupted = false;
            try {
                if(dumper != null && dumper != Thread.currentThread()) {
                    try { dumper.join(TimeUnit.SECONDS.toMillis(30)); }
                    catch(InterruptedException error) {
                        interrupted = true;
                        recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                                "PCAP_CLEANUP_INTERRUPTED",
                                "Interrupted while waiting for the PCAP dumper to stop",
                                error);
                    }
                    if(interrupted || dumper.isAlive()) {
                        recordYkaUploadPreparationFailure(upload.diagnosticSessionId,
                                "PCAP_DUMPER_STILL_ACTIVE",
                                "PCAP dumper was still active after the cleanup deadline", null);
                        forceStopPcapDump(dumper, upload.dumper, upload.dumpQueue,
                                upload.pcapSealFailed);
                    }
                    while(dumper.isAlive()) {
                        try { dumper.join(TimeUnit.SECONDS.toMillis(30)); }
                        catch(InterruptedException ignored) { interrupted = true; }
                    }
                }
                packageStarted = true;
                packageAndEnqueueOnlineUpload(upload, result, uploadFailureReason);
            } finally {
                // Never release a directory while its writer is alive. A genuinely stuck writer
                // keeps the lease until process death; crash cleanup retains it under the
                // app-private storage quota for a later explicit retry.
                if(!packageStarted && (dumper == null || !dumper.isAlive()))
                    YkaUploadService.releasePreparingSession(session.directory());
                if(interrupted)
                    Thread.currentThread().interrupt();
            }
        }, "YkaUploadDeferredPrepare");
        try {
            deferred.start();
        } catch(RuntimeException | OutOfMemoryError error) {
            abandonOnlineUpload(upload, "UPLOAD_DEFER_THREAD_FAILED",
                    "Could not start deferred online-upload preparation", error);
        }
    }

    private void abandonOnlineUpload(YkaUploadPreparation upload, String code,
                                     String message, Throwable error) {
        recordYkaUploadPreparationFailure(upload.diagnosticSessionId, code, message, error);
        // A dumper that is still writing keeps its directory. The next process start cleans it.
        if(upload.session == null
                || (upload.dumperThread != null && upload.dumperThread.isAlive())) return;
        File directory = upload.session.directory();
        YkaUploadService.abandonPreparation(this, directory, error);
        YkaUploadService.releasePreparingSession(directory);
    }

    private void recordYkaUploadPreparationFailure(String diagnosticSessionId,
                                                   String code, String message,
                                                   Throwable error) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("state", "preparation_failed");
        values.put("error_code", code);
        values.put("error_message", message);
        if(error != null)
            values.put("error_type", error.getClass().getName());
        YkaDiagnosticManager.putAllForSession(this, diagnosticSessionId,
                "upload", values);
    }

    private void failYkaAutoCapture(String reason, long generation) {
        synchronized(mYkaDumpBoundaryLock) {
            if(generation != mYkaAutoCaptureGeneration
                    || mYkaAutoCapture == null || mYkaCaptureCompleted)
                return;
            mYkaCaptureCompleted = true;
        }
        mHandler.removeCallbacks(mYkaZeroByteWatchdog);
        mHandler.removeCallbacks(mYkaWardrobeHint);
        String diagnosticSessionId = currentYkaDiagnosticSessionId();
        YkaDiagnosticManager.failForSession(this, diagnosticSessionId,
                "AUTO_ANALYSIS_FAILED", reason, null);
        if(mSettings.dump_mode == Prefs.DumpMode.TCP_EXPORTER
                && mSettings.yka_capture && mYkaUploadSession != null) {
            YkaUploadPreparation upload = snapshotYkaUploadPreparation();
            requestYkaDumperStop();
            startOnlineUploadPreparation(upload, null, reason, "YkaFailedUploadPrepare");
            mHandler.post(() -> completeYkaAutoCaptureFailureOnMain(reason, generation));
        } else {
            requestYkaDumperStop();
            mHandler.post(() -> completeYkaAutoCaptureFailureOnMain(reason, generation));
        }
    }

    private void completeYkaAutoCaptureFailureOnMain(String reason, long generation) {
        if(generation != mYkaAutoCaptureGeneration || mYkaAutoCapture == null)
            return;
        YkaAutoCaptureStore.clearSessionFlags(this);
        Log.e(TAG, "Automatic YKA capture failed: " + reason);
        finishYkaAutoAnalysis(generation);
        int failureMessage = ykaCaptureFailureMessage(reason);
        updateYkaForegroundServiceType(false);
        Utils.showToastLong(this, failureMessage);
        showYkaCaptureFailureNotification(failureMessage);
        mYkaStopAfterCompletion.run();
    }

    private static int ykaCaptureFailureMessage(String reason) {
        if(reason != null && reason.startsWith(YkaAutoCaptureController.FAILURE_SESSION_LIMIT))
            return R.string.yka_auto_capture_size_limit_message;
        if(reason != null && reason.startsWith(YkaAutoCaptureController.FAILURE_ANALYSIS_INPUT_LOST))
            return R.string.yka_auto_capture_input_lost_message;
        if(reason != null && reason.startsWith(
                YkaAutoCaptureController.FAILURE_ACCOUNT_IDENTITY_MISSING))
            return R.string.yka_auto_capture_identity_missing_message;
        if(reason != null && reason.startsWith(
                YkaAutoCaptureController.FAILURE_ACCOUNT_IDENTITY_CONFLICT))
            return R.string.yka_auto_capture_identity_conflict_message;
        return R.string.yka_auto_capture_failure_message;
    }

    private void completeYkaAutoCaptureOnMain(YkaAutoCaptureProcessor.Result result,
                                              YkaAutoCaptureStore.PreparedArtifacts prepared,
                                              long generation,
                                              String diagnosticSessionId,
                                              @Nullable YkaLocalHandoff handoff) {
        if(generation != mYkaAutoCaptureGeneration || mYkaAutoCapture == null) {
            prepared.close();
            if(handoff != null)
                handoff.fail("LOCAL_HANDOFF_CANCELLED: capture service ended before export");
            reportYkaExportCancelled(diagnosticSessionId);
            return;
        }

        final YkaAutoCaptureStore.VerifiedArtifacts persisted;
        try (YkaAutoCaptureStore.PreparedArtifacts ignored = prepared) {
            persisted = prepared.commit();
        } catch(Exception error) {
            // Nothing was published: the previous result is still the latest one.
            if(handoff != null)
                handoff.fail("EXPORT_HANDOFF_FAILED: Could not persist or verify the canonical JSON");
            reportYkaExportFailure(generation, diagnosticSessionId, error);
            return;
        }

        try {
            YkaAutoCaptureStore.markSuccess(this, mPcapFname, persisted);
        } catch(IOException error) {
            // The verified result is already the latest one. Only the reminder shown the
            // next time the app opens could not be recorded, so this stays a success.
            Log.w(TAG, "Could not record the automatic capture success prompt: " + error);
            YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                    "analysis", "success_prompt_not_recorded", true);
        }

        try {
            if(!startYkaBackgroundClipboardHandoff(persisted.canonicalJson))
                Log.w(TAG, "Background clipboard write was unavailable; "
                        + "MainActivity will retry in the foreground");
            Map<String, Object> analysis = new LinkedHashMap<>();
            analysis.put("status", "exported");
            analysis.put("account_id", persisted.accountId);
            analysis.put("account_binding_mode", persisted.bindingMode);
            analysis.put("canonical_sha256", persisted.canonicalSha256);
            YkaDiagnosticManager.putAllForSession(this, diagnosticSessionId,
                    "analysis", analysis);
            YkaDiagnosticManager.transitionForSession(this, diagnosticSessionId,
                    YkaDiagnosticState.EXPORTED,
                    "canonical_json_persisted_and_verified");
        } catch(RuntimeException error) {
            // Clipboard and diagnostics are conveniences around a result that is saved.
            Log.w(TAG, "Automatic capture follow-up step failed: " + error);
        }

        if(handoff != null && !handoff.succeed()) {
            YkaDiagnosticManager.putForSession(this, diagnosticSessionId,
                    "upload", "late_local_success_after_handoff_timeout", true);
        }

        boolean playCompletionSound = mYkaSoundEnabledForSession;
        finishYkaAutoAnalysis(generation);
        Utils.showToastLong(this, R.string.yka_auto_capture_success_message);
        showYkaCaptureCompleteNotification(result);
        boolean completionStarted = false;
        if(playCompletionSound && updateYkaForegroundServiceType(true)) {
            completionStarted = YkaSoundCuePlayer.playCompletion(this,
                    mYkaStopAfterCompletion);
        }
        if(completionStarted)
            mHandler.postDelayed(mYkaStopAfterCompletion, YKA_AUTO_STOP_TIMEOUT_MS);
        else {
            updateYkaForegroundServiceType(false);
            mYkaStopAfterCompletion.run();
        }
    }

    /**
     * A verified result was ready, but this capture had already been stopped or replaced.
     * The result is not published. When no newer capture owns the screen, say so instead
     * of ending without any message.
     */
    private void reportYkaExportCancelled(String diagnosticSessionId) {
        YkaDiagnosticManager.failForSession(this, diagnosticSessionId, "EXPORT_CANCELLED",
                "Capture stopped before the verified result was published", null);
        if(mYkaAutoCapture != null)
            return;
        Utils.showToastLong(this, R.string.yka_auto_capture_cancelled_message);
        showYkaCaptureFailureNotification(R.string.yka_auto_capture_cancelled_message);
    }

    private void reportYkaExportFailure(long generation, String diagnosticSessionId, Exception error) {
        if(generation != mYkaAutoCaptureGeneration || mYkaAutoCapture == null)
            return;
        Log.e(TAG, "Could not finish automatic capture handoff: " + error);
        YkaDiagnosticManager.failForSession(this, diagnosticSessionId, "EXPORT_HANDOFF_FAILED",
                "Could not persist or verify the canonical JSON", error);
        completeYkaAutoCaptureFailureOnMain("EXPORT_HANDOFF_FAILED", generation);
    }

    private void finishYkaAutoAnalysis(long generation) {
        if(generation != mYkaAutoCaptureGeneration)
            return;
        mYkaSoundSessionActive = false;
        mYkaSoundEnabledForSession = false;
        mHandler.removeCallbacks(mYkaStartRunningSound);
        YkaSoundCuePlayer.stopRunning();
        YkaAutoCaptureController controller = mYkaAutoCapture;
        mYkaAutoCapture = null;
        mYkaConfigPair = null;
        mYkaAutoCaptureGeneration++;
        if(controller != null)
            controller.close();
    }

    private void stopAfterYkaCompletion() {
        if(mHandler != null)
            mHandler.removeCallbacks(mYkaStopAfterCompletion);
        long remaining = mYkaClipboardStopNotBeforeElapsedRealtime
                - SystemClock.elapsedRealtime();
        if(remaining > 0L && mHandler != null) {
            mHandler.postDelayed(mYkaStopAfterCompletion, remaining);
            return;
        }
        mYkaBackgroundClipboardGeneration++;
        mYkaClipboardStopNotBeforeElapsedRealtime = 0L;
        CaptureService.stopService();
    }

    private boolean startYkaBackgroundClipboardHandoff(String canonicalJson) {
        final long generation = ++mYkaBackgroundClipboardGeneration;
        mYkaClipboardStopNotBeforeElapsedRealtime = Math.max(
                mYkaClipboardStopNotBeforeElapsedRealtime,
                SystemClock.elapsedRealtime()
                        + YKA_BACKGROUND_CLIPBOARD_STOP_GRACE_MS);
        boolean initialWrite = YkaClipboard.writeImportCode(this,
                canonicalJson);
        final boolean landed = Boolean.TRUE.equals(YkaClipboard.holdsImportCode(this));
        for(int i = 0; i < YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS.length;
            i++) {
            final int attemptIndex = i;
            mHandler.postDelayed(() -> {
                if(generation != mYkaBackgroundClipboardGeneration)
                    return;
                if(landed && Boolean.FALSE.equals(YkaClipboard.holdsImportCode(this))) {
                    // The user has copied something else since; leave it alone.
                    mYkaBackgroundClipboardGeneration++;
                    return;
                }
                if(!YkaClipboard.writeImportCode(this, canonicalJson)
                        && attemptIndex
                        == YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS.length - 1)
                    Log.w(TAG, "Background clipboard reinforcement was "
                            + "unavailable; MainActivity will retry in the "
                            + "foreground");
            }, YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS[i]);
        }
        return initialWrite;
    }

    static long ykaBackgroundClipboardRetryDelayMillis(int attemptIndex) {
        if(attemptIndex < 0
                || attemptIndex >= YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS.length)
            return -1L;
        return YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS[attemptIndex];
    }

    static int ykaBackgroundClipboardMaxAttempts() {
        return YKA_BACKGROUND_CLIPBOARD_RETRY_DELAYS_MS.length + 1;
    }

    static long ykaBackgroundClipboardStopGraceMillis() {
        return YKA_BACKGROUND_CLIPBOARD_STOP_GRACE_MS;
    }

    private void requestYkaDumperStop() {
        synchronized(mYkaDumpBoundaryLock) {
            if(mDumperThread == null || !mDumperThread.isAlive() || mDumperStopSent)
                return;
            if(mYkaDumperStopThread != null && mYkaDumperStopThread.isAlive())
                return;
            Thread stopThread = new Thread(() -> {
                try {
                    stopPcapDump();
                } finally {
                    if(mYkaDumperStopThread == Thread.currentThread())
                        mYkaDumperStopThread = null;
                }
            }, "YkaDumperStop");
            mYkaDumperStopThread = stopThread;
            stopThread.start();
        }
    }

    private void startOnlineUploadPreparation(YkaUploadPreparation upload,
                                              @Nullable YkaAutoCaptureProcessor.Result result,
                                              @Nullable String failureReason,
                                              String threadName) {
        try {
            Thread preparation = new Thread(
                    () -> prepareOnlineUpload(upload, result, failureReason), threadName);
            preparation.start();
        } catch(RuntimeException | OutOfMemoryError error) {
            abandonOnlineUpload(upload, "UPLOAD_PREPARATION_THREAD_FAILED",
                    "Could not start online-upload preparation", error);
        }
    }

    private void startOnlineUploadAfterLocalHandoff(YkaUploadPreparation upload,
                                                    YkaAutoCaptureProcessor.Result result,
                                                    YkaLocalHandoff handoff) {
        try {
            Thread preparation = new Thread(() -> {
                boolean interrupted = false;
                boolean completed = false;
                try {
                    completed = handoff.await(YKA_AUTO_STOP_TIMEOUT_MS,
                            TimeUnit.MILLISECONDS);
                } catch(InterruptedException error) {
                    interrupted = true;
                }
                if(!completed)
                    handoff.fail(interrupted
                            ? "LOCAL_HANDOFF_INTERRUPTED: local export wait was interrupted"
                            : "LOCAL_HANDOFF_TIMEOUT: local export exceeded 10 seconds");
                prepareOnlineUpload(upload, handoff.succeeded ? result : null,
                        handoff.succeeded ? null : handoff.failureReason);
                if(interrupted)
                    Thread.currentThread().interrupt();
            }, "YkaUploadHandoff");
            preparation.start();
        } catch(RuntimeException | OutOfMemoryError error) {
            handoff.fail("UPLOAD_PREPARATION_THREAD_FAILED: upload coordinator did not start");
            abandonOnlineUpload(upload, "UPLOAD_PREPARATION_THREAD_FAILED",
                    "Could not start online-upload coordinator", error);
        }
    }

    private void showYkaCaptureCompleteNotification(YkaAutoCaptureProcessor.Result result) {
        PendingIntent openApp = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                Utils.getIntentFlags(PendingIntent.FLAG_UPDATE_CURRENT));
        String message = getString(R.string.yka_auto_capture_success_message);
        String expanded = message + "\n\n" + (result.accountId == null
                || result.accountId.isEmpty()
                ? getString(R.string.yka_auto_capture_consistency_unbound,
                        result.canonicalSha256)
                : getString(R.string.yka_auto_capture_consistency,
                        result.accountId, result.canonicalSha256));
        if(!result.warnings.isEmpty())
            expanded += "\n\n" + getString(R.string.yka_auto_capture_warning_block,
                    String.join("\n", result.warnings));
        Notification notification = new NotificationCompat.Builder(this, NOTIFY_CHAN_YKA_COMPLETE)
                .setSmallIcon(R.drawable.ic_logo)
                .setColor(ContextCompat.getColor(this, R.color.colorPrimary))
                .setContentTitle(getString(R.string.yka_auto_capture_success_title))
                .setContentText(message)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(expanded))
                .setContentIntent(openApp)
                .setAutoCancel(true)
                .setSilent(true)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .build();
        Utils.postNotification(this, NOTIFY_ID_YKA_CAPTURE_COMPLETE, notification);
    }

    private void showYkaCaptureFailureNotification(int failureMessage) {
        showYkaNotification(R.string.yka_auto_capture_failure_title, failureMessage,
                NotificationCompat.CATEGORY_ERROR);
    }

    private void showYkaNotification(int title, int message, String category) {
        PendingIntent openApp = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                Utils.getIntentFlags(PendingIntent.FLAG_UPDATE_CURRENT));
        Notification notification = new NotificationCompat.Builder(this, NOTIFY_CHAN_OTHER)
                .setSmallIcon(R.drawable.ic_logo)
                .setColor(ContextCompat.getColor(this, R.color.colorPrimary))
                .setContentTitle(getString(title))
                .setContentText(getString(message))
                .setStyle(new NotificationCompat.BigTextStyle().bigText(
                        getString(message)))
                .setContentIntent(openApp)
                .setAutoCancel(true)
                .setCategory(category)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .build();
        Utils.postNotification(this, NOTIFY_ID_YKA_CAPTURE_COMPLETE, notification);
    }

    public void reportError(String msg) {
        HAS_ERROR = true;

        mHandler.post(() -> {
            String err = msg == null || msg.isEmpty() ? getString(R.string.yka_capture_unspecified_error) : msg;

            // Try to get a translated string (see errors.h)
            switch (err) {
                case "Unsupported PCAP/Pcapng file":
                    err = getString(R.string.unsupported_pcap_file);
                    break;
                case "Invalid PCAP/Pcapng file":
                    err = getString(R.string.invalid_pcap_file);
                    break;
                case "Could not open the capture interface":
                    err = getString(R.string.capture_interface_open_error);
                    break;
                case "Unsupported datalink":
                    err = getString(R.string.unsupported_pcap_datalink);
                    break;
                case "The specified PCAP/Pcapng file does not exist":
                    err = getString(R.string.pcap_file_not_exists);
                    break;
                case "pcapd daemon start failure":
                    if(mSettings.root_capture)
                        err = getString(R.string.root_capture_pcapd_start_failure);
                    break;
                case "pcapd daemon did not spawn":
                    if(mSettings.root_capture)
                        err = getString(R.string.root_capture_start_failed);
                    break;
                case "PCAP/Pcapng read error":
                    err = getString(R.string.pcap_read_error);
                    break;
            }

            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
        });
    }

    public String getWorkingDir() {
        return getCacheDir().getAbsolutePath();
    }
    public String getPersistentDir() { return getFilesDir().getAbsolutePath(); }

    public String getLibprogPath(String prog_name) {
        return getLibprogPath(this, prog_name);
    }

    public static String getLibprogPath(Context ctx, String prog_name) {
        // executable binaries are stored into the /lib folder of the app
        String dir = ctx.getApplicationInfo().nativeLibraryDir;
        return(dir + "/lib" + prog_name + ".so");
    }

    public void notifyBlacklistsLoaded(Blacklists.NativeBlacklistStatus[] loaded_blacklists) {
        // this is invoked from the packet capture thread. Use the handler to save time.
        mHandler.post(() -> mBlacklists.onNativeLoaded(loaded_blacklists));
    }

    public BlacklistDescriptor[] getBlacklistsInfo() {
        BlacklistDescriptor[] blsinfo = new BlacklistDescriptor[mBlacklists.getNumBlacklists()];
        int i = 0;

        Iterator<BlacklistDescriptor> it = mBlacklists.iter();
        while(it.hasNext())
            blsinfo[i++] = it.next();

        return blsinfo;
    }

    public void reloadBlocklist() {
        if(!mBilling.isFirewallVisible())
            return;

        Log.i(TAG, "reloading firewall blocklist");
        reloadBlocklist(mBlocklist.toListDescriptor());
    }

    public void reloadFirewallWhitelist() {
        if(!mBilling.isFirewallVisible())
            return;

        Log.i(TAG, "reloading firewall whitelist");
        reloadFirewallWhitelist(Prefs.isFirewallWhitelistMode(mPrefs) ? mFirewallWhitelist.toListDescriptor() : null);
    }

    public static void reloadMalwareWhitelist() {
        if((INSTANCE == null) || !INSTANCE.mMalwareDetectionEnabled)
            return;

        Log.i(TAG, "reloading malware whitelist");
        reloadMalwareWhitelist(INSTANCE.mMalwareWhitelist.toListDescriptor());
    }

    public static void reloadDecryptionList() {
        if((INSTANCE == null) || (INSTANCE.mDecryptionList == null))
            return;

        Log.i(TAG, "reloading TLS decryption whitelist");
        reloadDecryptionList(INSTANCE.mDecryptionList.toListDescriptor());
    }

    public static void setFirewallEnabled(boolean enabled) {
        if(INSTANCE == null)
            return;

        INSTANCE.mFirewallEnabled = enabled;
        nativeSetFirewallEnabled(enabled);
    }

    public static @NonNull CaptureStats getStats() {
        CaptureStats stats = lastStats.getValue();
        return((stats != null) ? stats : new CaptureStats());
    }

    public static void observeStats(LifecycleOwner lifecycleOwner, Observer<CaptureStats> observer) {
        lastStats.observe(lifecycleOwner, observer);
    }

    public static void observeStatus(LifecycleOwner lifecycleOwner, Observer<ServiceStatus> observer) {
        serviceStatus.observe(lifecycleOwner, observer);
    }

    public static void waitForCaptureStop() {
        if(INSTANCE == null)
            return;

        Log.d(TAG, "waitForCaptureStop " + Thread.currentThread().getName());
        INSTANCE.mLock.lock();
        try {
            while(INSTANCE.mCaptureThread != null) {
                try {
                    INSTANCE.mCaptureStopped.await();
                } catch (InterruptedException ignored) {}
            }
        } finally {
            INSTANCE.mLock.unlock();
        }
        Log.d(TAG, "waitForCaptureStop done " + Thread.currentThread().getName());
    }

    public static boolean hasError() {
        return HAS_ERROR;
    }

    public static @Nullable Utils.PrivateDnsMode getPrivateDnsMode() {
        return isServiceActive() ? INSTANCE.mPrivateDnsMode : null;
    }

    public static native int initLogger(String path, int level);
    public static native int writeLog(int logger, int lvl, String message);
    private static native void initPlatformInfo(String appver, String device, String os);
    private static native void runPacketLoop(int fd, CaptureService vpn, int sdk);
    private static native void stopPacketLoop();
    private static native int getFdSetSize();
    private static native void setPrivateDnsBlocked(boolean to_block);
    private static native void setDnsServer(String server);
    private static native void addPortMapping(int ipproto, int orig_port, int redirect_port, String redirect_ip);
    private static native void reloadBlacklists();
    private static native boolean reloadBlocklist(MatchList.ListDescriptor blocklist);
    private static native boolean reloadFirewallWhitelist(MatchList.ListDescriptor whitelist);
    private static native boolean reloadMalwareWhitelist(MatchList.ListDescriptor whitelist);
    private static native boolean reloadDecryptionList(MatchList.ListDescriptor whitelist);
    public static native void askStatsDump();
    private static native byte[] readNativePcapHeader();
    public static byte[] getPcapHeader() {
        CaptureService service = INSTANCE;
        byte[] header = service == null ? null : service.mSessionPcapHeader;
        return header == null ? null : header.clone();
    }
    public static native void nativeSetFirewallEnabled(boolean enabled);
    public static native int getNumCheckedMalwareConnections();
    public static native int getNumCheckedFirewallConnections();
    public static native int rootCmd(String prog, String args);
    public static native void setPayloadMode(int mode);
    public static native List<String> getL7Protocols();
    public static native void dumpMasterSecret(byte[] secret);
    public static native boolean hasSeenDumpExtensions();
    public static native boolean extractKeylogFromPcapng(String pcapng_path, String out_path);
}
