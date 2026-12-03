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
 * Copyright 2020-21 - Emanuele Faranda
 */

package com.emanuelef.remote_capture.activities;

import android.Manifest;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;

import androidx.activity.result.ActivityResult;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission;
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;
import androidx.appcompat.app.ActionBarDrawerToggle;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.widget.Toolbar;
import androidx.core.content.ContextCompat;
import androidx.core.content.pm.PackageInfoCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.GravityCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.drawerlayout.widget.DrawerLayout;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentActivity;
import androidx.preference.PreferenceManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.viewpager2.adapter.FragmentStateAdapter;
import androidx.viewpager2.widget.ViewPager2;

import android.os.Build;
import android.os.Bundle;
import android.text.format.Formatter;
import android.view.KeyEvent;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.widget.CheckBox;
import android.widget.TextView;

import com.emanuelef.remote_capture.AppsResolver;
import com.emanuelef.remote_capture.Billing;
import com.emanuelef.remote_capture.BuildConfig;
import com.emanuelef.remote_capture.CaptureHelper;
import com.emanuelef.remote_capture.ConnectionsRegister;
import com.emanuelef.remote_capture.Log;
import com.emanuelef.remote_capture.MitmReceiver;
import com.emanuelef.remote_capture.PCAPdroid;
import com.emanuelef.remote_capture.activities.prefs.SettingsActivity;
import com.emanuelef.remote_capture.fragments.ConnectionsFragment;
import com.emanuelef.remote_capture.fragments.DataViewContainerFragment;
import com.emanuelef.remote_capture.fragments.StatusFragment;
import com.emanuelef.remote_capture.interfaces.AppStateListener;
import com.emanuelef.remote_capture.model.AppDescriptor;
import com.emanuelef.remote_capture.model.AppState;
import com.emanuelef.remote_capture.CaptureService;
import com.emanuelef.remote_capture.model.Blocklist;
import com.emanuelef.remote_capture.model.CaptureSettings;
import com.emanuelef.remote_capture.model.CaptureStats;
import com.emanuelef.remote_capture.model.ListInfo;
import com.emanuelef.remote_capture.model.Prefs;
import com.emanuelef.remote_capture.R;
import com.emanuelef.remote_capture.Utils;
import com.emanuelef.remote_capture.yka.assets.YkaAssetsActivity;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureController;
import com.emanuelef.remote_capture.yka.capture.YkaTargetApps;
import com.emanuelef.remote_capture.yka.capture.YkaAutoCaptureStore;
import com.emanuelef.remote_capture.yka.config.YkaConfigDictionaryPairStore;
import com.emanuelef.remote_capture.yka.config.YkaConfigUpdater;
import com.emanuelef.remote_capture.yka.export.YkaClipboard;
import com.emanuelef.remote_capture.yka.export.YkaExportActivity;
import com.emanuelef.remote_capture.yka.help.YkaCompressionGuideActivity;
import com.emanuelef.remote_capture.yka.pipeline.YkaAnalyzeActivity;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticsActivity;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticManager;
import com.emanuelef.remote_capture.yka.diagnostics.YkaDiagnosticRepository;
import com.emanuelef.remote_capture.yka.protocol.YkaProtocol;
import com.emanuelef.remote_capture.yka.upload.YkaCollectorEndpoint;
import com.emanuelef.remote_capture.yka.upload.YkaUploadConsent;
import com.emanuelef.remote_capture.yka.upload.YkaUploadReceiptStore;
import com.emanuelef.remote_capture.yka.upload.YkaUploadService;
import com.google.android.material.navigation.NavigationView;
import com.google.android.material.tabs.TabLayout;
import com.google.android.material.tabs.TabLayoutMediator;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends BaseActivity implements NavigationView.OnNavigationItemSelectedListener {
    private Billing mIab;
    private ViewPager2 mPager;
    private AppState mState;
    private AppStateListener mListener;
    private File mKeylogFile;
    private DrawerLayout mDrawer;
    private SharedPreferences mPrefs;
    private NavigationView mNavView;
    private CaptureHelper mCapHelper;
    private AlertDialog mPcapLoadDialog;
    private AlertDialog mYkaAutoSuccessDialog;
    private AlertDialog mYkaUploadReceiptDialog;
    private boolean mYkaAutoClipboardConfirmed;
    private boolean mYkaAutoClipboardCopyRequested;
    private boolean mYkaResultUiActive;
    private boolean mYkaPendingRead;
    private long mYkaResultRequest;
    private TextView mYkaDictionaryStatus;
    private final YkaConfigUpdater.Listener mYkaUpdateListener = this::refreshYkaDictionaryStatus;
    // Verifying the config/dictionary pair takes hundreds of ms and shares a file lock
    // with the background updater, so the drawer status is computed off the UI thread.
    private final ExecutorService mYkaStatusExecutor = Executors.newSingleThreadExecutor();
    private long mYkaSeenUpdateChecks = -1L;
    private boolean mYkaUploadReceiverRegistered;
    private View mYkaClipboardFocusView;
    private ViewTreeObserver.OnWindowFocusChangeListener
            mYkaClipboardFocusListener;
    private int mYkaClipboardHandoffGeneration;
    private boolean mYkaClipboardHandoffInProgress;
    private boolean mYkaUploadClipboardCopyRequested;
    private Uri mPcapUri;
    private ExecutorService mPcapExecutor;
    private final BroadcastReceiver mYkaUploadReceiptReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            showPendingYkaUploadReceipt();
        }
    };

    // helps detecting duplicate state reporting of STOPPED in MutableLiveData
    private boolean mWasStarted = false;
    private boolean mStartPressed = false;
    private boolean mDecEmptyRulesNoticeShown = false;
    private boolean mExtensionsNoticeShown = false;
    private boolean mOpenPcapDecrypt = false;
    private boolean mDecryptPcap = false;

    private static final String TAG = "Main";
    private static final long YKA_CLIPBOARD_VERIFY_DELAY_MS = 120L;
    private static final long[] YKA_CLIPBOARD_RETRY_DELAYS_MS = {
            150L, 350L, 750L, 1500L
    };
    private static final String PREF_YKA_VPN_DISCLOSURE_VERSION =
            "yka_vpn_disclosure_version";
    private static final String PREF_YKA_VPN_DISCLOSURE_ACCEPTED_AT =
            "yka_vpn_disclosure_accepted_at";
    private static final int YKA_VPN_DISCLOSURE_VERSION = 3;
    private static final int POS_STATUS = 0;
    private static final int POS_CONNECTIONS = 1;
    private static final int TOTAL_COUNT = 2;

    public static final String GITHUB_PROJECT_URL =
            "https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzerPhone";
    private static final String AFDIAN_SPONSOR_URL = "https://ifdian.net/a/yuzeis";
    public static final String DOCS_URL = "https://emanuele-f.github.io/PCAPdroid";
    public static final String PRIVACY_POLICY_URL = DOCS_URL + "/privacy";
    public static final String TLS_DECRYPTION_DOCS_URL = DOCS_URL + "/tls_decryption";
    public static final String PAID_FEATURES_URL = DOCS_URL + "/paid_features";
    public static final String FIREWALL_DOCS_URL = PAID_FEATURES_URL + "#51-firewall";
    public static final String MALWARE_DETECTION_DOCS_URL = PAID_FEATURES_URL + "#52-malware-detection";
    public static final String API_DOCS_URL = GITHUB_PROJECT_URL + "/blob/main/docs/app_api.md";
    public static final String PCAPNG_DOCS_URL = PAID_FEATURES_URL + "#53-pcapng-format";

    private final ActivityResultLauncher<Intent> sslkeyfileExportLauncher =
            registerForActivityResult(new StartActivityForResult(), this::sslkeyfileExportResult);
    private final ActivityResultLauncher<String> requestPermissionLauncher =
            registerForActivityResult(new RequestPermission(), isGranted ->
                Log.d(TAG, "Write permission " + (isGranted ? "granted" : "denied"))
            );
    private final ActivityResultLauncher<Intent> peerInfoLauncher =
            registerForActivityResult(new StartActivityForResult(), this::peerInfoResult);
    private final ActivityResultLauncher<Intent> pcapFileOpenLauncher =
            registerForActivityResult(new StartActivityForResult(), this::pcapFileOpenResult);
    private final ActivityResultLauncher<Intent> keylogFileOpenLauncher =
            registerForActivityResult(new StartActivityForResult(), this::keylogFileOpenResult);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        setTheme(R.style.AppTheme_NoActionBar);
        super.onCreate(savedInstanceState);

        setContentView(R.layout.main_activity);
        setTitle(R.string.pcapdroid_app_name);
        mPrefs = PreferenceManager.getDefaultSharedPreferences(this);

        int appver = Prefs.getAppVersion(mPrefs);
        if(appver <= 0 || OnBoardingActivity.shouldShowNotices(mPrefs)) {
            // Show the versioned notices once, including to existing installations.
            Intent intent = new Intent(MainActivity.this, OnBoardingActivity.class);
            startActivity(intent);
            finish();
            return;
        } else {
            if (appver < 90)
                showWhatsNew();

            Prefs.refreshAppVersion(mPrefs);
        }

        resumePendingYkaUploads();

        mIab = Billing.newInstance(this);
        mIab.setLicense(mIab.getLicense());

        initPeerAppInfo();
        initAppState();
        checkPermissions();

        mCapHelper = new CaptureHelper(this);
        mCapHelper.setListener(success -> {
            if(!success) {
                Log.w(TAG, "Capture start failed");
                appStateReady();
            }
        });

        mPager = findViewById(R.id.pager);
        Utils.fixViewPager2Insets(mPager);
        setupTabs();

        /* Register for service status */
        CaptureService.observeStatus(this, serviceStatus -> {
            Log.d(TAG, "Service status: " + serviceStatus.name());

            if (serviceStatus == CaptureService.ServiceStatus.STARTED) {
                appStateRunning();
                mWasStarted = true;
            } else if(mWasStarted) { /* STARTED -> STOPPED */
                // The service may still be active (on premature native termination)
                if (CaptureService.isServiceActive())
                    CaptureService.stopService();

                mKeylogFile = MitmReceiver.getKeylogFilePath(MainActivity.this);
                if(!mKeylogFile.exists() || !CaptureService.isDecryptingTLS())
                    mKeylogFile = null;

                Log.d(TAG, "sslkeylog? " + (mKeylogFile != null));

                CaptureSettings settings = CaptureService.getCaptureSettings();

                // do not show "PCAP saved" dialog and keylog export if capture was started through API
                if((settings != null) && settings.api_capture) {
                    if(mKeylogFile != null) {
                        // save SSLKEYLOGFILE to Downloads directory
                        if (!settings.sslkeylog_name.isBlank()) {
                            Uri uri = Utils.getDownloadsUri(MainActivity.this, settings.sslkeylog_name);
                            if (uri != null) {
                                try (OutputStream out = getContentResolver().openOutputStream(uri, "rwt")) {
                                    Utils.copy(mKeylogFile, out);
                                    Utils.showToast(this, R.string.save_ok);
                                } catch (IOException e) {
                                    e.printStackTrace();
                                    Utils.showToastLong(this, R.string.export_failed);
                                }
                            } else
                                Log.e(TAG, "Cannot export keylog to " + settings.sslkeylog_name);
                        }

                        // if capture was started through API, we automatically delete the keylog here after optionally dumping it to provided file
                        //noinspection ResultOfMethodCallIgnored
                        mKeylogFile.delete();
                        mKeylogFile = null;
                    }

                    // reset the decryption list after API capture in case it was set
                    if(!settings.decryption_rules_json.isBlank())
                        PCAPdroid.getInstance().getDecryptionList().reload();
                } else {
                    if ((settings != null) && settings.yka_capture) {
                        boolean suppressPcapDialog =
                                YkaAutoCaptureStore.consumePcapDialogSuppression(this);
                        if(YkaAutoCaptureStore.isPending(this))
                            showPendingYkaAutoCaptureSuccess();
                        else if(settings.dump_mode == Prefs.DumpMode.PCAP_FILE
                                && !suppressPcapDialog)
                            showPcapActionDialog();

                        // will export the keylogfile after saving/sharing pcap
                    } else if (mKeylogFile != null)
                        startExportSslkeylogfile();
                }
                appStateReady();
                mWasStarted = false;
                mStartPressed = false;
            } else /* STOPPED -> STOPPED */
                appStateReady();
        });
    }

    private void resumePendingYkaUploads() {
        Context application = getApplicationContext();
        Thread recovery = new Thread(() -> {
            int resumed = YkaUploadService.retryAllPending(application);
            if(resumed > 0)
                Log.i(TAG, "Resumed " + resumed + " pending YKA diagnostic upload(s)");
        }, "YkaUploadRecovery");
        recovery.start();
    }

    @Override
    protected void onStart() {
        super.onStart();
        try {
            ContextCompat.registerReceiver(this, mYkaUploadReceiptReceiver,
                    new IntentFilter(YkaUploadService.ACTION_UPLOAD_RESULT_AVAILABLE),
                    ContextCompat.RECEIVER_NOT_EXPORTED);
            mYkaUploadReceiverRegistered = true;
        } catch(RuntimeException error) {
            Log.w(TAG, "Could not register upload receipt signal: " + error);
        }
    }

    @Override
    protected void onStop() {
        if(mYkaUploadReceiverRegistered) {
            try { unregisterReceiver(mYkaUploadReceiptReceiver); }
            catch(RuntimeException error) {
                Log.w(TAG, "Could not unregister upload receipt signal: " + error);
            }
            mYkaUploadReceiverRegistered = false;
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        YkaConfigUpdater.clearListener(mYkaUpdateListener);
        mYkaStatusExecutor.shutdownNow();

        if(!CaptureService.isServiceActive()) {
            boolean ignored = getTmpPcapPath().delete();
        }

        mCapHelper = null;
        if(mYkaAutoSuccessDialog != null) {
            cancelYkaClipboardHandoff();
            detachYkaClipboardFocusListener();
            mYkaAutoSuccessDialog.dismiss();
            mYkaAutoSuccessDialog = null;
        }
        if(mYkaUploadReceiptDialog != null) {
            mYkaUploadReceiptDialog.dismiss();
            mYkaUploadReceiptDialog = null;
        }
    }

    @Override
    protected void onPostCreate(Bundle savedInstanceState) {
        super.onPostCreate(savedInstanceState);
        setupNavigationDrawer();
    }

    @Override
    protected void onResume() {
        super.onResume();
        mYkaResultUiActive = true;

        if(mNavView != null) {
            Menu navMenu = mNavView.getMenu();
            MenuItem tlsDecryption = navMenu.findItem(R.id.tls_decryption);
            if(tlsDecryption != null)
                tlsDecryption.setVisible(false);
        }

        checkPaidDrawerEntries();
        showPendingYkaAutoCaptureSuccess();
        showPendingYkaUploadReceipt();
        YkaConfigUpdater.setListener(mYkaUpdateListener);
        // The listener is cleared while paused; catch up on a check that finished then.
        if(mYkaDictionaryStatus != null
                && YkaConfigUpdater.finishedChecks() != mYkaSeenUpdateChecks)
            refreshYkaDictionaryStatus();
        YkaConfigUpdater.scheduleIfDue(this);
    }

    @Override
    protected void onPause() {
        mYkaResultUiActive = false;
        mYkaResultRequest++;
        mYkaPendingRead = false;
        YkaConfigUpdater.clearListener(mYkaUpdateListener);
        super.onPause();
    }

    private void setupNavigationDrawer() {
        Toolbar toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);

        mDrawer = findViewById(R.id.drawer_layout);
        ActionBarDrawerToggle toggle = new ActionBarDrawerToggle(this, mDrawer, toolbar, R.string.open_nav_drawer, R.string.close_nav_drawer);
        mDrawer.addDrawerListener(toggle);
        toggle.syncState();

        ViewCompat.setOnApplyWindowInsetsListener(mDrawer, (v, windowInsets) -> {
            Insets insets = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars() |
                    WindowInsetsCompat.Type.displayCutout());

            // layout hamburger menu and drawer when in horizontal orientation
            ViewGroup.MarginLayoutParams mlp = (ViewGroup.MarginLayoutParams) v.getLayoutParams();
            mlp.leftMargin = insets.left;
            mlp.rightMargin = insets.right;

            // only pass down the vertical insets
            return windowInsets.inset(insets.left, 0, insets.right, 0);
        });

        mNavView = findViewById(R.id.nav_view);
        mNavView.setNavigationItemSelectedListener(this);
        View header = mNavView.getHeaderView(0);

        TextView appVer = header.findViewById(R.id.app_version);
        String verStr = Utils.getAppVersion(this);
        appVer.setText(verStr);
        appVer.setOnClickListener((ev) -> {
            // e.g. it can be "1.5.2" or "1.5.2-2f2d3c8"
            String ref = verStr;
            int sep = ref.indexOf('-');
            if(sep != -1)
                ref = ref.substring(sep + 1);

            String sourceUrl = verStr.startsWith("Ver")
                    ? GITHUB_PROJECT_URL
                    : GITHUB_PROJECT_URL + "/tree/" + ref;
            Intent browserIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(sourceUrl));
            Utils.startActivity(this, browserIntent);
        });

        mYkaDictionaryStatus = header.findViewById(R.id.yka_dictionary_status);
        refreshYkaDictionaryStatus();
    }

    private void refreshYkaDictionaryStatus() {
        TextView dictionaryStatus = mYkaDictionaryStatus;
        if(dictionaryStatus == null)
            return;
        mYkaSeenUpdateChecks = YkaConfigUpdater.finishedChecks();
        Context appContext = getApplicationContext();
        try {
            mYkaStatusExecutor.execute(() -> {
                // Also loads the diagnostics history (up to ~1.6 MB of JSON) here rather
                // than on the main thread when Start is tapped.
                YkaDiagnosticRepository.shared(appContext);
                String text = ykaDictionaryStatusText(appContext);
                runOnUiThread(() -> {
                    if(!isFinishing() && !isDestroyed()
                            && mYkaDictionaryStatus == dictionaryStatus)
                        dictionaryStatus.setText(text);
                });
            });
        } catch(java.util.concurrent.RejectedExecutionException ignoredAfterDestroy) {
            // The activity is gone; nothing to refresh.
        }
    }

    private static String ykaDictionaryStatusText(Context context) {
        try {
            YkaConfigDictionaryPairStore pairStore =
                    YkaConfigDictionaryPairStore.open(context);
            long dictionaryVersion = pairStore.snapshot().dictionary().dictionaryVersion();
            long updatedAt = pairStore.lastSuccessfulUpdateMillis();
            String updated = updatedAt > 0L
                    ? DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                    .format(updatedAt)
                    : context.getString(R.string.yka_dictionary_bundled);
            return context.getString(R.string.yka_dictionary_status,
                    dictionaryVersion, updated);
        } catch(RuntimeException error) {
            return context.getString(R.string.yka_dictionary_unavailable);
        }
    }

    private void showWhatsNew() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.whats_new)
                .setMessage(
                        "- New HTTP requests view\n" +
                        "- Export HTTP data in the HAR format\n" +
                        "- Add Portuguese (BR) translation\n" +
                        "- Support the zstd compression\n" +
                        "- Pretty-print JSON in HTTP data\n" +
                        "- Fix HTTP/2 and WebSocket handling\n"
                )
                .setNeutralButton(R.string.ok, (dialogInterface, i) -> {})
                .show();
    }

    // keep this in a separate function, used by play billing code
    private void checkPaidDrawerEntries() {
        if(mNavView == null)
            return;
        Menu navMenu = mNavView.getMenu();
        MenuItem malwareDetection = navMenu.findItem(R.id.malware_detection);
        if(malwareDetection != null)
            malwareDetection.setVisible(false);
        MenuItem firewall = navMenu.findItem(R.id.firewall);
        if(firewall != null)
            firewall.setVisible(false);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if(mDrawer.isDrawerOpen(GravityCompat.START))
            mDrawer.closeDrawer(GravityCompat.START, true);
        else {
            if(mPager.getCurrentItem() == POS_CONNECTIONS) {
                Fragment container = getFragmentAtPos(POS_CONNECTIONS);

                if((container != null) && (container instanceof DataViewContainerFragment)) {
                    if(((DataViewContainerFragment)container).onBackPressed())
                        return;
                }
            }

            super.onBackPressed();
        }
    }

    private void checkPermissions() {
        if(Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                // Needed to write PCAP files
                if (checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
                    try {
                        requestPermissionLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE);
                    } catch (ActivityNotFoundException e) {
                        Utils.showToastLong(this, R.string.no_intent_handler_found);
                    }
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if(checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                if(shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
                    AlertDialog dialog = new AlertDialog.Builder(this)
                            .setMessage(R.string.notifications_notice)
                            .setPositiveButton(R.string.ok, (d, whichButton) -> requestNotificationPermission())
                            .show();

                    dialog.setCanceledOnTouchOutside(false);
                } else
                    requestNotificationPermission();
            }
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.TIRAMISU)
    private void requestNotificationPermission() {
        try {
            requestPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
        } catch (ActivityNotFoundException e) {
            Utils.showToastLong(this, R.string.no_intent_handler_found);
        }
    }

    // On debug builds, if the user also has the non-debug app installed (peer app), unlock the
    // already-purchased features also on this beta app
    private void initPeerAppInfo() {
        if(!BuildConfig.APPLICATION_ID.equals("com.emanuelef.remote_capture.debug"))
            return;

        final String peerAppPackage = "com.emanuelef.remote_capture";

        AppDescriptor peer = AppsResolver.resolveInstalledApp(getPackageManager(), peerAppPackage, 0);
        if(peer == null) {
            Log.d(TAG, "Peer app not found");
            mIab.clearPeerSkus();
            return;
        }

        PackageInfo pInfo = peer.getPackageInfo();
        if((pInfo == null) || (PackageInfoCompat.getLongVersionCode(pInfo) < 56)) {
            Log.d(TAG, "Unsupported peer app version found");
            mIab.clearPeerSkus();
            return;
        }

        // Verify that the peer signature
        Utils.BuildType buildType = Utils.getVerifiedBuild(this, peerAppPackage);
        if((buildType != Utils.BuildType.FDROID) && (buildType != Utils.BuildType.PLAYSTORE) && (buildType != Utils.BuildType.GITHUB)) {
            Log.d(TAG, "Unsupported peer app build: " + buildType.name());
            mIab.clearPeerSkus();
            return;
        }

        Log.d(TAG, "Valid peer app found (" + pInfo.versionName + " - " + PackageInfoCompat.getLongVersionCode(pInfo) + ")");
        Intent intent = new Intent(Intent.ACTION_VIEW);
        intent.setClassName(peerAppPackage, "com.emanuelef.remote_capture.activities.CaptureCtrl");
        intent.putExtra("action", "get_peer_info");

        try {
            peerInfoLauncher.launch(intent);
        } catch (ActivityNotFoundException e) {
            Log.d(TAG, "Peer app launch failed");
            mIab.clearPeerSkus();
        }
    }

    private void peerInfoResult(final ActivityResult result) {
        if((result.getResultCode() == RESULT_OK) && (result.getData() != null)) {
            Intent data = result.getData();

            try {
                @SuppressWarnings("unchecked")
                HashSet<String> skus = Utils.getSerializableExtra(data, "skus", HashSet.class);

                if(skus != null) {
                    Log.d(TAG, "Found peer app info");

                    mIab.handlePeerSkus(skus);

                    // success
                    return;
                }
            } catch (ClassCastException ignored) {}
        }

        // fail
        Log.d(TAG, "Invalid peer app result");
        mIab.clearPeerSkus();
    }

    private static class MainStateAdapter extends FragmentStateAdapter {
        MainStateAdapter(final FragmentActivity fa) { super(fa); }

        @NonNull
        @Override
        public Fragment createFragment(int position) {
            Log.d(TAG, "createFragment");

            switch (position) {
                default: // Deliberate fall-through to status tab
                case POS_STATUS:
                    return new StatusFragment();
                case POS_CONNECTIONS:
                    return new DataViewContainerFragment();
            }
        }

        @Override
        public int getItemCount() {  return TOTAL_COUNT;  }

        public int getPageTitle(final int position) {
            switch (position) {
                default: // Deliberate fall-through to status tab
                case POS_STATUS:
                    return R.string.status;
                case POS_CONNECTIONS:
                    return R.string.connections_view;
            }
        }
    }

    private void setupTabs() {
        final MainStateAdapter stateAdapter = new MainStateAdapter(this);
        mPager.setAdapter(stateAdapter);

        new TabLayoutMediator(findViewById(R.id.tablayout), mPager, (tab, position) ->
                tab.setText(getString(stateAdapter.getPageTitle(position)))
        ).attach();

        View switchButton = findViewById(R.id.tab_switch_button);
        if (switchButton != null) {
            switchButton.setOnClickListener(v -> {
                if (mPager.getCurrentItem() != POS_CONNECTIONS) {
                    // Switch to Connections tab first, then toggle after fragment is created
                    mPager.setCurrentItem(POS_CONNECTIONS);
                    mPager.post(this::toggleDataView);
                } else {
                    toggleDataView();
                }
            });
        }
    }

    private void toggleDataView() {
        Fragment container = getFragmentAtPos(POS_CONNECTIONS);
        if (container instanceof DataViewContainerFragment) {
            ((DataViewContainerFragment) container).toggleView();
        }
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        // This is required to properly handle the DPAD down press on Android TV, to properly
        // focus the tab content
        if(keyCode == KeyEvent.KEYCODE_DPAD_DOWN) {
            View view = getCurrentFocus();

            Log.d(TAG, "onKeyDown focus " + view.getClass().getName());

            if(view instanceof TabLayout.TabView) {
                int pos = mPager.getCurrentItem();
                View focusOverride = null;

                Log.d(TAG, "TabLayout.TabView focus pos " + pos);

                if(pos == POS_STATUS)
                    focusOverride = findViewById(R.id.main_screen);
                else if(pos == POS_CONNECTIONS)
                    focusOverride = findViewById(R.id.connections_view);

                if(focusOverride != null) {
                    focusOverride.requestFocus();
                    return true;
                }
            }
        } else if(keyCode == KeyEvent.KEYCODE_DPAD_RIGHT) {
            // Clicking "right" from the connections view goes to the fab down item
            if(mPager.getCurrentItem() == POS_CONNECTIONS) {
                RecyclerView rview = findViewById(R.id.connections_view);

                if(rview.getFocusedChild() != null) {
                    Log.d(TAG, "onKeyDown (right) focus " + rview.getFocusedChild());

                    View fab = findViewById(R.id.fabDown);

                    if(fab != null) {
                        fab.requestFocus();
                        return true;
                    }
                }
            }
        }

        return super.onKeyDown(keyCode, event);
    }

    public boolean onNavigationItemSelected(@NonNull MenuItem item) {
        int id = item.getItemId();

        if(id == R.id.yka_analyze) {
            startActivity(new Intent(MainActivity.this, YkaAnalyzeActivity.class));
        } else if(id == R.id.yka_assets) {
            startActivity(new Intent(this, YkaAssetsActivity.class));
        } else if(id == R.id.yka_export) {
            openLatestYkaExport();
        } else if(id == R.id.yka_compression_guide) {
            startActivity(new Intent(MainActivity.this, YkaCompressionGuideActivity.class));
        } else if(id == R.id.item_apps) {
            if(CaptureService.getConnsRegister() != null) {
                Intent intent = new Intent(MainActivity.this, AppsActivity.class);
                startActivity(intent);
            } else
                Utils.showToast(this, R.string.start_capture_first);
        } else if(id == R.id.malware_detection) {
            Intent intent = new Intent(MainActivity.this, MalwareDetection.class);
            startActivity(intent);
        } else if(id == R.id.tls_decryption) {
            Intent intent = new Intent(MainActivity.this, EditListActivity.class);
            intent.putExtra(EditListActivity.LIST_TYPE_EXTRA, ListInfo.Type.DECRYPTION_LIST);
            startActivity(intent);
        } else if(id == R.id.firewall) {
            Intent intent = new Intent(MainActivity.this, FirewallActivity.class);
            startActivity(intent);
        } else if(id == R.id.open_log) {
            Intent intent = new Intent(MainActivity.this, LogviewActivity.class);
            startActivity(intent);
        } else if(id == R.id.yka_diagnostics) {
            startActivity(new Intent(MainActivity.this, YkaDiagnosticsActivity.class));
        } else if (id == R.id.action_stats) {
            if(mState == AppState.running) {
                Intent intent = new Intent(MainActivity.this, StatsActivity.class);
                startActivity(intent);
            } else
                Utils.showToast(this, R.string.start_capture_first);
        } else if (id == R.id.action_yka_sponsor) {
            Utils.startActivity(this, new Intent(Intent.ACTION_VIEW, Uri.parse(AFDIAN_SPONSOR_URL))
                    .addCategory(Intent.CATEGORY_BROWSABLE));
        } else if (id == R.id.action_about) {
            Intent intent = new Intent(MainActivity.this, AboutActivity.class);
            startActivity(intent);
        }

        return false;
    }

    public void setAppStateListener(AppStateListener listener) {
        mListener = listener;
    }

    private void notifyAppState() {
        if(mListener != null)
            mListener.appStateChanged(mState);
    }

    public void appStateReady() {
        mState = AppState.ready;
        notifyAppState();
        updateTabSwitchButton();

        if(mPcapLoadDialog != null)
            checkLoadedPcap();
    }

    public void appStateStarting() {
        mState = AppState.starting;
        notifyAppState();
    }

    public void appStateRunning() {
        mState = AppState.running;
        notifyAppState();
        updateTabSwitchButton();

        if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            checkVpnLockdownNotice();
        else if(mStartPressed) { // STOPPED -> STARTED
            if(CaptureService.isDecryptingTLS() && !CaptureService.isCapturingAsRoot())
                checkDecryptionRulesNotice();
        }

        if (mIab.isFirewallVisible()) {
            Blocklist blocklist = PCAPdroid.getInstance().getBlocklist();
            if (blocklist.hasCountryRules())
                blocklist.showNoticeIfGeoMissing(this);
        }
    }

    public void appStateStopping() {
        mState = AppState.stopping;
        notifyAppState();
    }

    private void updateTabSwitchButton() {
        View switchButton = findViewById(R.id.tab_switch_button);
        if (switchButton != null) {
            boolean httpLogAvailable = (CaptureService.getHttpLog() != null);
            switchButton.setVisibility(httpLogAvailable ? android.view.View.VISIBLE : android.view.View.GONE);
        }
    }

    private void checkDecryptionRulesNotice() {
        if(!mDecEmptyRulesNoticeShown && PCAPdroid.getInstance().getDecryptionList().isEmpty()) {
            new AlertDialog.Builder(this)
                    .setMessage(R.string.tls_decryption_no_rules_notice)
                    .setPositiveButton(R.string.yes, (d, whichButton) -> {
                        Intent intent = new Intent(MainActivity.this, EditListActivity.class);
                        intent.putExtra(EditListActivity.LIST_TYPE_EXTRA, ListInfo.Type.DECRYPTION_LIST);
                        startActivity(intent);
                    })
                    .setNegativeButton(R.string.no, (d, whichButton) -> {
                    })
                    .show();
            mDecEmptyRulesNoticeShown = true;
        }
    }

    private void dismissPcapLoadDialog() {
        if(mPcapLoadDialog != null) {
            mPcapLoadDialog.dismiss();
            mPcapLoadDialog = null;
        }

        mPcapExecutor = null;
        mPcapUri = null;
    }

    private void checkLoadedPcap() {
        dismissPcapLoadDialog();

        if(!CaptureService.hasError()) {
            // pcap file loaded successfully
            ConnectionsRegister reg = CaptureService.getConnsRegister();

            if((reg != null) && (reg.getConnCount() > 0)
                    && !CaptureService.hasSeenDumpExtensions()
                    && !mExtensionsNoticeShown
            ) {
                new AlertDialog.Builder(this)
                        .setMessage(getString(R.string.pcapdroid_trailer_notice,
                                getString(R.string.unknown_app), getString(R.string.dump_extensions)))
                        .setPositiveButton(R.string.ok, (d, whichButton) -> mExtensionsNoticeShown = true)
                        .show();
            } else
                Utils.showToastLong(this, R.string.pcap_load_success);

            mPager.setCurrentItem(POS_CONNECTIONS);
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    private void checkVpnLockdownNotice() {
        if(!Prefs.lockdownVpnNoticeShown(mPrefs) && Prefs.isFirewallEnabled(this, mPrefs) && !CaptureService.isLockdownVPN()) {
            AlertDialog dialog = new AlertDialog.Builder(this)
                    .setMessage(R.string.vpn_lockdown_notice)
                    .setPositiveButton(R.string.yes, (d, whichButton) -> Utils.startActivity(this, new Intent("android.net.vpn.SETTINGS")))
                    .setNegativeButton(R.string.no, (d, whichButton) -> {})
                    .show();
            dialog.setCanceledOnTouchOutside(false);

            Prefs.setLockdownVpnNoticeShown(mPrefs);
        }
    }

    /*private void rateApp() {
        try {
            // If playstore is installed
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + this.getPackageName())));
        } catch (android.content.ActivityNotFoundException e) {
            // If playstore is not available
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://play.google.com/store/apps/details?id=" + this.getPackageName())));
        }
    }*/

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        int id = item.getItemId();

        if(id == R.id.action_start) {
            mStartPressed = true;
            startCapture();
            return true;
        } else if(id == R.id.action_stop) {
            stopCapture();
            return true;
        } else if(id == R.id.open_pcap) {
            selectOpenPcapFile(false);
            return true;
        } else if(id == R.id.decrypt_pcap) {
            selectOpenPcapFile(true);
            return true;
        } else if (id == R.id.action_settings) {
            Intent intent = new Intent(MainActivity.this, SettingsActivity.class);
            startActivity(intent);
            return true;
        }

        return super.onOptionsItemSelected(item);
    }

    private void initAppState() {
        boolean is_active = CaptureService.isServiceActive();

        if (!is_active) {
            appStateReady();

            // PCAPdroid could have been closed unexpectedly (e.g. due to low memory), try to export
            // the keylog file if exists
            mKeylogFile = MitmReceiver.getKeylogFilePath(MainActivity.this);
            if(mKeylogFile.exists())
                startExportSslkeylogfile();
        } else
            appStateRunning();
    }

    private void doStartCaptureService(String input_pcap_path) {
        doStartCaptureService(input_pcap_path, 0L,
                "", 0, "", 0, 0);
    }

    private void doStartCaptureService(String input_pcap_path,
                                       long ykaUploadConsentAcceptedAt,
                                       String consentedPrimaryHost,
                                       int consentedPrimaryPort,
                                       String consentedFallbackHost,
                                       int consentedFallbackPort,
                                       int uploadDisclosureVersion) {
        if (mCapHelper == null) {
            Log.e(TAG, "Activity destroyed, capture cannot start");
            return;
        }

        appStateStarting();

        // Clear loaded basename if this is a new capture (not from loaded file)
        if (input_pcap_path == null)
            PCAPdroid.getInstance().setLoadedPcapBasename(null);

        PCAPdroid.getInstance().setIsDecryptingPcap(mDecryptPcap);
        mDecryptPcap = false;

        CaptureSettings settings = new CaptureSettings(this, mPrefs);
        settings.input_pcap_path = input_pcap_path;

        if(input_pcap_path == null) {
            settings.yka_capture = true;
            if(settings.dump_mode != Prefs.DumpMode.NONE
                    && settings.dump_mode != Prefs.DumpMode.PCAP_FILE
                    && settings.dump_mode != Prefs.DumpMode.TCP_EXPORTER)
                settings.dump_mode = Prefs.DumpMode.NONE;
            settings.full_payload = false;
            settings.pcapng_format = true;
            settings.dump_extensions = true;
            settings.socks5_enabled = false;
            settings.socks5_username = "";
            settings.socks5_password = "";
            settings.tls_decryption = false;
            settings.root_capture = false;
            settings.block_quic_mode = Prefs.BlockQuicMode.NEVER;
            settings.auto_block_private_dns = false;
            settings.ip_mode = Prefs.IpMode.BOTH;
            settings.capture_interface = "@inet";
            settings.mitmproxy_opts = "";
            settings.decryption_rules_json = "";
            settings.snaplen = 0;
            settings.max_pkts_per_flow = 0;
            settings.max_dump_size =
                    YkaAutoCaptureController.MAX_SESSION_CAPTURE_BYTES;
            settings.pcap_dump_tcp_port = 0;
            if(settings.dump_mode == Prefs.DumpMode.TCP_EXPORTER) {
                // Bind capture to the exact endpoint shown in this consent dialog.
                // Do not re-read mutable generic exporter preferences here.
                settings.collector_address = consentedPrimaryHost;
                settings.collector_port = consentedPrimaryPort;
            }
            YkaUploadConsent.bind(settings, ykaUploadConsentAcceptedAt,
                    consentedPrimaryHost, consentedPrimaryPort,
                    consentedFallbackHost, consentedFallbackPort,
                    uploadDisclosureVersion);
            if(settings.dump_mode == Prefs.DumpMode.PCAP_FILE)
                settings.pcap_name = "YKAPhone-" + System.currentTimeMillis() + ".pcapng";
        }

        // to properly show decrypted PCAP files, full payload must be enabled
        if (PCAPdroid.getInstance().isDecryptingPcap())
            settings.full_payload = true;

        if(input_pcap_path == null) {
            mYkaResultRequest++;
            mYkaPendingRead = false;
            YkaAutoCaptureStore.clearSessionFlags(this);
        }
        if(input_pcap_path == null)
            settings.yka_diagnostic_session_id = YkaDiagnosticManager.start(this, settings);
        if(input_pcap_path == null && !YkaConfigDictionaryPairStore.hasLatest(this, settings.app_filter)) {
            // CaptureService needs a verified config pair in onStartCommand (main thread).
            // If this process has not verified one yet, verify it on the worker while the
            // UI shows "starting", instead of freezing the UI for seconds in the service.
            Context appContext = getApplicationContext();
            CaptureHelper helper = mCapHelper;
            try {
                mYkaStatusExecutor.execute(() -> {
                    try {
                        YkaConfigDictionaryPairStore.open(appContext, settings.app_filter).latestOrSnapshot();
                    } catch(RuntimeException ignored) {
                        // CaptureService reports the failure when it retries.
                    }
                    runOnUiThread(() -> {
                        if(!isFinishing() && !isDestroyed() && helper != null
                                && mCapHelper == helper)
                            helper.startCapture(settings);
                    });
                });
                return;
            } catch(java.util.concurrent.RejectedExecutionException ignoredAfterDestroy) {
                // Fall through and start directly.
            }
        }
        mCapHelper.startCapture(settings);
    }

    private void openLatestYkaExport() {
        readYkaResult(false);
    }

    private void showPendingYkaAutoCaptureSuccess() {
        if(!mYkaResultUiActive || mYkaPendingRead || !YkaAutoCaptureStore.isPending(this)
                || (mYkaAutoSuccessDialog != null
                && mYkaAutoSuccessDialog.isShowing()))
            return;
        readYkaResult(true);
    }

    private void readYkaResult(boolean pendingDialog) {
        long request = ++mYkaResultRequest;
        mYkaPendingRead = pendingDialog;
        long completedAt = YkaAutoCaptureStore.completedAt(this);
        mYkaStatusExecutor.execute(() -> {
            YkaAutoCaptureStore.VerifiedArtifacts result = null;
            try {
                result = YkaAutoCaptureStore.readVerifiedArtifacts(this);
            } catch(IOException error) {
                Log.d(TAG, "Automatic capture result unavailable: " + error);
            }
            final YkaAutoCaptureStore.VerifiedArtifacts verified = result;
            runOnUiThread(() -> {
                if(request != mYkaResultRequest || !mYkaResultUiActive || isFinishing() || isDestroyed())
                    return;
                mYkaPendingRead = false;
                if(completedAt != YkaAutoCaptureStore.completedAt(this)) {
                    if(pendingDialog) showPendingYkaAutoCaptureSuccess();
                    else openLatestYkaExport();
                    return;
                }
                if(!pendingDialog) {
                    if(verified == null)
                        startActivity(new Intent(this, YkaExportActivity.class));
                    else
                        openYkaExport(verified, null);
                } else if(YkaAutoCaptureStore.isPending(this)) {
                    // The prompt names the result it was recorded for. A different
                    // result on disk means that one was lost; never show it as new.
                    if(YkaAutoCaptureStore.isPendingFor(this, verified))
                        showVerifiedYkaAutoCapture(verified, completedAt);
                    else {
                        YkaAutoCaptureStore.clearSessionFlags(this);
                        Utils.showToastLong(this, R.string.yka_auto_capture_failure_message);
                        showPendingYkaUploadReceipt();
                    }
                }
            });
        });
    }

    private void openYkaExport(YkaAutoCaptureStore.VerifiedArtifacts result,
                               @Nullable Runnable afterLaunch) {
        mYkaStatusExecutor.execute(() -> {
            try {
                Intent intent = YkaExportActivity.createIntent(this, result.canonicalJson,
                        getString(R.string.yka_auto_capture_source), result.warnings,
                        result.accountId, result.configId, result.configVersion,
                        result.configPayloadSha256, result.dictionaryId, result.dictionaryVersion,
                        result.dictionaryPayloadSha256, result.c2Base64);
                intent.putExtra(YkaExportActivity.EXTRA_AUTOMATIC_REPORT_SHA256, result.reportSha256);
                runOnUiThread(() -> {
                    if(isFinishing() || isDestroyed() || !mYkaResultUiActive) return;
                    startActivity(intent);
                    if(afterLaunch != null) afterLaunch.run();
                });
            } catch(RuntimeException error) {
                Log.w(TAG, "Could not open verified YKA export: " + error);
                runOnUiThread(() -> {
                    if(!isFinishing() && !isDestroyed())
                        Utils.showToastLong(this, R.string.error);
                });
            }
        });
    }

    private void acknowledgeYkaResult(long completedAt) {
        if(completedAt == YkaAutoCaptureStore.completedAt(this))
            YkaAutoCaptureStore.acknowledge(this);
    }

    private void showVerifiedYkaAutoCapture(YkaAutoCaptureStore.VerifiedArtifacts verified,
                                            long completedAt) {
        mYkaAutoClipboardConfirmed = false;
        mYkaAutoClipboardCopyRequested = false;
        String message = buildYkaAutoCaptureSuccessMessage(verified, false);
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_auto_capture_success_title)
                .setMessage(message)
                .setNegativeButton(R.string.ok, (dialog, whichButton) -> {
                    if(shouldAcknowledgeYkaDialogOnCancel(
                            mYkaAutoClipboardConfirmed))
                        acknowledgeYkaResult(completedAt);
                    else
                        Log.w(TAG, "Keeping automatic capture pending after "
                                + "an unconfirmed clipboard dialog was closed");
                })
                .setNeutralButton(R.string.yka_auto_capture_copy_code, null)
                .setOnCancelListener(dialog -> {
                    if(shouldAcknowledgeYkaDialogOnCancel(
                            mYkaAutoClipboardConfirmed))
                        acknowledgeYkaResult(completedAt);
                    else
                        Log.w(TAG, "Keeping automatic capture pending after "
                                + "an unconfirmed clipboard dialog was cancelled");
                });
        builder.setPositiveButton(R.string.yka_auto_capture_view_code, (dialog, whichButton) ->
                openYkaExport(verified, () -> acknowledgeYkaResult(completedAt)));
        mYkaAutoSuccessDialog = builder.create();
        mYkaAutoSuccessDialog.setOnDismissListener(dialog -> {
            cancelYkaClipboardHandoff();
            mYkaAutoClipboardCopyRequested = false;
            detachYkaClipboardFocusListener();
            mYkaAutoSuccessDialog = null;
            if(mYkaResultUiActive && completedAt != YkaAutoCaptureStore.completedAt(this))
                showPendingYkaAutoCaptureSuccess();
            else if(mYkaResultUiActive)
                showPendingYkaUploadReceipt();
        });
        mYkaAutoSuccessDialog.show();
        mYkaAutoSuccessDialog.getButton(AlertDialog.BUTTON_NEUTRAL)
                .setOnClickListener(view ->
                        copyYkaImportCodeFromDialog(verified, true));
        AlertDialog dialog = mYkaAutoSuccessDialog;
        attachYkaClipboardFocusListener(dialog,
                () -> dialog == mYkaAutoSuccessDialog && !mYkaAutoClipboardConfirmed
                        && YkaClipboard.fitsInline(verified.canonicalJson),
                () -> copyYkaImportCodeFromDialog(verified, mYkaAutoClipboardCopyRequested));
    }

    private void showPendingYkaUploadReceipt() {
        if(isFinishing() || isDestroyed() || mYkaPendingRead
                || (mYkaAutoSuccessDialog != null
                && mYkaAutoSuccessDialog.isShowing())
                || (mYkaUploadReceiptDialog != null
                && mYkaUploadReceiptDialog.isShowing())) return;

        final YkaUploadReceiptStore.Receipt receipt;
        try {
            receipt = YkaUploadReceiptStore.readPending(this);
        } catch(IOException error) {
            Log.e(TAG, "Could not read completed upload receipt: " + error);
            return;
        }
        if(receipt == null) return;

        StringBuilder message = new StringBuilder()
                .append(getString(R.string.yka_upload_receipt_status))
                .append("\n")
                .append(getString(R.string.yka_upload_receipt_name,
                        receipt.caseCode));
        if(receipt.archiveSizeBytes >= 0L)
            message.append("\n").append(getString(
                    R.string.yka_upload_receipt_size,
                    Formatter.formatFileSize(this, receipt.archiveSizeBytes)));
        if(receipt.completedAtEpochMillis > 0L)
            message.append("\n").append(getString(
                    R.string.yka_upload_receipt_time,
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM,
                            DateFormat.MEDIUM).format(
                            new Date(receipt.completedAtEpochMillis))));
        if(receipt.remainingDailyUploads >= 0L)
            message.append("\n").append(getString(
                    R.string.yka_upload_receipt_remaining,
                    receipt.remainingDailyUploads));
        message.append("\n").append(getString(
                R.string.yka_upload_receipt_sha256,
                receipt.archiveSha256));
        message.append("\n\n").append(getString(
                R.string.yka_upload_receipt_hint));

        mYkaUploadReceiptDialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_upload_receipt_title)
                .setMessage(message.toString())
                .setPositiveButton(R.string.ok, (dialog, which) ->
                        acknowledgeYkaUploadReceipt(receipt))
                .setNeutralButton(R.string.yka_upload_copy_case_code, null)
                .setOnCancelListener(dialog ->
                        acknowledgeYkaUploadReceipt(receipt))
                .create();
        mYkaUploadReceiptDialog.setCanceledOnTouchOutside(false);
        mYkaUploadReceiptDialog.setOnDismissListener(dialog -> {
            cancelYkaClipboardHandoff();
            mYkaUploadClipboardCopyRequested = false;
            detachYkaClipboardFocusListener();
            mYkaUploadReceiptDialog = null;
        });
        mYkaUploadReceiptDialog.show();
        AlertDialog dialog = mYkaUploadReceiptDialog;
        attachYkaClipboardFocusListener(dialog,
                () -> dialog == mYkaUploadReceiptDialog && mYkaUploadClipboardCopyRequested,
                () -> copyYkaUploadCaseCode(receipt));
        mYkaUploadReceiptDialog.getButton(AlertDialog.BUTTON_NEUTRAL)
                .setOnClickListener(view ->
                        copyYkaUploadCaseCode(receipt));
    }

    private void acknowledgeYkaUploadReceipt(
            YkaUploadReceiptStore.Receipt receipt) {
        try { YkaUploadReceiptStore.acknowledge(this, receipt); }
        catch(IOException error) {
            Log.e(TAG, "Could not acknowledge completed upload receipt: " + error);
        }
    }

    private void copyYkaUploadCaseCode(
            YkaUploadReceiptStore.Receipt receipt) {
        AlertDialog dialog = mYkaUploadReceiptDialog;
        if(dialog == null || !dialog.isShowing() || dialog.getWindow() == null)
            return;
        View decor = dialog.getWindow().getDecorView();
        mYkaUploadClipboardCopyRequested = true;
        if(!shouldAttemptYkaUploadCaseCodeCopy(true, dialog.isShowing(),
                decor.hasWindowFocus()) || mYkaClipboardHandoffInProgress)
            return;
        if(YkaClipboard.isCodeCurrent(this, receipt.caseCode)) {
            showYkaUploadCaseCodeClipboardSuccess();
            return;
        }
        cancelYkaClipboardHandoff();
        int generation = mYkaClipboardHandoffGeneration;
        mYkaClipboardHandoffInProgress = true;
        attemptYkaUploadCaseCode(receipt, decor, generation, 0);
    }

    private void attemptYkaUploadCaseCode(
            YkaUploadReceiptStore.Receipt receipt,
            View decor,
            int generation,
            int attemptIndex) {
        if(!isYkaUploadCaseClipboardEligible(decor, generation))
            return;
        if(!YkaClipboard.writeCode(this, "YKAPhone upload case",
                receipt.caseCode)) {
            scheduleYkaUploadCaseCodeRetry(receipt, decor, generation,
                    attemptIndex);
            return;
        }
        decor.postDelayed(() -> {
            if(!isYkaUploadCaseClipboardEligible(decor, generation))
                return;
            if(YkaClipboard.isCodeCurrent(this, receipt.caseCode)) {
                showYkaUploadCaseCodeClipboardSuccess();
                return;
            }
            scheduleYkaUploadCaseCodeRetry(receipt, decor, generation,
                    attemptIndex);
        }, YKA_CLIPBOARD_VERIFY_DELAY_MS);
    }

    private void scheduleYkaUploadCaseCodeRetry(
            YkaUploadReceiptStore.Receipt receipt,
            View decor,
            int generation,
            int failedAttemptIndex) {
        long delay = ykaClipboardRetryDelayMillis(failedAttemptIndex);
        if(delay < 0L) {
            if(generation == mYkaClipboardHandoffGeneration)
                mYkaClipboardHandoffInProgress = false;
            mYkaUploadClipboardCopyRequested = false;
            Utils.showToastLong(this,
                    R.string.yka_upload_receipt_copy_failure);
            return;
        }
        decor.postDelayed(() -> attemptYkaUploadCaseCode(receipt, decor,
                generation, failedAttemptIndex + 1), delay);
    }

    private boolean isYkaUploadCaseClipboardEligible(View decor,
                                                       int generation) {
        AlertDialog dialog = mYkaUploadReceiptDialog;
        boolean eligible = generation == mYkaClipboardHandoffGeneration
                && mYkaClipboardHandoffInProgress
                && dialog != null
                && dialog.isShowing()
                && dialog.getWindow() != null
                && dialog.getWindow().getDecorView() == decor
                && decor.hasWindowFocus();
        if(!eligible && generation == mYkaClipboardHandoffGeneration)
            mYkaClipboardHandoffInProgress = false;
        return eligible;
    }

    private void showYkaUploadCaseCodeClipboardSuccess() {
        cancelYkaClipboardHandoff();
        mYkaUploadClipboardCopyRequested = false;
        if(shouldShowYkaClipboardSuccessToast(true,
                Build.VERSION.SDK_INT))
            Utils.showToast(this, R.string.copied);
    }

    private void copyYkaImportCodeFromDialog(
            YkaAutoCaptureStore.VerifiedArtifacts verified,
            boolean showFailure) {
        AlertDialog dialog = mYkaAutoSuccessDialog;
        if(dialog == null || !dialog.isShowing() || dialog.getWindow() == null)
            return;
        if(!YkaClipboard.fitsInline(verified.canonicalJson)) {
            if(showFailure)
                Utils.showToastLong(this, R.string.yka_copy_too_large);
            return;
        }
        if(showFailure) mYkaAutoClipboardCopyRequested = true;
        View decor = dialog.getWindow().getDecorView();
        if(showFailure && mYkaAutoClipboardConfirmed) {
            // Explicit tap after confirmation: the user may have copied something else
            // since. Re-check instead of silently ignoring the button.
            if(YkaClipboard.isImportCodeCurrent(this, verified.canonicalJson)) {
                showYkaClipboardSuccess(verified, true);
                return;
            }
            mYkaAutoClipboardConfirmed = false;
        }
        if(!shouldAttemptYkaClipboardCopy(true,
                mYkaAutoClipboardConfirmed, decor.hasWindowFocus()))
            return;
        if(mYkaClipboardHandoffInProgress && !showFailure)
            return;
        if(YkaClipboard.isImportCodeCurrent(this, verified.canonicalJson)) {
            showYkaClipboardSuccess(verified, showFailure);
            return;
        }

        cancelYkaClipboardHandoff();
        int generation = mYkaClipboardHandoffGeneration;
        mYkaClipboardHandoffInProgress = true;
        attemptYkaClipboardHandoff(verified, showFailure, decor,
                generation, 0);
    }

    private void attemptYkaClipboardHandoff(
            YkaAutoCaptureStore.VerifiedArtifacts verified,
            boolean showFailure,
            View decor,
            int generation,
            int attemptIndex) {
        if(!isYkaClipboardHandoffEligible(decor, generation))
            return;
        if(!YkaClipboard.writeImportCode(this, verified.canonicalJson)) {
            scheduleYkaClipboardRetry(verified, showFailure, decor,
                    generation, attemptIndex);
            return;
        }
        decor.postDelayed(() -> {
            if(!isYkaClipboardHandoffEligible(decor, generation))
                return;
            if(YkaClipboard.isImportCodeCurrent(this, verified.canonicalJson)) {
                showYkaClipboardSuccess(verified, showFailure);
                return;
            }
            scheduleYkaClipboardRetry(verified, showFailure, decor,
                    generation, attemptIndex);
        }, YKA_CLIPBOARD_VERIFY_DELAY_MS);
    }

    private void scheduleYkaClipboardRetry(
            YkaAutoCaptureStore.VerifiedArtifacts verified,
            boolean showFailure,
            View decor,
            int generation,
            int failedAttemptIndex) {
        long delay = ykaClipboardRetryDelayMillis(failedAttemptIndex);
        if(delay < 0L) {
            if(generation == mYkaClipboardHandoffGeneration)
                mYkaClipboardHandoffInProgress = false;
            Log.w(TAG, "Clipboard handoff could not be verified after "
                    + ykaClipboardMaxAttempts() + " foreground attempts");
            mYkaAutoClipboardCopyRequested = false;
            if(showFailure)
                Utils.showToastLong(this,
                        R.string.yka_auto_capture_copy_failure);
            return;
        }
        decor.postDelayed(() -> attemptYkaClipboardHandoff(
                verified, showFailure, decor, generation,
                failedAttemptIndex + 1), delay);
    }

    private boolean isYkaClipboardHandoffEligible(View decor,
                                                   int generation) {
        AlertDialog dialog = mYkaAutoSuccessDialog;
        boolean eligible = generation == mYkaClipboardHandoffGeneration
                && mYkaClipboardHandoffInProgress
                && dialog != null
                && dialog.isShowing()
                && dialog.getWindow() != null
                && dialog.getWindow().getDecorView() == decor
                && shouldAttemptYkaClipboardCopy(true,
                mYkaAutoClipboardConfirmed, decor.hasWindowFocus());
        if(!eligible && generation == mYkaClipboardHandoffGeneration)
            mYkaClipboardHandoffInProgress = false;
        return eligible;
    }

    private void cancelYkaClipboardHandoff() {
        mYkaClipboardHandoffGeneration++;
        mYkaClipboardHandoffInProgress = false;
    }

    private void attachYkaClipboardFocusListener(
            AlertDialog dialog, java.util.function.BooleanSupplier shouldResume,
            Runnable resume) {
        detachYkaClipboardFocusListener();
        if(dialog.getWindow() == null) {
            Log.w(TAG, "YKA clipboard dialog window is unavailable");
            return;
        }
        View decor = dialog.getWindow().getDecorView();
        Runnable whenFocused = () -> {
            if(dialog.isShowing() && decor.hasWindowFocus()
                    && !mYkaClipboardHandoffInProgress && shouldResume.getAsBoolean())
                resume.run();
        };
        ViewTreeObserver.OnWindowFocusChangeListener listener = hasFocus -> {
            if(hasFocus) decor.post(whenFocused);
            else if(dialog.isShowing() && shouldResume.getAsBoolean()
                    && mYkaClipboardHandoffInProgress)
                cancelYkaClipboardHandoff();
        };
        mYkaClipboardFocusView = decor;
        mYkaClipboardFocusListener = listener;
        decor.getViewTreeObserver().addOnWindowFocusChangeListener(listener);
        decor.post(whenFocused);
    }

    private void detachYkaClipboardFocusListener() {
        View view = mYkaClipboardFocusView;
        ViewTreeObserver.OnWindowFocusChangeListener listener =
                mYkaClipboardFocusListener;
        mYkaClipboardFocusView = null;
        mYkaClipboardFocusListener = null;
        if(view == null || listener == null)
            return;
        ViewTreeObserver observer = view.getViewTreeObserver();
        if(observer.isAlive())
            observer.removeOnWindowFocusChangeListener(listener);
    }

    private void showYkaClipboardSuccess(
            YkaAutoCaptureStore.VerifiedArtifacts verified,
            boolean showToast) {
        AlertDialog dialog = mYkaAutoSuccessDialog;
        if(dialog == null || !dialog.isShowing())
            return;
        mYkaAutoClipboardConfirmed = true;
        mYkaAutoClipboardCopyRequested = false;
        cancelYkaClipboardHandoff();
        dialog.setMessage(buildYkaAutoCaptureSuccessMessage(verified, true));
        if(shouldShowYkaClipboardSuccessToast(showToast,
                Build.VERSION.SDK_INT))
            Utils.showToast(this, R.string.yka_auto_capture_copy_success);
    }

    static boolean shouldAcknowledgeYkaDialogOnCancel(
            boolean clipboardConfirmed) {
        return clipboardConfirmed;
    }

    static boolean shouldAttemptYkaClipboardCopy(boolean dialogShowing,
                                                  boolean clipboardConfirmed,
                                                  boolean hasWindowFocus) {
        return dialogShowing && !clipboardConfirmed && hasWindowFocus;
    }

    static boolean shouldAttemptYkaUploadCaseCodeCopy(boolean requested,
                                                       boolean dialogShowing,
                                                       boolean hasWindowFocus) {
        return requested && dialogShowing && hasWindowFocus;
    }

    static long ykaClipboardRetryDelayMillis(int failedAttemptIndex) {
        if(failedAttemptIndex < 0
                || failedAttemptIndex >= YKA_CLIPBOARD_RETRY_DELAYS_MS.length)
            return -1L;
        return YKA_CLIPBOARD_RETRY_DELAYS_MS[failedAttemptIndex];
    }

    static int ykaClipboardMaxAttempts() {
        return YKA_CLIPBOARD_RETRY_DELAYS_MS.length + 1;
    }

    static long ykaClipboardVerifyDelayMillis() {
        return YKA_CLIPBOARD_VERIFY_DELAY_MS;
    }

    static boolean shouldShowYkaClipboardSuccessToast(boolean requested,
                                                       int sdkInt) {
        return requested && sdkInt <= Build.VERSION_CODES.S_V2;
    }

    private String buildYkaAutoCaptureSuccessMessage(
            YkaAutoCaptureStore.VerifiedArtifacts verified,
            boolean clipboardConfirmed) {
        String message = getString(clipboardConfirmed
                ? R.string.yka_auto_capture_success_copied_message
                : R.string.yka_auto_capture_success_copy_retry_message);
        if(!verified.warnings.isEmpty())
            message += "\n\n" + getString(R.string.yka_auto_capture_warning_block,
                    String.join("\n", verified.warnings));
        if(!verified.canonicalSha256.isEmpty()) {
            if(verified.accountId.isEmpty())
                message += "\n\n" + getString(
                        R.string.yka_auto_capture_consistency_unbound,
                        verified.canonicalSha256);
            else
                message += "\n\n" + getString(R.string.yka_auto_capture_consistency,
                        verified.accountId, verified.canonicalSha256);
        }
        return message;
    }

    public void startCapture() {
        if(Prefs.getAppFilter(mPrefs).isEmpty())
            YkaTargetApps.autoSelectKnownTargetIfUnset(this, mPrefs);

        Set<String> targetApps = Prefs.getAppFilter(mPrefs);
        if(targetApps.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.yka_target_required_title)
                    .setMessage(R.string.yka_target_required_message)
                    .setPositiveButton(R.string.select, (dialog, whichButton) ->
                            startActivity(new Intent(this, AppFilterActivity.class)
                                    .putExtra(AppFilterActivity.EXTRA_YKA_SINGLE_TARGET, true)))
                    .setNegativeButton(R.string.cancel_action, null)
                    .show();
            mStartPressed = false;
            return;
        }

        String targetSource = Prefs.getYkaTargetSource(mPrefs);
        String targetConfirmationError = YkaTargetApps.validateCustomTargetConfirmation(
                targetSource, Prefs.getYkaCustomTargetConfirmed(mPrefs), targetApps);
        if(targetConfirmationError != null) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.yka_target_required_title)
                    .setMessage(getString(R.string.yka_target_invalid_message,
                            targetConfirmationError))
                    .setPositiveButton(R.string.select, (dialog, whichButton) ->
                            startActivity(new Intent(this, AppFilterActivity.class)
                                    .putExtra(AppFilterActivity.EXTRA_YKA_SINGLE_TARGET, true)))
                    .setNegativeButton(R.string.cancel_action, null)
                    .show();
            mStartPressed = false;
            return;
        }

        String targetError = YkaTargetApps.validateInstalledTargets(this, targetApps,
                Prefs.YKA_TARGET_SOURCE_CUSTOM.equals(targetSource));
        if(targetError != null) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.yka_target_required_title)
                    .setMessage(getString(R.string.yka_target_invalid_message, targetError))
                    .setPositiveButton(R.string.select, (dialog, whichButton) ->
                            startActivity(new Intent(this, AppFilterActivity.class)
                                    .putExtra(AppFilterActivity.EXTRA_YKA_SINGLE_TARGET, true)))
                    .setNegativeButton(R.string.cancel_action, null)
                    .show();
            mStartPressed = false;
            return;
        }

        String compatibilityWarning = YkaTargetApps.inspectCompatibility(this, targetApps);
        if(compatibilityWarning != null) {
            Log.w(TAG, "Continuing with target compatibility warning: "
                    + compatibilityWarning);
        }

        if(Utils.getRunningVpn(this) != null) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.active_vpn_detected)
                    .setMessage(R.string.disconnect_vpn_confirm)
                    .setPositiveButton(R.string.ok, (dialog, whichButton) ->
                            showYkaVpnDisclosureOrStart())
                    .setNegativeButton(R.string.cancel_action,
                            (dialog, whichButton) -> mStartPressed = false)
                    .show();
        } else
            showYkaVpnDisclosureOrStart();
    }

    private void showYkaVpnDisclosureOrStart() {
        if(mPrefs.getInt(PREF_YKA_VPN_DISCLOSURE_VERSION, 0)
                >= YKA_VPN_DISCLOSURE_VERSION) {
            showYkaUploadDisclosureOrStart();
            return;
        }

        View content = getLayoutInflater().inflate(R.layout.yka_vpn_disclosure, null);
        CheckBox consent = content.findViewById(R.id.yka_vpn_disclosure_consent);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_vpn_disclosure_title)
                .setView(content)
                .setPositiveButton(R.string.yka_vpn_disclosure_accept, null)
                .setNegativeButton(R.string.cancel_action,
                        (ignored, whichButton) -> mStartPressed = false)
                .setOnCancelListener(ignored -> mStartPressed = false)
                .create();
        dialog.setOnShowListener(ignored -> {
            View accept = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            accept.setEnabled(false);
            consent.setOnCheckedChangeListener((button, checked) ->
                    accept.setEnabled(checked));
            accept.setOnClickListener(button -> {
                if(!consent.isChecked())
                    return;
                mPrefs.edit()
                        .putInt(PREF_YKA_VPN_DISCLOSURE_VERSION,
                                YKA_VPN_DISCLOSURE_VERSION)
                        .putLong(PREF_YKA_VPN_DISCLOSURE_ACCEPTED_AT,
                                System.currentTimeMillis())
                        .apply();
                dialog.dismiss();
                showYkaUploadDisclosureOrStart();
            });
        });
        dialog.show();
    }

    private void showYkaUploadDisclosureOrStart() {
        if(Prefs.getDumpMode(mPrefs) != Prefs.DumpMode.TCP_EXPORTER) {
            doStartCaptureService(null);
            return;
        }

        String collectorHost;
        int collectorPort;
        String route;
        try {
            Prefs.YkaRemoteCollectorSettings collector =
                    Prefs.migrateYkaRemoteCollector(mPrefs);
            collectorHost = collector.hostname;
            collectorPort = collector.port;
            route = collector.route;
            new YkaCollectorEndpoint(collectorHost, collectorPort, false);
        } catch(RuntimeException invalidCollector) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.yka_upload_invalid_collector_title)
                    .setMessage(R.string.yka_upload_invalid_collector_message)
                    .setPositiveButton(R.string.title_activity_settings, (dialog, whichButton) ->
                            startActivity(new Intent(this, SettingsActivity.class)))
                    .setNegativeButton(R.string.cancel_action, null)
                    .setOnDismissListener(dialog -> mStartPressed = false)
                    .show();
            return;
        }

        View content = getLayoutInflater().inflate(R.layout.yka_upload_disclosure, null);
        CheckBox consent = content.findViewById(R.id.yka_upload_disclosure_consent);
        String fallbackHost = YkaUploadConsent.fallbackHostForRoute(route,
                collectorHost, collectorPort);
        int fallbackPort = fallbackHost.isEmpty() ? 0 : collectorPort;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.yka_upload_disclosure_title)
                .setView(content)
                .setPositiveButton(R.string.yka_upload_disclosure_accept, null)
                .setNegativeButton(R.string.cancel_action,
                        (ignored, whichButton) -> mStartPressed = false)
                .setOnCancelListener(ignored -> mStartPressed = false)
                .create();
        dialog.setOnShowListener(ignored -> {
            View accept = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            accept.setEnabled(false);
            consent.setOnCheckedChangeListener((button, checked) ->
                    accept.setEnabled(checked));
            accept.setOnClickListener(button -> {
                if(!consent.isChecked())
                    return;
                long acceptedAt = System.currentTimeMillis();
                accept.setEnabled(false);
                dialog.dismiss();
                doStartCaptureService(null, acceptedAt,
                        collectorHost, collectorPort,
                        fallbackHost, fallbackPort,
                        YkaUploadConsent.DISCLOSURE_VERSION);
            });
        });
        dialog.show();
    }

    public void stopCapture() {
        appStateStopping();
        CaptureService.stopService();
    }

    public void showPcapActionDialog() {
        Log.d(TAG, "showPcapActionDialog called");

        if(CaptureService.isUserDefinedPcapUri())
            return;

        Uri pcapUri = CaptureService.getPcapUri();
        if(pcapUri == null)
            return;

        CaptureStats stats = CaptureService.getStats();
        Log.d(TAG, "Pcap dump size is " + stats.pcap_dump_size);

        if(stats.pcap_dump_size <= 0) {
            deletePcapFile(pcapUri); // empty file, delete
            return;
        }

        String pcapName = CaptureService.getPcapFname();
        if(pcapName == null)
            pcapName = "unknown";

        String message = String.format(getResources().getString(R.string.pcap_file_action), pcapName, Utils.formatBytes(stats.pcap_dump_size));

        AlertDialog.Builder builder = new AlertDialog.Builder(MainActivity.this);
        builder.setMessage(message);

        builder.setPositiveButton(R.string.yka_analyze_now, (dialog, which) ->
                openYkaAnalyzer(pcapUri));
        builder.setNeutralButton(R.string.share, (dialog, which) -> {
            Intent sendIntent = new Intent(Intent.ACTION_SEND);
            sendIntent.setType("application/cap");
            sendIntent.putExtra(Intent.EXTRA_STREAM, pcapUri);
            sendIntent.setClipData(ClipData.newRawUri("", pcapUri));
            sendIntent.setFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);

            Utils.startActivity(this, Intent.createChooser(sendIntent, getResources().getString(R.string.share)));
        });
        builder.setNegativeButton(R.string.delete, (dialog, which) -> deletePcapFile(pcapUri));
        builder.setOnDismissListener(dialogInterface -> {
            // also export the keylog
            if(mKeylogFile != null)
                startExportSslkeylogfile();
        });

        AlertDialog dialog = builder.create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.show();
    }

    private void openYkaAnalyzer(Uri pcapUri) {
        Intent intent = new Intent(this, YkaAnalyzeActivity.class);
        intent.setData(pcapUri);
        intent.putExtra(YkaAnalyzeActivity.EXTRA_CAPTURE_URI, pcapUri.toString());
        intent.setClipData(ClipData.newRawUri("YKAPhone capture", pcapUri));
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(intent);
    }

    private void deletePcapFile(Uri pcapUri) {
        boolean deleted = false;

        // The getContentResolver().delete in some Android versions does not work, try to delete
        // using file path first
        String fpath = Utils.uriToFilePath(this, pcapUri);
        if(fpath != null) {
            Log.d(TAG, "deletePcapFile: path=" + fpath);

            try {
                deleted = new File(fpath).delete();
            } catch (Exception e) {
                e.printStackTrace();
            }
        } else {
            Log.d(TAG, "deletePcapFile: uri=" + pcapUri);

            try {
                deleted = (getContentResolver().delete(pcapUri, null, null) == 1);
            } catch (UnsupportedOperationException | SecurityException e) {
                e.printStackTrace();
            }
        }

        if(!deleted)
            Utils.showToast(MainActivity.this, R.string.delete_error);
    }

    public AppState getState() {
        return(mState);
    }

    private void startExportSslkeylogfile() {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_TITLE, "sslkeylogfile.txt");

        Log.d(TAG, "startExportSslkeylogfile: launching dialog");
        Utils.launchFileDialog(this, intent, sslkeyfileExportLauncher);
    }

    private void sslkeyfileExportResult(final ActivityResult result) {
        if((result.getResultCode() == RESULT_OK) && (result.getData() != null) && (mKeylogFile != null)) {
            try(OutputStream out = getContentResolver().openOutputStream(result.getData().getData(), "rwt")) {
                Utils.copy(mKeylogFile, out);
                Utils.showToast(this, R.string.save_ok);
            } catch (IOException e) {
                e.printStackTrace();
                Utils.showToastLong(this, R.string.export_failed);
            }
        }

        if(mKeylogFile != null) {
            // upon closing the dialog, delete the keylog

            //noinspection ResultOfMethodCallIgnored
            mKeylogFile.delete();
            mKeylogFile = null;
        }
    }

    private void selectOpenPcapFile(boolean decrypt) {
        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");

        Log.d(TAG, "selectOpenPcapFile: launching dialog");
        mOpenPcapDecrypt = decrypt;
        if (mOpenPcapDecrypt)
            Utils.showToast(this, R.string.select_the_pcap_file);
        Utils.launchFileDialog(this, intent, pcapFileOpenLauncher);
    }

    private void pcapFileOpenResult(final ActivityResult result) {
        if ((result.getResultCode() == RESULT_OK) && (result.getData() != null)) {
            Uri uri = result.getData().getData();
            if (uri == null)
                return;

            Log.d(TAG, "pcapFileOpenResult: " + uri);
            if (mOpenPcapDecrypt && !Utils.isPcapng(this, uri)) {
                // Ask to select the keylog
                Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");

                Log.i(TAG, "separate keylog file needed, launching dialog");
                mPcapUri = uri;
                Utils.showToast(this, R.string.select_the_keylog_file);
                Utils.launchFileDialog(this, intent, keylogFileOpenLauncher);
            } else
                startOpenPcap(uri, null);
        }
    }

    private void keylogFileOpenResult(final ActivityResult result) {
        if ((result.getResultCode() == RESULT_OK) && (result.getData() != null)) {
            Uri uri = result.getData().getData();
            if (uri == null)
                return;

            Log.d(TAG, "keylogFileOpenResult: " + uri);
            startOpenPcap(mPcapUri, uri);
        }
    }

    private void startOpenPcap(Uri pcap_uri, Uri keylog_uri) {
        // Extract and store the base filename (without extension)
        Utils.UriStat stat = Utils.getUriStat(this, pcap_uri);
        if (stat != null && stat.name != null) {
            String name = stat.name;
            int dotIndex = name.lastIndexOf('.');
            String basename = (dotIndex > 0) ? name.substring(0, dotIndex) : name;
            PCAPdroid.getInstance().setLoadedPcapBasename(basename);
        } else {
            PCAPdroid.getInstance().setLoadedPcapBasename(null);
        }

        mPcapExecutor = Executors.newSingleThreadExecutor();

        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(R.string.loading);
        builder.setMessage(R.string.pcap_load_in_progress);

        mPcapLoadDialog = builder.create();
        mPcapLoadDialog.setCanceledOnTouchOutside(false);
        mPcapLoadDialog.setOnCancelListener(dialogInterface -> {
            Log.i(TAG, "Abort PCAP loading");

            if (mPcapExecutor != null) {
                mPcapExecutor.shutdownNow();
                mPcapExecutor = null;
            }

            if (CaptureService.isServiceActive())
                CaptureService.stopService();

            Utils.showToastLong(this, R.string.pcap_file_load_aborted);
        });
        mPcapLoadDialog.setOnDismissListener(dialog -> mPcapLoadDialog = null);
        mPcapLoadDialog.show();

        // get an actual file path which can be read from the native side
        String path = Utils.uriToFilePath(this, pcap_uri);
        if((path == null) || !Utils.isReadable(path)) {
            // Unable to get a direct file path (e.g. for files in Downloads). Copy file to the
            // cache directory
            File out = getTmpPcapPath();
            out.deleteOnExit();
            String abs_path = out.getAbsolutePath();

            // PCAP file can be big, copy in a different thread
            mPcapExecutor.execute(() -> {
                try (InputStream in_stream = getContentResolver().openInputStream(pcap_uri)) {
                    Utils.copy(in_stream, out);
                } catch (IOException | RuntimeException e) {
                    e.printStackTrace();

                    runOnUiThread(() -> {
                        Utils.showToastLong(this, R.string.copy_error);
                        dismissPcapLoadDialog();
                    });
                    return;
                }

                runOnUiThread(() -> continueOpenPcap(abs_path, keylog_uri));
            });
        } else {
            Log.d(TAG, "pcapFileOpenResult: path: " + path);
            continueOpenPcap(path, keylog_uri);
        }
    }

    private void continueOpenPcap(String pcap_path, Uri keylog_uri) {
        //noinspection ResultOfMethodCallIgnored
        getKeylogPath().delete();

        if (mOpenPcapDecrypt)
            loadKeylogfile(pcap_path, keylog_uri);
        else
            doStartCaptureService(pcap_path);
    }

    private void loadKeylogfile(String pcap_path, Uri keylog_uri) {
        mPcapExecutor.execute(() -> {
            File out = getKeylogPath();
            out.deleteOnExit();

            if (keylog_uri != null) {
                // keylog is in a separate file
                try (InputStream in_stream = getContentResolver().openInputStream(keylog_uri)) {
                    Utils.copy(in_stream, out);
                } catch (IOException | RuntimeException e) {
                    e.printStackTrace();

                    runOnUiThread(() -> {
                        Utils.showToastLong(this, R.string.keylog_read_error);
                        dismissPcapLoadDialog();
                    });
                    return;
                }

                runOnUiThread(() -> {
                    mDecryptPcap = true;
                    doStartCaptureService(pcap_path);
                });
            } else {
                // keylog is from PCAPNG
                boolean success = CaptureService.extractKeylogFromPcapng(pcap_path, out.getAbsolutePath());

                runOnUiThread(() -> {
                    if (success && out.exists()) {
                        mDecryptPcap = true;
                        doStartCaptureService(pcap_path);
                    } else {
                        Utils.showToastLong(this, R.string.keylog_read_error);
                        dismissPcapLoadDialog();
                    }
                });
            }
        });
    }

    private File getTmpPcapPath() {
        return new File(getCacheDir() + "/tmp.pcap");
    }

    private File getKeylogPath() {
        // NOTE: keep in sync with run_libpcap
        return new File(getCacheDir() + "/sslkeylog.txt");
    }
}
