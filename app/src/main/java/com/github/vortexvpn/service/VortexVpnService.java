package com.github.vortexvpn.service;

import android.annotation.SuppressLint;
import android.app.Notification;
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
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.net.wifi.WifiManager;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import android.util.Pair;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.core.app.NotificationCompat;
import androidx.preference.PreferenceManager;

import com.google.common.reflect.TypeToken;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonElement;
import com.google.gson.ToNumberPolicy;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintStream;
import java.lang.reflect.Type;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Scanner;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.NotificationID;
import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.DNS;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Rules;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.tunnel.HeartbeatChecks;
import com.github.vortexvpn.tunnel.SocketCleanup;
import com.github.vortexvpn.xrayconfig.XrayHeartbeatPolicy;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.V2RayPayload;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnProfile;
import com.github.vortexvpn.tunnel.RelayNoticeFilter;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;
import com.github.vortexvpn.xrayconfig.XHttpStreamSettings;
import com.github.vortexvpn.tunnel.OvpnParser;
import com.github.vortexvpn.tunnel.SshTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.github.vortexvpn.ui.CrashLogActivity;
import com.github.vortexvpn.ui.home.MainActivity;
import com.github.vortexvpn.xrayconfig.Config;
import com.github.vortexvpn.xrayconfig.DNSServer;
import com.github.vortexvpn.xrayconfig.GRPCSettings;
import com.github.vortexvpn.xrayconfig.HttpSettings;
import com.github.vortexvpn.xrayconfig.HttpUpgradeSettings;
import com.github.vortexvpn.xrayconfig.HysteriaSettings;
import com.github.vortexvpn.xrayconfig.Inbound;
import com.github.vortexvpn.xrayconfig.LabelSubscription;
import com.github.vortexvpn.xrayconfig.LevelPolicy;
import com.github.vortexvpn.xrayconfig.MuxSettings;
import com.github.vortexvpn.xrayconfig.OpenVpnSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.Policy;
import com.github.vortexvpn.xrayconfig.ProxyChainSettings;
import com.github.vortexvpn.xrayconfig.ProxyGroupSettings;
import com.github.vortexvpn.xrayconfig.Routing;
import com.github.vortexvpn.xrayconfig.RoutingRule;
import com.github.vortexvpn.xrayconfig.ShadowsocksSettings;
import com.github.vortexvpn.xrayconfig.Sniffing;
import com.github.vortexvpn.xrayconfig.Sockopt;
import com.github.vortexvpn.xrayconfig.Socks5Settings;
import com.github.vortexvpn.xrayconfig.SshSettings;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.SystemPolicy;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.TrojanSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.WireguardSettings;
import com.github.vortexvpn.xrayconfig.WsSettings;
import com.github.vortexvpn.xrayconfig.XHttpSettings;
import com.github.vortexvpn.xrayconfig.XrayDNS;

public class VortexVpnService extends VpnService implements SocketProtect {
    public static final String ACTION_START = "com.github.vortexvpn.START";
    public static final String ACTION_STOP = "com.github.vortexvpn.STOP";
    public static final String ACTION_RELOAD = "com.github.vortexvpn.RELOAD";
    static final String EXTRA_CONFIG_UPDATED = "com.github.vortexvpn.CONFIG_UPDATED";

    private static final long AUTO_RECONNECT_BASE_DELAY_MS = 10000L;
    private static final long AUTO_RECONNECT_MAX_DELAY_MS = 120000L;
    public static final long V8_TURBO_RECONNECT_BASE_DELAY_MS = 1500L;
    public static final long V8_TURBO_RECONNECT_MAX_DELAY_MS = 30000L;

    private static final String TAG = "VortexVpnService";

    public enum ConnectionPhase {
        IDLE,
        VALIDATING_CONFIG,
        RESOLVING_DNS,
        CONNECTING_PROXY,
        PROXY_HANDSHAKE,
        TLS_HANDSHAKE,
        TRANSPORT_HANDSHAKE,
        STARTING_CORE,
        CORE_READY,
        VERIFYING_CONNECTIVITY,
        CONNECTED,
        DEGRADED,
        PAUSED_AIRPLANE_MODE,
        WAITING_FOR_NETWORK,
        RECONNECTING,
        DISCONNECTING,
        DISCONNECTED,
        FAILED
    }

    public enum QuickPopupEvent {
        CONNECTED_SUCCESS,
        CONNECTION_FAILED,
        CONNECTION_FAILED_RETRYING,
        PAUSED_AIRPLANE_MODE,
        NETWORK_RESTORED_RESUMING
    }

    // service binder related
    private final IBinder binder = new VortexVpnBinder();
    private final Set<VPNStateListener> listeners = new HashSet<>();

    // vpn state
    private Thread stateThread = null;
    private volatile VPNState vpnState = VPNState.DISCONNECTED;
    private volatile ConnectionPhase connectionPhase = ConnectionPhase.IDLE;
    private final Object vpnStateLock = new Object();

    // call vpnStateLock.notify() after modifying any of the values below
    private Command pendingCommand = Command.NONE;
    private boolean mustDisconnectVpn = false;
    private volatile int lastStartId;
    private volatile boolean isXrayConfigStale = false;
    private volatile boolean userRequestedDisconnect = false;

    // Auto-reconnect and network monitoring
    private final ScheduledExecutorService reconnectScheduler = Executors.newSingleThreadScheduledExecutor();
    private volatile ScheduledFuture<?> pendingReconnectTask;
    private volatile long reconnectTicket;
    private volatile boolean terminalFailure;
    private volatile boolean destroyed;
    private boolean networkPausePending;
    private long failedSession = -1;
    private static final ReconnectPolicy.History VERIFIED_PROFILE = new ReconnectPolicy.History();
    private final ReconnectPolicy recovery = new ReconnectPolicy(VERIFIED_PROFILE);
    private final AtomicInteger reconnectAttempts = new AtomicInteger(0);
    // Choose route values once per connection, never separately for each XHTTP socket.
    private final Map<String, AtomicInteger> payloadTurns = new java.util.concurrent.ConcurrentHashMap<>();
    private final SecureRandom jitterRandom = new SecureRandom();
    private ConnectivityManager.NetworkCallback networkCallback = null;
    private android.database.ContentObserver airplaneModeContentObserver = null;
    private volatile Network lastActiveNetwork = null;
    private volatile boolean isAirplaneModePaused = false;
    private volatile boolean isWaitingForCellularNetwork = false;
    private volatile Boolean lastHandledAirplaneMode = null;
    private volatile boolean stoppingCoreIntentionally = false;
    private final Object taskLock = new Object();
    private final Object coreProcessLock = new Object();
    public static final int PARALLEL_TUNNEL_COUNT = 3;

    // VortexCore native process (libvortexcore.so)
    public static final String VORTEX_CORE_BINARY_NAME = "libvortexcore.so";
    private ParcelFileDescriptor fileDescriptor;
    private volatile Process vortexCoreProcess = null;
    private Thread ipcThread = null;

    // ipc
    private OutputStream ipcWriter = null;
    private final Object ipcWriteLock = new Object();

    // Local tunnel engines for custom payloads / TLS wrapping / remote proxy / SSH / OpenVPN
    private final List<LocalTunnelEngine> activeTunnelEngines = Collections.synchronizedList(new ArrayList<>());
    private final List<SshTunnelEngine> activeSshEngines = Collections.synchronizedList(new ArrayList<>());
    // A verifier-in probe only authenticates the selected route. Other rule
    // outbounds may be configured but unused, or already failing independently.
    private volatile List<LocalTunnelEngine> selectedRelays = Collections.emptyList();
    private volatile OpenVpnTunnelEngine selectedOpenVpn;
    private volatile int selectedOpenVpnSlot = -1;
    private volatile SshTunnelEngine selectedSsh;
    private volatile boolean allowSelectedNotices;
    private volatile RelayNoticeFilter selectedNoticeFilter;
    private volatile long activeProtectedExpiryMillis;
    private volatile ConnectionNotices connectionNotices;
    private volatile ErrorCode setupFailure;
    private volatile long sessionGeneration;
    private final Object verifierLock = new Object();
    private volatile long verifierUp, verifierDown;
    private volatile String verifierToken;
    private volatile int currentVerifierPort = 0;
    private volatile String currentCatchAllProtocol = "";
    private volatile Socket activeVerifierSocket = null;
    // Scoped to one verified route. Android can resume authenticated sessions
    // instead of building a trust manager and full TLS handshake on every tick.
    private volatile javax.net.ssl.SSLSocketFactory verifierTls;
    private HeartbeatChannel heartbeatRoute; // guarded by verifierLock
    private HeartbeatChecks activeHeartbeat; // owner of activeVerifierSocket, null for startup
    private final ScheduledExecutorService probeTimeouts = Executors.newSingleThreadScheduledExecutor();
    private final ScheduledExecutorService pulseTimer = Executors.newSingleThreadScheduledExecutor();
    private final java.util.concurrent.ExecutorService heartbeatWorker = Executors.newSingleThreadExecutor();
    private volatile HeartbeatChecks heartbeatChecks;
    private ScheduledFuture<?> keepAliveTask = null;
    private ScheduledFuture<?> watchdogTask = null;
    private ScheduledFuture<?> pendingNetworkLossGraceTask = null;
    private long lossTicket;
    private volatile boolean stateWorkInProgress = false;
    private final AtomicInteger consecutiveKeepAliveFailures = new AtomicInteger(0);
    private final AtomicInteger consecutiveHealthyBackgroundCycles = new AtomicInteger(0);
    private volatile long lastHeartbeatEvaluationTimeMs = 0L;
    private volatile long lastScreenPulseTimeMs = 0L;
    private volatile long lastNearTotalReconnectTimeMs = 0L;
    private volatile int lastVerifiedTarget;
    private volatile long currentWatchdogIntervalSeconds = 5L;
    private volatile boolean backgroundOperationDetected = false;
    private final java.util.concurrent.atomic.AtomicLong watchdogValidationCount = new java.util.concurrent.atomic.AtomicLong(0);
    private final java.util.concurrent.atomic.AtomicLong watchdogAutoReconnectTriggers = new java.util.concurrent.atomic.AtomicLong(0);
    private final VortexTransitionNotificationService transitionNotificationService = new VortexTransitionNotificationService();
    private PowerManager.WakeLock handshakeWakeLock = null;
    private PowerManager.WakeLock sessionWakeLock = null;
    private WifiManager.WifiLock sessionWifiLock = null;
    private final Object wakeLockSync = new Object();
    private volatile boolean isScreenOff = false;

    private LocalTunnelEngine.TunnelEventListener selectedRouteListener() {
        long generation = sessionGeneration;
        return new LocalTunnelEngine.TunnelEventListener() {
            private boolean active() {
                return generation == sessionGeneration && !userRequestedDisconnect && !stoppingCoreIntentionally;
            }

            @Override
            public void onPhaseChanged(String phase) {
                if (!active() || vpnState == VPNState.CONNECTED) return;
                try {
                    ConnectionPhase next = ConnectionPhase.valueOf(phase);
                    if (next != ConnectionPhase.CONNECTED) setConnectionPhase(next);
                } catch (IllegalArgumentException ignored) {
                }
            }

            @Override
            public void onHandshakeFailure(ErrorCode reason, String message) {
                if (!active() || reason == null) return;
                if (vpnState == VPNState.CONNECTED) {
                    LocalTunnelEngine.clearDnsCache();
                    return;
                }
                if (isAirplaneModePaused || isWaitingForCellularNetwork) return;
                synchronized (verifierLock) {
                    if (!active()) return;
                    if (setupFailure == null || setupFailure.isRetryable()) setupFailure = reason;
                    if (!reason.isRetryable() || rejectedOpenVpnRelay() != null) {
                        closeSocketQuietly(activeVerifierSocket);
                        verifierLock.notifyAll();
                    }
                }
            }
        };
    }

    // notification
    private Toast toast;
    private int notificationID;
    private volatile long uplinkCounter = 0;
    private volatile long downLinkCounter = 0;
    private long lastUpdate = 0;
    private volatile long sessionStartWallMillis = 0L;
    private String connectedProxy = "";
    private Thread notificationThread = null;
    private final BroadcastReceiver screenReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent != null ? intent.getAction() : null;
            if (Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)) {
                boolean airplaneOn = intent.hasExtra("state")
                        ? intent.getBooleanExtra("state", false)
                        : isAirplaneModeActive(context);
                handleAirplaneModeChanged(airplaneOn);
                return;
            }
            if (Intent.ACTION_SCREEN_ON.equals(action) || Intent.ACTION_USER_PRESENT.equals(action)) {
                isScreenOff = false;
                setBackgroundOperationState(false);
                synchronized (vpnStateLock) {
                    if (vpnState == VPNState.DISCONNECTED) return;
                }
                ensureSessionLocksHeld();
                startNotificationThread();
                requestScreenHeartbeat();
            } else if (Intent.ACTION_SCREEN_OFF.equals(action)
                    || PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED.equals(action)) {
                if (Intent.ACTION_SCREEN_OFF.equals(action)) {
                    isScreenOff = true;
                    setBackgroundOperationState(true);
                    stopNotificationThread();
                }
                synchronized (vpnStateLock) {
                    if (vpnState == VPNState.DISCONNECTED) return;
                }
                ensureSessionLocksHeld();
                requestScreenHeartbeat();
            }
        }
    };

    private void acquireHandshakeWakeLock(long maxDurationMs) {
        synchronized (wakeLockSync) {
            try {
                if (handshakeWakeLock == null) {
                    PowerManager pm = getSystemService(PowerManager.class);
                    if (pm != null) {
                        handshakeWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "VortexVPN::HandshakeWakeLock");
                        handshakeWakeLock.setReferenceCounted(false);
                    }
                }
                if (handshakeWakeLock != null) {
                    handshakeWakeLock.acquire(Math.max(5_000L, Math.min(60_000L, maxDurationMs)));
                }
            } catch (Throwable t) {
                Log.d(TAG, "Could not acquire handshake WakeLock: " + t.getMessage());
            }
        }
    }

    private void releaseHandshakeWakeLock() {
        synchronized (wakeLockSync) {
            try {
                if (handshakeWakeLock != null && handshakeWakeLock.isHeld()) {
                    handshakeWakeLock.release();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * Acquires and maintains a persistent session-long PARTIAL_WAKE_LOCK and low-latency WifiLock
     * for the entire duration of the VPN connection so Android never suspends keep-alive timers
     * or puts the Wi-Fi chip into DTIM power-save sleep when the screen is turned off for 5+ minutes.
     */
    @SuppressLint("WakelockTimeout")
    private void ensureSessionLocksHeld() {
        synchronized (wakeLockSync) {
            try {
                if (sessionWakeLock == null) {
                    PowerManager pm = getSystemService(PowerManager.class);
                    if (pm != null) {
                        sessionWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "VortexVPN::AlwaysActiveSessionLock");
                        sessionWakeLock.setReferenceCounted(false);
                    }
                }
                if (sessionWakeLock != null && !sessionWakeLock.isHeld()) {
                    sessionWakeLock.acquire();
                }
            } catch (Throwable t) {
                Log.d(TAG, "Could not acquire session WakeLock: " + t.getMessage());
            }

            try {
                if (sessionWifiLock == null) {
                    WifiManager wm = getApplicationContext().getSystemService(WifiManager.class);
                    if (wm != null) {
                        int lockMode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                                ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                                : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
                        sessionWifiLock = wm.createWifiLock(lockMode, "VortexVPN::LowLatencyWifiLock");
                        sessionWifiLock.setReferenceCounted(false);
                    }
                }
                if (sessionWifiLock != null && !sessionWifiLock.isHeld()) {
                    sessionWifiLock.acquire();
                }
            } catch (Throwable t) {
                Log.d(TAG, "Could not acquire session WifiLock: " + t.getMessage());
            }
        }
    }

    private void releaseSessionLocks() {
        synchronized (wakeLockSync) {
            try {
                if (sessionWakeLock != null && sessionWakeLock.isHeld()) {
                    sessionWakeLock.release();
                }
            } catch (Throwable ignored) {
            }
            try {
                if (sessionWifiLock != null && sessionWifiLock.isHeld()) {
                    sessionWifiLock.release();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static volatile VPNState lastKnownStaticState = VPNState.DISCONNECTED;
    private static volatile VortexVpnService activeServiceInstance;
    private static final Set<String> activeSessionProfileKeys = Collections.synchronizedSet(new HashSet<>());

    public static boolean isVpnActive() {
        VPNState s = lastKnownStaticState;
        return s != null && s != VPNState.DISCONNECTED && s != VPNState.STOPPING_VPN;
    }

    public static String toProfileKey(String label, String subscription) {
        String l = label != null ? label.trim() : "";
        String s = (subscription == null || subscription.trim().isEmpty()) ? "none" : subscription.trim();
        return l + "\u0000" + s;
    }

    public static boolean isProfileUsedInActiveSession(Context context, String label, String subscription) {
        if (label == null || label.trim().isEmpty()) {
            return false;
        }
        String key = toProfileKey(label, subscription);
        if (activeSessionProfileKeys.contains(key)) {
            return true;
        }
        if (context != null) {
            SharedPreferences sp = MyApplication.getSecureSharedPreferences(context);
            if (sp != null) {
                String selectedLabel = sp.getString("SELECTED_LABEL", "");
                String selectedSub = sp.getString("SELECTED_SUBSCRIPTION", "none");
                if (key.equals(toProfileKey(selectedLabel, selectedSub))) {
                    return true;
                }
            }
        }
        return false;
    }

    public static void markConfigStaleIfProfileActive(Context context, String label, String subscription) {
        if (!isVpnActive()) {
            return;
        }
        if (isProfileUsedInActiveSession(context, label, subscription)) {
            markConfigStale(context);
        }
    }

    public static void onProfileRenamedInPlace(Context context, String oldLabel, String newLabel, String subscription) {
        if (oldLabel == null || newLabel == null) {
            return;
        }
        String oldKey = toProfileKey(oldLabel, subscription);
        String newKey = toProfileKey(newLabel, subscription);
        if (activeSessionProfileKeys.remove(oldKey)) {
            activeSessionProfileKeys.add(newKey);
        }
        VortexVpnService svc = activeServiceInstance;
        if (svc != null && oldLabel.trim().equals(svc.connectedProxy)) {
            svc.connectedProxy = newLabel.trim();
        }
    }

    public static void markConfigStale(Context context) {
        if (!isVpnActive()) {
            return;
        }
        Intent intent = new Intent(context, VortexVpnService.class);
        intent.setAction(ACTION_RELOAD);
        intent.putExtra(EXTRA_CONFIG_UPDATED, true);
        try {
            context.startService(intent);
        } catch (Exception e) {
            Log.w("VortexVpnService", "Could not start service for reload: " + e.getMessage());
        }
    }

    public ConnectionPhase getConnectionPhase() {
        return connectionPhase;
    }

    public VortexTransitionNotificationService getTransitionNotificationService() {
        return transitionNotificationService;
    }

    private void setConnectionPhase(ConnectionPhase phase) {
        if (destroyed || phase == null || this.connectionPhase == phase) return;
        ConnectionPhase prev = this.connectionPhase;
        this.connectionPhase = phase;
        Log.d(TAG, "Phase -> " + phase.name());
        if (phase == ConnectionPhase.CONNECTED && prev != ConnectionPhase.CONNECTED && prev != ConnectionPhase.DEGRADED) {
            dispatchQuickPopupEvent(QuickPopupEvent.CONNECTED_SUCCESS, 0);
        } else if (phase == ConnectionPhase.FAILED && prev != ConnectionPhase.FAILED && !userRequestedDisconnect) {
            // Terminal failures stop here. Retrying has its own event when a retry is scheduled.
            dispatchQuickPopupEvent(QuickPopupEvent.CONNECTION_FAILED, 0);
        }
    }

    private void pauseAllTunnelEnginesForReconnect() {
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                try {
                    engine.pauseForReconnect();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private void abortAllEnginesForDisconnect() {
        pauseAllTunnelEnginesForReconnect();
        synchronized (activeSshEngines) {
            for (SshTunnelEngine ssh : activeSshEngines) {
                try {
                    ssh.abortInFlightHandshake();
                } catch (Exception ignored) {
                }
            }
        }
        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
        if (ovpn != null) ovpn.stop();
    }

    private void markSelectedRelaysVerified() {
        if (!requiresTunnelVerification(currentCatchAllProtocol)) return;
        synchronized (verifierLock) {
            if (setupFailure != null && setupFailure.isRetryable()) setupFailure = null;
        }
        for (LocalTunnelEngine engine : selectedRelays) {
            if (engine.getTotalBytesUplink() > 0 && engine.getTotalBytesDownlink() > 0) {
                engine.markTunnelVerified();
            }
        }
    }

    private void pulseAllActiveTunnelEngines() {
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                try {
                    engine.triggerAntiIdlePulse();
                } catch (Exception ignored) {
                }
            }
        }
        synchronized (activeSshEngines) {
            for (SshTunnelEngine ssh : activeSshEngines) {
                try {
                    ssh.requestMaintenance(false);
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * Stage-1 V8 Zero-Downtime Soft Hot-Heal:
     * Refreshes DNS caches, drains stale warm pools, and establishes fresh upstream connections
     * across all active Java tunnel engines (OpenVPN handles keepalive in its native session)
     * in-place WITHOUT tearing down or restarting `libvortexcore.so` or the TUN interface.
     */
    private void softHealAllActiveTunnelEnginesQuietly() {
        LocalTunnelEngine.clearDnsCache();
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                try {
                    engine.softHealUpstreamConnections();
                } catch (Exception ignored) {
                }
            }
        }
        synchronized (activeSshEngines) {
            for (SshTunnelEngine ssh : activeSshEngines) {
                try {
                    ssh.requestMaintenance(true);
                } catch (Exception ignored) {
                }
            }
        }
    }

    private boolean performZeroDowntimeSoftHeal(int verifierPort, long generation) {
        softHealAllActiveTunnelEnginesQuietly();
        if (verifierPort <= 0 || !requiresTunnelVerification(currentCatchAllProtocol)) {
            return true;
        }
        return heartbeatProbe(verifierPort, generation, PROOF_TARGETS);
    }

    private static final String[] PROOF_TARGETS = {
            "connectivitycheck.gstatic.com", "cp.cloudflare.com", "www.google.com"
    };

    private boolean heartbeatProbe(int port, long generation, String[] targets) {
        // A session established through the third endpoint must also be able
        // to stay online when only that endpoint is reachable.
        HeartbeatChecks active = heartbeatChecks;
        int first = heartbeatTraffic.preferredTarget;
        for (int i = 0; i < targets.length; i++) {
            if (active == null || active != heartbeatChecks || !heartbeatStillCurrent(generation, port)) return false;
            String host = targets[(first + i) % targets.length];
            if (verifiedProbe(port, generation, host, i == 0 ? 4000 : 3000, null, active)) return true;
            discardHeartbeatRoute(active);
        }
        return false;
    }

    public static final int HEARTBEAT_DEGRADED_THRESHOLD = 2;
    public static final int HEARTBEAT_RECONNECT_THRESHOLD = 4;
    public static final long ANTI_IDLE_PULSE_INTERVAL_SECONDS = 5L;
    public static final long ANTI_IDLE_QUIET_WINDOW_MS = 4_000L;
    static final long MAX_PROOF_GAP_MS = 15_000L;
    public static final long TRANSIENT_NETWORK_LOSS_GRACE_MS = 3_500L;
    public static final long NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS = 250L;
    public static final long HEARTBEAT_MIN_EVAL_INTERVAL_MS = 4_500L;
    public static final long WATCHDOG_INTERVAL_SECONDS = 5L;
    public static final long WATCHDOG_MAX_BACKGROUND_INTERVAL_SECONDS = 30L;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_1 = 3;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_2 = 6;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_3 = 12;
    public static final long WATCHDOG_ANTI_IDLE_QUIET_WINDOW_MS = 4_000L;
    // grpc-go enforces five minutes between idle PINGs by default. Faster
    // PINGs can terminate every stream on the channel (GOAWAY too_many_pings).
    // TCP keepalive and the routed HTTPS check still run independently.
    public static final int GRPC_ANTI_IDLE_TIMEOUT_SECONDS = 310;
    public static final int GRPC_HEALTH_CHECK_TIMEOUT_SECONDS = 10;
    public static final int WS_ANTI_IDLE_HEARTBEAT_SECONDS = 5;
    private volatile long lastHeartbeatDownlinkBytes = 0L;
    private volatile long lastHeartbeatUplinkBytes = 0L;

    /**
     * Distinguishes between a minor/transient fluctuation (انقطاع خفيف) and a confirmed near-total
     * disconnection (انقطاع شبه كلي):
     * - If in-place zero-downtime soft-healing succeeded (`softHealProbeSucceeded == true`) or
     *   `consecutiveFailedProbes <= 0`, it is a minor fluctuation and MUST NOT trigger a reconnect.
     * - If `consecutiveFailedProbes >= HEARTBEAT_DEGRADED_THRESHOLD` (2) and soft-heal failed, OR
     *   if there is a one-way traffic blackhole (`downDeltaBytes == 0` while `upDeltaBytes >= 16` or
     *   `stalledKeyExchangeStreams >= 2`) and soft-heal failed, it is a confirmed near-total disconnection
     *   and triggers an immediate reconnection.
     */
    public static boolean isNearTotalDisconnection(
            int consecutiveFailedProbes,
            long upDeltaBytes,
            long downDeltaBytes,
            int stalledKeyExchangeStreams,
            boolean softHealProbeSucceeded) {
        if (softHealProbeSucceeded || consecutiveFailedProbes <= 0) {
            return false;
        }
        if (consecutiveFailedProbes >= HEARTBEAT_DEGRADED_THRESHOLD) {
            return true;
        }
        boolean oneWayBlackhole = downDeltaBytes == 0L
                && (upDeltaBytes >= LocalTunnelEngine.MIN_KEY_EXCHANGE_UPLINK_BYTES || stalledKeyExchangeStreams >= 2);
        return oneWayBlackhole;
    }

    public long getWatchdogValidationCount() {
        return watchdogValidationCount.get();
    }

    public long getWatchdogAutoReconnectTriggers() {
        return watchdogAutoReconnectTriggers.get();
    }

    public long getCurrentWatchdogIntervalSeconds() {
        return currentWatchdogIntervalSeconds;
    }

    public int getConsecutiveHealthyBackgroundCycles() {
        return consecutiveHealthyBackgroundCycles.get();
    }

    /**
     * Computes the dynamic watchdog polling interval in seconds:
     * - Base interval is 5s (WATCHDOG_INTERVAL_SECONDS) during foreground operation, state transitions,
     *   reconnections, or initial background stabilization.
     * - When consistent background operation is detected (backgroundOperation == true && tunnelConnected == true),
     *   progressively increases the polling interval (5s -> 10s -> 15s -> 30s) based on consecutive
     *   healthy background cycles to save battery life.
     */
    public static long computeDynamicWatchdogIntervalSeconds(
            boolean backgroundOperation,
            boolean tunnelConnected,
            int consecutiveHealthyBackgroundCycles) {
        if (!backgroundOperation || !tunnelConnected || consecutiveHealthyBackgroundCycles < WATCHDOG_BACKGROUND_STREAK_STEP_1) {
            return WATCHDOG_INTERVAL_SECONDS;
        }
        if (consecutiveHealthyBackgroundCycles < WATCHDOG_BACKGROUND_STREAK_STEP_2) {
            return 10L;
        }
        if (consecutiveHealthyBackgroundCycles < WATCHDOG_BACKGROUND_STREAK_STEP_3) {
            return 15L;
        }
        return WATCHDOG_MAX_BACKGROUND_INTERVAL_SECONDS;
    }

    public void setBackgroundOperationState(boolean inBackground) {
        this.backgroundOperationDetected = inBackground;
        if (!inBackground) {
            resetWatchdogDynamicBackoff();
        }
    }

    public boolean isInBackgroundOperation() {
        if (backgroundOperationDetected || isScreenOff) {
            return true;
        }
        synchronized (listeners) {
            return listeners.isEmpty() && vpnState == VPNState.CONNECTED;
        }
    }

    public void resetWatchdogDynamicBackoff() {
        consecutiveHealthyBackgroundCycles.set(0);
        if (currentWatchdogIntervalSeconds != WATCHDOG_INTERVAL_SECONDS) {
            updateWatchdogPollingInterval(WATCHDOG_INTERVAL_SECONDS);
        } else {
            currentWatchdogIntervalSeconds = WATCHDOG_INTERVAL_SECONDS;
        }
    }

    private void updateWatchdogPollingInterval(long newIntervalSeconds) {
        long clamped = Math.max(WATCHDOG_INTERVAL_SECONDS, Math.min(WATCHDOG_MAX_BACKGROUND_INTERVAL_SECONDS, newIntervalSeconds));
        synchronized (taskLock) {
            if (destroyed || userRequestedDisconnect || reconnectScheduler.isShutdown()) return;
            if (this.currentWatchdogIntervalSeconds == clamped && watchdogTask != null && !watchdogTask.isCancelled() && !watchdogTask.isDone()) {
                return;
            }
            this.currentWatchdogIntervalSeconds = clamped;
            if (watchdogTask != null && !watchdogTask.isCancelled()) {
                watchdogTask.cancel(false);
                watchdogTask = reconnectScheduler.scheduleWithFixedDelay(
                        this::runWatchdogValidationCycle,
                        clamped,
                        clamped,
                        TimeUnit.SECONDS
                );
            }
        }
    }

    /**
     * Starts the 5-second VTX Watchdog Timer (with dynamic background backoff) that continuously validates
     * tunnel state:
     * 1. If the tunnel is down (or paused waiting for network) and an active network interface is detected,
     *    immediately triggers the automatic reconnection logic to maintain continuous uptime.
     * 2. If the tunnel is connected, enforces the Anti-Idle mechanism and dynamically scales the polling
     *    interval (5s -> 10s -> 15s -> 30s) during consistent background operation to save battery life.
     */
    private void startVtxWatchdogTimer() {
        if (destroyed || userRequestedDisconnect) return;
        ensureSessionLocksHeld();
        synchronized (taskLock) {
            if (destroyed || userRequestedDisconnect || reconnectScheduler.isShutdown()) return;
            if (watchdogTask != null && !watchdogTask.isCancelled() && !watchdogTask.isDone()) {
                return;
            }
            currentWatchdogIntervalSeconds = WATCHDOG_INTERVAL_SECONDS;
            watchdogTask = reconnectScheduler.scheduleWithFixedDelay(
                    this::runWatchdogValidationCycle,
                    currentWatchdogIntervalSeconds,
                    currentWatchdogIntervalSeconds,
                    TimeUnit.SECONDS
            );
        }
    }

    private void stopVtxWatchdogTimer() {
        consecutiveHealthyBackgroundCycles.set(0);
        synchronized (taskLock) {
            currentWatchdogIntervalSeconds = WATCHDOG_INTERVAL_SECONDS;
            if (watchdogTask != null) {
                watchdogTask.cancel(false);
                watchdogTask = null;
            }
        }
    }

    /**
     * Executes a single watchdog validation and anti-idle cycle.
     */
    public void runWatchdogValidationCycle() {
        try {
            watchdogValidationCount.incrementAndGet();
            if (userRequestedDisconnect || destroyed || terminalFailure) return;
            if (vpnState != VPNState.DISCONNECTED && activeProtectedProfileExpired()) {
                setupFailure = ErrorCode.PROTECTED_PROFILE_EXPIRED;
                VortexLogManager.logError("VPN", setupFailure, "");
                sendMessage(MyApplication.getLocalizedString(this, R.string.protected_profile_expired));
                updateCommand(Command.DISCONNECT);
                return;
            }

            if (isAirplaneModePaused || isAirplaneModeActive(this)) {
                if (vpnState != VPNState.DISCONNECTED && !isAirplaneModePaused) {
                    handleCellularNetworkLost(true);
                }
                return;
            }

            boolean activeNetwork = hasActiveUnderlyingNetwork();
            if (!activeNetwork) {
                resetWatchdogDynamicBackoff();
                if (vpnState != VPNState.DISCONNECTED && !isWaitingForCellularNetwork) {
                    scheduleTransientNetworkLossGraceCheck();
                }
                return;
            }

            cancelPendingNetworkLossGraceTask();

            // Active network interface is detected
            ensureSessionLocksHeld();

            // 1. If previously paused for Airplane Mode or waiting for cellular network, resume immediately
            if (isWaitingForCellularNetwork
                    || connectionPhase == ConnectionPhase.PAUSED_AIRPLANE_MODE
                    || connectionPhase == ConnectionPhase.WAITING_FOR_NETWORK) {
                resetWatchdogDynamicBackoff();
                watchdogAutoReconnectTriggers.incrementAndGet();
                VortexLogManager.log("Watchdog",
                        "5s VTX Watchdog: active network interface detected while paused — triggering immediate resume");
                triggerImmediateNetworkResume("5s VTX Watchdog detected active network interface");
                return;
            }

            // 2. Check if the tunnel is down while an active network interface is available
            boolean coreDead = (vortexCoreProcess == null || !vortexCoreProcess.isAlive());
            boolean noPendingReconnect = (pendingReconnectTask == null || pendingReconnectTask.isDone());
            boolean tunnelDown = (vpnState == VPNState.DISCONNECTED && !stateWorkInProgress && noPendingReconnect)
                    || connectionPhase == ConnectionPhase.FAILED
                    || (vpnState == VPNState.CONNECTED && coreDead)
                    || (vpnState == VPNState.STARTING_LIBXI && !stateWorkInProgress && noPendingReconnect && coreDead);

            if (tunnelDown) {
                resetWatchdogDynamicBackoff();
                watchdogAutoReconnectTriggers.incrementAndGet();
                VortexLogManager.log("Watchdog",
                        "5s VTX Watchdog: tunnel is down with active network interface — triggering automatic reconnection");
                scheduleAutoReconnect(
                        VortexLogManager.ErrorCode.CORE_EXITED,
                        "5s VTX Watchdog detected tunnel down with active network",
                        0L
                );
                return;
            }

            // 3. Tunnel is up: actively prevent the tunnel from entering an idle state and apply dynamic background backoff
            if (vpnState == VPNState.CONNECTED && !coreDead) {
                requestHeartbeatCheck(false);
                if (isInBackgroundOperation() && consecutiveKeepAliveFailures.get() == 0
                        && connectionPhase == ConnectionPhase.CONNECTED) {
                    int streak = consecutiveHealthyBackgroundCycles.incrementAndGet();
                    long nextInterval = computeDynamicWatchdogIntervalSeconds(true, true, streak);
                    updateWatchdogPollingInterval(nextInterval);
                } else {
                    resetWatchdogDynamicBackoff();
                }
            }
        } catch (Exception e) {
            Log.d(TAG, "VTX 5s watchdog cycle error: " + e.getMessage());
        }
    }

    private void startKeepAliveHeartbeat() {
        if (destroyed || userRequestedDisconnect) return;
        stopKeepAliveHeartbeat();
        consecutiveKeepAliveFailures.set(0);
        ensureSessionLocksHeld();
        lastHeartbeatDownlinkBytes = heartbeatTraffic.downlink;
        lastHeartbeatUplinkBytes = heartbeatTraffic.uplink;
        lastHeartbeatEvaluationTimeMs = 0;
        long generation = sessionGeneration;
        int port = currentVerifierPort;
        synchronized (taskLock) {
            if (userRequestedDisconnect || destroyed || pulseTimer.isShutdown()) return;
            heartbeatChecks = new HeartbeatChecks(heartbeatWorker, changed -> {
                try {
                    if (!heartbeatStillCurrent(generation, port)) return;
                    if (port > 0 && requiresTunnelVerification(currentCatchAllProtocol)) {
                        evaluateTunnelHeartbeat(generation, port, changed);
                    } else if (changed) {
                        softHealAllActiveTunnelEnginesQuietly();
                    }
                } catch (RuntimeException failed) {
                    Log.w(TAG, "Heartbeat check interrupted");
                }
            });
            keepAliveTask = pulseTimer.scheduleWithFixedDelay(
                    () -> {
                        try {
                            if (generation != sessionGeneration || stoppingCoreIntentionally
                                    || userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) {
                                return;
                            }
                            Process core = vortexCoreProcess;
                            if (vpnState == VPNState.CONNECTED && core != null && core.isAlive()) {
                                // Dispatch the route check before maintenance. A slow
                                // relay cleanup cannot delay this tick's verification.
                                requestHeartbeatCheck(false);
                                ensureSessionLocksHeld();
                                pulseAllActiveTunnelEngines();
                            }
                        } catch (Exception ignored) {
                        }
                    },
                    ANTI_IDLE_PULSE_INTERVAL_SECONDS,
                    ANTI_IDLE_PULSE_INTERVAL_SECONDS,
                    TimeUnit.SECONDS
            );
        }
        startVtxWatchdogTimer();
    }

    private void requestScreenHeartbeat() {
        if (vpnState != VPNState.CONNECTED || isAirplaneModePaused || isWaitingForCellularNetwork) return;
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - lastScreenPulseTimeMs >= 3_000L) {
            lastScreenPulseTimeMs = now;
            requestHeartbeatCheck(false);
        }
    }

    private void requestHeartbeatCheck(boolean changed) {
        HeartbeatChecks checks = heartbeatChecks;
        if (checks == null) return;
        if (changed) {
            synchronized (verifierLock) {
                if (checks != heartbeatChecks) return;
                // Invalidate the result before interrupting the old network's
                // read. A new probe cannot acquire a socket until we detach it.
                checks.request(true);
                discardHeartbeatRoute(checks);
            }
        } else if (currentVerifierPort > 0 && requiresTunnelVerification(currentCatchAllProtocol)) {
            checks.request(false);
        }
    }

    private void requestCoreStatsQuietly() {
        synchronized (ipcWriteLock) {
            if (ipcWriter != null) {
                try {
                    ipcWriter.write("stats\n".getBytes(StandardCharsets.US_ASCII));
                    ipcWriter.flush();
                } catch (IOException ignored) {
                }
            }
        }
    }

    // Only application traffic on tun-in can defer an idle probe. Bytes from
    // the verifier include even failed TLS/HTTP responses and must be excluded.
    static final class HeartbeatTraffic {
        volatile long uplink, downlink, lastDataAt, lastProofAt, proofStartedAt;
        volatile int preferredTarget;

        void reset() {
            uplink = downlink = lastDataAt = lastProofAt = proofStartedAt = 0;
            preferredTarget = 0;
        }

        void verified(String host, long now) {
            verified(host, now, now);
        }

        void verified(String host, long startedAt, long now) {
            proofStartedAt = startedAt;
            lastProofAt = now;
            for (int i = 0; i < PROOF_TARGETS.length; i++) {
                if (PROOF_TARGETS[i].equals(host)) preferredTarget = i;
            }
        }

        void update(long totalUp, long totalDown, long probeUp, long probeDown, long now) {
            uplink = Math.max(0L, totalUp - probeUp);
            long newDown = Math.max(0L, totalDown - probeDown);
            if (newDown > downlink) lastDataAt = now;
            downlink = newDown;
        }

        boolean recentlyActive(long now, long quietWindow, int failedProbes) {
            // tun-in includes unrelated rule outbounds. Even continuous
            // traffic there cannot indefinitely suppress selected-route checks.
            if (proofStartedAt > 0 && now - proofStartedAt >= MAX_PROOF_GAP_MS) return false;
            long last = Math.max(lastDataAt, lastProofAt);
            return failedProbes == 0 && last > 0 && now >= last && now - last < quietWindow;
        }
    }

    private final HeartbeatTraffic heartbeatTraffic = new HeartbeatTraffic();

    private boolean heartbeatStillCurrent(long generation, int port) {
        HeartbeatChecks checks = heartbeatChecks;
        return checks != null && checks.current() && generation == sessionGeneration
                && !isAirplaneModePaused && !isWaitingForCellularNetwork && port == currentVerifierPort
                && vpnState == VPNState.CONNECTED && !stoppingCoreIntentionally && !userRequestedDisconnect;
    }

    private void evaluateTunnelHeartbeat(long generation, int verifierPort, boolean networkChanged) {
        long now = android.os.SystemClock.elapsedRealtime();
        if (!networkChanged && now - lastHeartbeatEvaluationTimeMs < HEARTBEAT_MIN_EVAL_INTERVAL_MS) {
            return;
        }
        if (networkChanged) {
            lastVerifiedTarget = 0;
            verifierTls = null;
            softHealAllActiveTunnelEnginesQuietly();
            if (!heartbeatStillCurrent(generation, verifierPort)) return;
        }
        lastHeartbeatEvaluationTimeMs = now;
        OpenVpnTunnelEngine nativeSession = selectedOpenVpn;
        if (nativeSession != null && nativeSession.recovering(PayloadStartup.now())) {
            // Let the authenticated control channel complete an in-place restart.
            // A fresh data proof is still required to leave DEGRADED.
            setConnectionPhase(ConnectionPhase.DEGRADED);
            return;
        }
        requestCoreStatsQuietly();
        if (!heartbeatStillCurrent(generation, verifierPort)) return;
        long currentDown = heartbeatTraffic.downlink;
        long currentUp = heartbeatTraffic.uplink;
        long downDelta = Math.max(0L, currentDown - lastHeartbeatDownlinkBytes);
        long upDelta = Math.max(0L, currentUp - lastHeartbeatUplinkBytes);
        lastHeartbeatDownlinkBytes = currentDown;
        lastHeartbeatUplinkBytes = currentUp;

        int stalledStreams = 0;
        for (LocalTunnelEngine engine : selectedRelays) {
            stalledStreams += engine.getStalledKeyExchangeCount();
        }
        boolean recentlyActive = !networkChanged && heartbeatTraffic.recentlyActive(
                now, ANTI_IDLE_QUIET_WINDOW_MS, consecutiveKeepAliveFailures.get());
        boolean oneWayBlackholeSuspected = !recentlyActive && downDelta == 0L
                && (upDelta >= LocalTunnelEngine.MIN_KEY_EXCHANGE_UPLINK_BYTES || stalledStreams >= 2);
        // A busy unrelated outbound must never clear a degraded selected route.
        if (recentlyActive && connectionPhase != ConnectionPhase.DEGRADED) return;

        // Idle links get a routed proof on the next pulse. Bound the delay
        // even under unrelated traffic. A failed check is never activity.
        boolean domainProbeOk = heartbeatProbe(verifierPort, generation, PROOF_TARGETS);
        if (!heartbeatStillCurrent(generation, verifierPort)) return;
        if (domainProbeOk) {
            consecutiveKeepAliveFailures.set(0);
            reconnectAttempts.set(0);
            if (connectionPhase == ConnectionPhase.DEGRADED) {
                setConnectionPhase(ConnectionPhase.CONNECTED);
                VortexLogManager.log("Health", "Keep-alive pulse succeeded — phase -> CONNECTED");
            }
            return;
        }

        if (isAirplaneModeActive(this)) {
            handleCellularNetworkLost(true);
            return;
        }
        if (!hasActiveUnderlyingNetwork()) {
            scheduleTransientNetworkLossGraceCheck();
            return;
        }

        SshTunnelEngine ssh = selectedSsh;
        if (ssh != null && (ssh.failure() == ErrorCode.SSH_AUTH_REJECTED
                || ssh.failure() == ErrorCode.SSH_HOST_KEY_MISMATCH)) {
            queueSessionFailure(generation);
            return;
        }
        if (nativeSession != null && nativeSession.recovering(PayloadStartup.now())) {
            setConnectionPhase(ConnectionPhase.DEGRADED);
            return;
        }
        int fails = consecutiveKeepAliveFailures.incrementAndGet();

        // Tier 1: Minor fluctuation (انقطاع خفيف) — single probe blip without a multi-stream blackhole.
        // Sustain and refresh the tunnel in-place without triggering a reconnect!
        if (fails == 1 && !oneWayBlackholeSuspected) {
            softHealAllActiveTunnelEnginesQuietly();
            return;
        }

        // Live traffic can justify a bounded grace period, never a successful
        // probe. Other routing rules can also contribute to tun-in counters.
        setConnectionPhase(ConnectionPhase.DEGRADED);
        if (allowTrafficGrace(fails, upDelta, downDelta, stalledStreams, networkChanged)) return;

        // Tier 2: Test if in-place zero-downtime soft-healing recovers the tunnel immediately.
        boolean softHealed = performZeroDowntimeSoftHeal(verifierPort, generation);
        if (!heartbeatStillCurrent(generation, verifierPort)) return;
        if (softHealed) {
            consecutiveKeepAliveFailures.set(0);
            reconnectAttempts.set(0);
            if (connectionPhase == ConnectionPhase.DEGRADED) {
                setConnectionPhase(ConnectionPhase.CONNECTED);
            }
            return;
        }

        if (nativeSession != null && nativeSession.recovering(PayloadStartup.now())) return;
        // Tier 3: Confirmed near-total disconnection (انقطاع شبه كلي) — trigger immediate single-flight reconnection!
        if (isNearTotalDisconnection(fails, upDelta, downDelta, stalledStreams, false) && !userRequestedDisconnect) {
            consecutiveKeepAliveFailures.set(0);
            triggerNearTotalDisconnectionReconnect(
                    "Confirmed near-total tunnel disconnection (fails=" + fails + ", upDelta=" + upDelta + ", downDelta=" + downDelta + ")");
        }
    }

    static boolean allowTrafficGrace(int failures, long up, long down, int stalled, boolean changed) {
        return !changed && failures < HEARTBEAT_RECONNECT_THRESHOLD && up > 0 && down > 0 && stalled == 0;
    }

    private void triggerNearTotalDisconnectionReconnect(String detail) {
        if (userRequestedDisconnect) return;
        long now = android.os.SystemClock.elapsedRealtime();
        if (lastNearTotalReconnectTimeMs != 0 && now - lastNearTotalReconnectTimeMs < 10_000L) {
            return;
        }
        synchronized (taskLock) {
            if (pendingReconnectTask != null && !pendingReconnectTask.isDone()) {
                return;
            }
            lastNearTotalReconnectTimeMs = now;
            reconnectAttempts.set(0);
        }
        VortexLogManager.log("Reconnect",
                "Near-total tunnel disconnection confirmed — reconnecting immediately (" + detail + ")");
        scheduleAutoReconnect(
                VortexLogManager.ErrorCode.REMOTE_TIMEOUT,
                detail,
                NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS
        );
    }

    private void cancelPendingNetworkLossGraceTask() {
        synchronized (taskLock) {
            lossTicket++;
            if (pendingNetworkLossGraceTask != null) {
                pendingNetworkLossGraceTask.cancel(false);
                pendingNetworkLossGraceTask = null;
            }
        }
    }

    private void scheduleTransientNetworkLossGraceCheck() {
        if (userRequestedDisconnect) return;
        if (isAirplaneModeActive(this)) {
            handleCellularNetworkLost(true);
            return;
        }
        synchronized (taskLock) {
            if (userRequestedDisconnect || terminalFailure || destroyed || reconnectScheduler.isShutdown()) return;
            if (pendingNetworkLossGraceTask != null && !pendingNetworkLossGraceTask.isDone()) {
                return;
            }
            // Sustain tunnel sockets in-place during brief cellular tower / LTE<->4G+ handoffs (انقطاع خفيف)
            pulseAllActiveTunnelEngines();
            long ticket = ++lossTicket;
            long generation = sessionGeneration;
            pendingNetworkLossGraceTask = reconnectScheduler.schedule(() -> {
                synchronized (taskLock) {
                    if (ticket != lossTicket) return;
                    pendingNetworkLossGraceTask = null;
                }
                if (userRequestedDisconnect || generation != sessionGeneration) return;
                if (isAirplaneModeActive(VortexVpnService.this)) {
                    handleCellularNetworkLost(true);
                    return;
                }
                if (!hasActiveUnderlyingNetwork()) {
                    // Network remained lost past the 3.5s grace window (انقطاع شبه كلي)
                    handleCellularNetworkLost(false);
                } else {
                    // A radio returning is not evidence that the tunnel has recovered.
                    if (vpnState == VPNState.CONNECTED) requestHeartbeatCheck(true);
                }
            }, TRANSIENT_NETWORK_LOSS_GRACE_MS, TimeUnit.MILLISECONDS);
        }
    }

    public boolean probeIpLiteralViaLocalSocks5(int socksPort, String ipLiteral, int port, int timeoutMs) {
        Socket sock = new Socket();
        synchronized (verifierLock) {
            if (verifierToken != null || activeVerifierSocket != null) return false;
            activeVerifierSocket = sock;
        }
        try {
            sock.connect(new InetSocketAddress("127.0.0.1", socksPort), Math.min(2000, timeoutMs));
            sock.setSoTimeout(timeoutMs);
            sock.setTcpNoDelay(true);
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            if (in.read() != 0x05 || in.read() != 0x00) return false;

            byte[] ipBytes = java.net.InetAddress.getByName(ipLiteral).getAddress();
            if (ipBytes.length != 4) return false;
            byte[] req = new byte[]{
                    0x05, 0x01, 0x00, 0x01,
                    ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3],
                    (byte) ((port >> 8) & 0xFF), (byte) (port & 0xFF)
            };
            out.write(req);
            out.flush();

            byte[] replyHdr = new byte[10];
            if (!readExact(in, replyHdr, 10) || replyHdr[0] != 0x05 || replyHdr[1] != 0x00) {
                return false;
            }
            String httpReq = "HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n";
            out.write(httpReq.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            StringBuilder statusLine = new StringBuilder();
            int b;
            while (statusLine.length() < 64 && (b = in.read()) != -1) {
                if (b == '\n') break;
                if (b != '\r') statusLine.append((char) b);
            }
            return statusLine.toString().startsWith("HTTP/1.");
        } catch (Exception e) {
            return false;
        } finally {
            synchronized (verifierLock) {
                if (activeVerifierSocket == sock) activeVerifierSocket = null;
            }
            closeSocketQuietly(sock);
        }
    }

    private void discardHeartbeatRoute(HeartbeatChecks owner) {
        if (owner == null) return;
        synchronized (verifierLock) {
            // Detach under the lock, close only the captured sockets off the
            // caller thread. STOP, screen and network callbacks can run on main.
            if (heartbeatRoute != null && heartbeatRoute.owner == owner) {
                HeartbeatChannel old = heartbeatRoute;
                heartbeatRoute = null;
                SocketCleanup.retire(old.wire, old.tls);
            }
            if (activeHeartbeat == owner) {
                Socket interrupted = activeVerifierSocket;
                activeHeartbeat = null;
                activeVerifierSocket = null;
                SocketCleanup.retire(interrupted, null);
            }
            verifierLock.notifyAll();
        }
    }

    private void stopKeepAliveHeartbeat() {
        HeartbeatChecks old;
        synchronized (taskLock) {
            old = heartbeatChecks;
            if (old != null) {
                old.close();
                heartbeatChecks = null;
            }
            if (keepAliveTask != null) {
                keepAliveTask.cancel(false);
                keepAliveTask = null;
            }
        }
        discardHeartbeatRoute(old);
    }

    private void cancelAutoReconnect() {
        synchronized (taskLock) {
            reconnectTicket++;
            if (pendingReconnectTask != null) {
                pendingReconnectTask.cancel(false);
                pendingReconnectTask = null;
            }
        }
    }

    public static long computeReconnectDelayMs(int attemptIndex, int jitterMs) {
        return computeReconnectDelayMs(attemptIndex, jitterMs, 0L);
    }

    public static long computeReconnectDelayMs(int attemptIndex, int jitterMs, long retryAfterMs) {
        long computed;
        if (attemptIndex <= 0) {
            computed = AUTO_RECONNECT_BASE_DELAY_MS + Math.max(0, jitterMs);
        } else {
            int clampedAttempt = Math.max(0, Math.min(attemptIndex, 6));
            long exponential = AUTO_RECONNECT_BASE_DELAY_MS * (1L << clampedAttempt);
            long capped = Math.min(exponential, AUTO_RECONNECT_MAX_DELAY_MS);
            computed = capped + Math.max(0, jitterMs);
        }
        return Math.max(computed, Math.min(retryAfterMs, AUTO_RECONNECT_MAX_DELAY_MS));
    }

    /**
     * V8 Turbo Reconnect Backoff schedule:
     * Starts at 1.5s (`1500ms`) for near-instant recovery after transient network drops,
     * scales up to a maximum cap of 30s (`30000ms`), and NEVER stops retrying until the user
     * manually disconnects (`userRequestedDisconnect == true`).
     */
    public static long computeV8TurboReconnectDelayMs(int attemptIndex, int jitterMs, long retryAfterMs) {
        long computed;
        if (attemptIndex <= 0) {
            computed = V8_TURBO_RECONNECT_BASE_DELAY_MS + Math.max(0, jitterMs);
        } else {
            int clampedAttempt = Math.max(0, Math.min(attemptIndex, 5));
            long exponential = V8_TURBO_RECONNECT_BASE_DELAY_MS * (1L << clampedAttempt);
            long capped = Math.min(exponential, V8_TURBO_RECONNECT_MAX_DELAY_MS);
            computed = capped + Math.max(0, jitterMs);
        }
        return Math.max(computed, Math.min(retryAfterMs, V8_TURBO_RECONNECT_MAX_DELAY_MS));
    }

    public static boolean isAirplaneModeActive(Context context) {
        if (context == null) return false;
        try {
            return android.provider.Settings.Global.getInt(
                    context.getContentResolver(),
                    android.provider.Settings.Global.AIRPLANE_MODE_ON,
                    0
            ) != 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public boolean hasActiveUnderlyingNetwork() {
        if (isAirplaneModeActive(this)) return false;
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm == null) return true;
            // Prioritize the system's active default data network first so Dual-SIM devices
            // (SIM 1 + SIM 2 both registered) never flip-flop between SIM networks every 5 seconds.
            Network activeDefault = cm.getActiveNetwork();
            if (activeDefault != null) {
                NetworkCapabilities activeCaps = cm.getNetworkCapabilities(activeDefault);
                if (activeCaps != null
                        && activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && activeCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    lastActiveNetwork = activeDefault;
                    return true;
                }
            }
            if (lastActiveNetwork != null) {
                NetworkCapabilities prevCaps = cm.getNetworkCapabilities(lastActiveNetwork);
                if (prevCaps != null
                        && prevCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && prevCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    return true;
                }
            }
            for (Network net : cm.getAllNetworks()) {
                if (net == null) continue;
                NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                if (caps != null
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    lastActiveNetwork = net;
                    return true;
                }
            }
            return false;
        } catch (Throwable ignored) {
            return true;
        }
    }

    public boolean isPausedForAirplaneMode() {
        return isAirplaneModePaused || connectionPhase == ConnectionPhase.PAUSED_AIRPLANE_MODE;
    }

    public boolean hasPendingReconnectAttempt() {
        synchronized (taskLock) {
            return pendingReconnectTask != null && !pendingReconnectTask.isDone();
        }
    }

    public void onAirplaneModeEvent(boolean airplaneOn) {
        handleAirplaneModeChanged(airplaneOn);
    }

    public void handleAirplaneModeChanged(boolean airplaneOn) {
        if (userRequestedDisconnect || terminalFailure || destroyed) return;
        if (lastHandledAirplaneMode != null && lastHandledAirplaneMode == airplaneOn) {
            return;
        }
        lastHandledAirplaneMode = airplaneOn;
        resetWatchdogDynamicBackoff();
        if (airplaneOn) {
            handleCellularNetworkLost(true, true);
        } else {
            isAirplaneModePaused = false;
            VortexLogManager.log("Network", MyApplication.getLocalizedString(this, R.string.log_airplane_mode_off_waiting_network));
            sendMessage(MyApplication.getLocalizedString(this, R.string.status_waiting_for_network));
            // On a real device, wait for the cellular modem to attach (NetworkCallback.onAvailable / watchdog)
            // before launching VortexCore so it doesn't immediately fail while cellular data is still offline.
            if (getBaseContext() != null && !hasActiveUnderlyingNetwork()) {
                isWaitingForCellularNetwork = true;
                setConnectionPhase(ConnectionPhase.WAITING_FOR_NETWORK);
            } else {
                triggerImmediateNetworkResume("Airplane mode toggled off — resuming immediately", true);
            }
        }
    }

    private void interruptRouteCheck() {
        // Capture references on this generation. Cleanup cannot target a
        // replacement verifier or SSH engine installed on the next reload.
        SocketCleanup.retire(activeVerifierSocket, null);
        SshTunnelEngine interrupted = selectedSsh;
        if (interrupted != null && vpnState != VPNState.CONNECTED) {
            AppDatabase.getIoExecutor().execute(interrupted::abortInFlightHandshake);
        }
    }

    private void handleCellularNetworkLost(boolean dueToAirplaneMode) {
        handleCellularNetworkLost(dueToAirplaneMode, false);
    }

    private void handleCellularNetworkLost(boolean dueToAirplaneMode, boolean forceEvenIfDisconnected) {
        if (userRequestedDisconnect || terminalFailure || destroyed) return;
        synchronized (vpnStateLock) {
            if (vpnState == VPNState.DISCONNECTED && !forceEvenIfDisconnected) return;
        }
        cancelPendingNetworkLossGraceTask();
        boolean wasAlreadyAirplanePaused = isAirplaneModePaused;
        isAirplaneModePaused = dueToAirplaneMode;
        isWaitingForCellularNetwork = true;
        lastVerifiedTarget = 0;
        resetWatchdogDynamicBackoff();
        stopKeepAliveHeartbeat();
        cancelAutoReconnect();
        interruptRouteCheck();
        LocalTunnelEngine.clearDnsCache();

        setConnectionPhase(dueToAirplaneMode
                ? ConnectionPhase.PAUSED_AIRPLANE_MODE
                : ConnectionPhase.WAITING_FOR_NETWORK);

        synchronized (vpnStateLock) {
            if (userRequestedDisconnect || destroyed || !isWaitingForCellularNetwork) return;
            isXrayConfigStale = false;
            if (vpnState != VPNState.DISCONNECTED) {
                if (vpnState != VPNState.STARTING_LIBXI) setStateRaw(VPNState.STARTING_LIBXI);
                // Only the state worker owns core teardown. A queued timer must
                // never stop a new generation after a fast network handoff.
                networkPausePending = true;
                vpnStateLock.notifyAll();
            }
        }

        if (dueToAirplaneMode) {
            String msg = MyApplication.getLocalizedString(this, R.string.status_airplane_mode_paused);
            sendMessage(msg);
            VortexLogManager.log("Network", MyApplication.getLocalizedString(this, R.string.log_airplane_mode_paused));
            if (!wasAlreadyAirplanePaused) {
                dispatchQuickPopupEvent(QuickPopupEvent.PAUSED_AIRPLANE_MODE, 0);
            }
        } else {
            String msg = MyApplication.getLocalizedString(this, R.string.status_network_lost_waiting);
            sendMessage(msg);
            VortexLogManager.log("Network", MyApplication.getLocalizedString(this, R.string.log_cellular_lost_paused));
        }
    }

    private void triggerImmediateNetworkResume(String detail) {
        triggerImmediateNetworkResume(detail, false);
    }

    private void triggerImmediateNetworkResume(String detail, boolean explicitAirplaneToggleOff) {
        if (userRequestedDisconnect || terminalFailure || destroyed) return;
        if (!explicitAirplaneToggleOff && isAirplaneModeActive(this)) return;
        cancelPendingNetworkLossGraceTask();
        boolean wasWaitingOrPaused = isAirplaneModePaused
                || isWaitingForCellularNetwork
                || connectionPhase == ConnectionPhase.PAUSED_AIRPLANE_MODE
                || connectionPhase == ConnectionPhase.WAITING_FOR_NETWORK;

        isAirplaneModePaused = false;
        isWaitingForCellularNetwork = false;
        resetWatchdogDynamicBackoff();
        LocalTunnelEngine.clearDnsCache();
        long remaining = recovery.remaining(PayloadStartup.now());
        if (remaining == 0) reconnectAttempts.set(0);
        cancelAutoReconnect();
        setConnectionPhase(ConnectionPhase.RECONNECTING);

        if (wasWaitingOrPaused) {
            sendMessage(MyApplication.getLocalizedString(this, R.string.status_network_restored_reconnecting));
            VortexLogManager.log("Network", MyApplication.getLocalizedString(this, R.string.log_network_restored_reconnecting));
            dispatchQuickPopupEvent(QuickPopupEvent.NETWORK_RESTORED_RESUMING, 0);
        }

        if (remaining > 0) {
            scheduleAutoReconnect(ErrorCode.NETWORK_CHANGED, "Waiting for server cooldown", remaining);
            return;
        }
        synchronized (vpnStateLock) {
            if (userRequestedDisconnect || destroyed || terminalFailure) return;
            networkPausePending = false;
            if (vpnState == VPNState.DISCONNECTED) {
                pendingCommand = Command.CONNECT;
                vpnStateLock.notifyAll();
            } else {
                if (vpnState != VPNState.STARTING_LIBXI && vpnState != VPNState.CONNECTED) {
                    setStateRaw(VPNState.STARTING_LIBXI);
                }
                isXrayConfigStale = true;
                vpnStateLock.notifyAll();
            }
        }
    }

    private void scheduleAutoReconnect(VortexLogManager.ErrorCode reason, String detail, long retryAfterMs) {
        scheduleAutoReconnect(reason, detail, retryAfterMs, false);
    }

    private void scheduleAutoReconnect(ErrorCode reason, String detail, long retryAfterMs, boolean payloadStartup) {
        if (userRequestedDisconnect || terminalFailure || destroyed) return;
        if (isAirplaneModeActive(this) || isAirplaneModePaused) {
            handleCellularNetworkLost(true);
            return;
        }
        if (!hasActiveUnderlyingNetwork() || isWaitingForCellularNetwork) {
            handleCellularNetworkLost(false);
            return;
        }
        synchronized (taskLock) {
            if (pendingReconnectTask != null && !pendingReconnectTask.isDone()) {
                return;
            }
            if (userRequestedDisconnect || terminalFailure || destroyed || isXrayConfigStale
                    || reconnectScheduler.isShutdown()) return;
            final long ticket = ++reconnectTicket;
            final long generation = sessionGeneration;
            int attempt = Math.max(0, reconnectAttempts.getAndIncrement());
            long delayMs;
            if (payloadStartup) {
                delayMs = PayloadStartup.reconnectDelay(attempt, jitterRandom.nextInt(200), retryAfterMs, reason);
            } else if (attempt == 0 && retryAfterMs == NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS) {
                delayMs = NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS;
            } else if (attempt == 0) {
                delayMs = Math.max(1050L, retryAfterMs);
            } else {
                delayMs = computeV8TurboReconnectDelayMs(attempt, jitterRandom.nextInt(400), retryAfterMs);
            }
            delayMs = Math.max(delayMs, recovery.remaining(PayloadStartup.now()));
            setConnectionPhase(ConnectionPhase.RECONNECTING);
            VortexLogManager.log("Reconnect",
                    "V8 Immortal Reconnect (" + detail + ") — attempt #" + (attempt + 1) + " in " + delayMs + "ms...");

            pendingReconnectTask = reconnectScheduler.schedule(() -> {
                if (!retryIsCurrent(ticket, generation)) return;
                if (isAirplaneModeActive(VortexVpnService.this) || !hasActiveUnderlyingNetwork()) {
                    handleCellularNetworkLost(isAirplaneModeActive(VortexVpnService.this));
                    return;
                }
                synchronized (vpnStateLock) {
                    if (!retryIsCurrent(ticket, generation)) return;
                    if (vpnState == VPNState.CONNECTED
                            || vpnState == VPNState.STARTING_LIBXI
                            || vpnState == VPNState.STOPPING_LIBXI
                            || vpnState == VPNState.ESTABLISHING_VPN) {
                        if (vpnState != VPNState.CONNECTED && vpnState != VPNState.STARTING_LIBXI) {
                            setStateRaw(VPNState.STARTING_LIBXI);
                        }
                        isXrayConfigStale = true;
                        vpnStateLock.notifyAll();
                    } else if (vpnState == VPNState.DISCONNECTED) {
                        pendingCommand = Command.CONNECT;
                        vpnStateLock.notifyAll();
                    }
                }
            }, delayMs, TimeUnit.MILLISECONDS);
        }
    }

    private boolean retryIsCurrent(long ticket, long generation) {
        return !userRequestedDisconnect && !terminalFailure && !destroyed && !isXrayConfigStale
                && !isAirplaneModePaused && !isWaitingForCellularNetwork
                && ticket == reconnectTicket && generation == sessionGeneration;
    }

    private void registerNetworkMonitor() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm == null) return;
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(@NonNull Network network) {
                    if (userRequestedDisconnect || terminalFailure || destroyed
                            || isAirplaneModeActive(VortexVpnService.this)) return;
                    cancelPendingNetworkLossGraceTask();

                    if (isAirplaneModePaused
                            || isWaitingForCellularNetwork
                            || connectionPhase == ConnectionPhase.PAUSED_AIRPLANE_MODE
                            || connectionPhase == ConnectionPhase.WAITING_FOR_NETWORK) {
                        lastActiveNetwork = network;
                        triggerImmediateNetworkResume("Cellular network available");
                        return;
                    }

                    // Duplicate network notifications must not reset a server cooldown.
                    if (recovery.remaining(PayloadStartup.now()) > 0 && hasPendingReconnectAttempt()) return;

                    // On Dual-SIM devices, ignore secondary SIM/IMS network callbacks when the primary active network is unchanged
                    Network prev = lastActiveNetwork;
                    if (prev != null && !prev.equals(network)) {
                        try {
                            NetworkCapabilities prevCaps = cm.getNetworkCapabilities(prev);
                            if (prevCaps != null
                                    && prevCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                                    && prevCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                                    && vpnState == VPNState.CONNECTED) {
                                return;
                            }
                        } catch (Exception ignored) {
                        }
                    }
                    lastActiveNetwork = network;

                    if (prev != null && !prev.equals(network)) {
                        LocalTunnelEngine.clearDnsCache();
                        reconnectAttempts.set(0);
                        cancelAutoReconnect();
                        synchronized (vpnStateLock) {
                            if (vpnState == VPNState.CONNECTED) {
                                if (vortexCoreProcess != null && vortexCoreProcess.isAlive()) {
                                    requestHeartbeatCheck(true);
                                } else {
                                    VortexLogManager.log("Network", "Network restored — reconnecting immediately...");
                                    isXrayConfigStale = true;
                                    vpnStateLock.notify();
                                }
                            } else if (connectionPhase == ConnectionPhase.RECONNECTING
                                    || connectionPhase == ConnectionPhase.DEGRADED
                                    || connectionPhase == ConnectionPhase.FAILED) {
                                triggerImmediateNetworkResume("Network switched while reconnecting");
                            }
                        }
                    } else if (connectionPhase == ConnectionPhase.RECONNECTING
                            || connectionPhase == ConnectionPhase.DEGRADED
                            || connectionPhase == ConnectionPhase.FAILED) {
                        // Network came back while waiting on a backoff timer: fire immediately!
                        triggerImmediateNetworkResume("Network restored during backoff");
                    }
                }

                @Override
                public void onLost(@NonNull Network network) {
                    if (userRequestedDisconnect) return;
                    if (network.equals(lastActiveNetwork) || !hasActiveUnderlyingNetwork()) {
                        LocalTunnelEngine.clearDnsCache();
                        if (isAirplaneModeActive(VortexVpnService.this)) {
                            handleCellularNetworkLost(true);
                        } else if (!hasActiveUnderlyingNetwork()) {
                            // Absorb brief radio blips (<3.5s) without killing VortexCore; only pause/reconnect if loss persists
                            scheduleTransientNetworkLossGraceCheck();
                        } else {
                            // Another underlying network is already active; soft-heal in-place without disconnecting
                            if (vpnState == VPNState.CONNECTED) requestHeartbeatCheck(true);
                        }
                    }
                }
            };
            cm.registerNetworkCallback(request, networkCallback);
        } catch (Exception e) {
            Log.w(TAG, "Failed to register network callback: " + e.getMessage());
        }
        try {
            if (getContentResolver() != null) {
                airplaneModeContentObserver = new android.database.ContentObserver(new Handler(Looper.getMainLooper())) {
                    @Override
                    public void onChange(boolean selfChange) {
                        boolean airplaneOn = isAirplaneModeActive(VortexVpnService.this);
                        handleAirplaneModeChanged(airplaneOn);
                    }
                };
                getContentResolver().registerContentObserver(
                        android.provider.Settings.Global.getUriFor(android.provider.Settings.Global.AIRPLANE_MODE_ON),
                        false,
                        airplaneModeContentObserver
                );
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to register airplane mode ContentObserver: " + t.getMessage());
        }
    }

    private void unregisterNetworkMonitor() {
        try {
            if (networkCallback != null) {
                ConnectivityManager cm = getSystemService(ConnectivityManager.class);
                if (cm != null) {
                    cm.unregisterNetworkCallback(networkCallback);
                }
                networkCallback = null;
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to unregister network callback: " + e.getMessage());
        }
        try {
            if (airplaneModeContentObserver != null && getContentResolver() != null) {
                getContentResolver().unregisterContentObserver(airplaneModeContentObserver);
                airplaneModeContentObserver = null;
            }
        } catch (Throwable ignored) {
        }
    }

    /** Plain binder snapshot for this connection only. Rendering uses the formatted message separately. */
    public static final class ConnectionNotices {
        public final String ssh;
        public final String proxy;
        public final boolean fromSshSession;

        private ConnectionNotices(String ssh, String proxy, boolean fromSshSession) {
            this.ssh = ssh;
            this.proxy = proxy;
            this.fromSshSession = fromSshSession;
        }
    }

    private ConnectionNotices selectedNotices() {
        // Consume account references at verification. A reconnect always supplies a new filter.
        RelayNoticeFilter filter = selectedNoticeFilter;
        selectedNoticeFilter = null;
        if (!allowSelectedNotices || userRequestedDisconnect || activeProtectedProfileExpired()) return null;
        boolean displayOnly = VortexLogManager.isProtectedSession() || selectedOpenVpn != null;
        SshTunnelEngine ssh = selectedSsh;
        CharSequence banner = ssh == null ? "" : ssh.getDisplayNotice();
        CharSequence proxy = "";
        for (LocalTunnelEngine relay : selectedRelays) {
            proxy = displayOnly && ssh == null ? relay.getVerifiedRelayGreeting(filter)
                    : relay.getVerifiedProxyDisplayNotice(ssh);
            if (proxy.length() != 0) break;
        }
        if (banner.length() == 0 && proxy.length() == 0) return null;
        if (ssh != null) {
            // A verified relay can supply the message if SSH did not send one.
            VortexLogManager.showVerifiedServerMessage(banner.length() > 0 ? banner : proxy);
        } else if (displayOnly) {
            VortexLogManager.showVerifiedRelayMessage(proxy);
        }
        // Do not export protected notices in a binder snapshot or a second popup.
        if (displayOnly) return null;
        return new ConnectionNotices(banner.toString(), proxy.toString(), ssh != null);
    }

    private void setStateRaw(VPNState newState) {
        if (destroyed) return;
        if (newState != VPNState.CONNECTED) VortexLogManager.endServerMessage();
        connectionNotices = newState == VPNState.CONNECTED ? selectedNotices() : null;
        Log.w(TAG, "state: " + newState.name());
        if (newState == VPNState.ESTABLISHING_VPN) {
            VortexLogManager.log("VPN", "Establishing VPN tunnel...");
        } else if (newState == VPNState.DISCONNECTED && userRequestedDisconnect) {
            VortexLogManager.log("VPN", "Disconnected");
        }

        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                new Handler(mainLooper).post(() -> {
                    synchronized (listeners) {
                        for (VPNStateListener listener : listeners) {
                            listener.onStateChanged(newState);
                        }
                    }
                });
            } else {
                synchronized (listeners) {
                    for (VPNStateListener listener : listeners) {
                        listener.onStateChanged(newState);
                    }
                }
            }
        } catch (Throwable ignored) {
            synchronized (listeners) {
                for (VPNStateListener listener : listeners) {
                    listener.onStateChanged(newState);
                }
            }
        }

        vpnState = newState;
        lastKnownStaticState = newState;
        if (newState == VPNState.DISCONNECTED) {
            activeSessionProfileKeys.clear();
        }
    }

    private void setState(VPNState newState) {
        synchronized (vpnStateLock) {
            setStateRaw(newState);
        }
    }

    private void sendMessage(String msg) {
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                new Handler(mainLooper).post(() -> {
                    synchronized (listeners) {
                        for (VPNStateListener listener : listeners) {
                            listener.onMessage(msg);
                        }
                    }
                });
            } else {
                synchronized (listeners) {
                    for (VPNStateListener listener : listeners) {
                        listener.onMessage(msg);
                    }
                }
            }
        } catch (Throwable ignored) {
            synchronized (listeners) {
                for (VPNStateListener listener : listeners) {
                    listener.onMessage(msg);
                }
            }
        }
    }

    private boolean hasBoundUiListeners() {
        synchronized (listeners) {
            return !listeners.isEmpty();
        }
    }

    public void dispatchQuickPopupEvent(QuickPopupEvent event, int attemptNumber) {
        if (event == null) return;
        boolean hasUi = hasBoundUiListeners();
        transitionNotificationService.notifyStateTransition(this, event, attemptNumber, hasUi);
        try {
            Looper mainLooper = Looper.getMainLooper();
            if (mainLooper != null) {
                new Handler(mainLooper).post(() -> {
                    synchronized (listeners) {
                        for (VPNStateListener listener : listeners) {
                            listener.onQuickPopupEvent(event, attemptNumber);
                        }
                    }
                });
            } else {
                synchronized (listeners) {
                    for (VPNStateListener listener : listeners) {
                        listener.onQuickPopupEvent(event, attemptNumber);
                    }
                }
            }
        } catch (Throwable ignored) {
            synchronized (listeners) {
                for (VPNStateListener listener : listeners) {
                    listener.onQuickPopupEvent(event, attemptNumber);
                }
            }
        }
    }

    private void updateCommand(Command command) {
        if (destroyed) return;
        if (command == Command.DISCONNECT) {
            userRequestedDisconnect = true;
            stoppingCoreIntentionally = true;
            isAirplaneModePaused = false;
            isWaitingForCellularNetwork = false;
            lastHandledAirplaneMode = null;
            stopVtxWatchdogTimer();
            stopKeepAliveHeartbeat();
            cancelPendingNetworkLossGraceTask();
            cancelAutoReconnect();
            final Socket verifierSock = activeVerifierSocket;
            final Process proc = vortexCoreProcess;
            final long stoppingGeneration = sessionGeneration;
            AppDatabase.getIoExecutor().execute(() -> {
                closeSocketQuietly(verifierSock);
                if (stoppingGeneration == sessionGeneration && userRequestedDisconnect) {
                    abortAllEnginesForDisconnect();
                }
                if (proc != null) {
                    try {
                        proc.destroyForcibly();
                    } catch (Throwable ignored) {
                    }
                }
            });
            synchronized (vpnStateLock) {
                isXrayConfigStale = false;
                mustDisconnectVpn = true;
                pendingCommand = Command.DISCONNECT;
                if (vpnState != VPNState.DISCONNECTED && vpnState != VPNState.STOPPING_VPN) {
                    setConnectionPhase(ConnectionPhase.DISCONNECTING);
                    setStateRaw(VPNState.STOPPING_VPN);
                }
                vpnStateLock.notifyAll();
            }
        } else {
            synchronized (vpnStateLock) {
                if (command == Command.CONNECT) {
                    if (vpnState != VPNState.DISCONNECTED && !userRequestedDisconnect) return;
                    // STOP must finish releasing the old TUN before a rapid
                    // START. Keep both intents instead of replacing teardown.
                    terminalFailure = false;
                    reconnectAttempts.set(0);
                    cancelAutoReconnect();
                }
                pendingCommand = command;
                vpnStateLock.notifyAll();
            }
        }
    }

    private void stopNotificationThread() {
        if (notificationThread != null) {
            try {
                notificationThread.interrupt();
                notificationThread.join(300);
                notificationThread = null;
            } catch (InterruptedException e) {
                Log.e(TAG, "stop notification thread interrupted", e);
            }
        }
    }

    private void startNotificationThread() {
        if (!getSystemService(PowerManager.class).isInteractive()) return;

        if (notificationThread != null) {
            stopNotificationThread();
        }

        notificationThread = new Thread(() -> {
            Log.d(TAG, "notification thread started");
            while (!Thread.interrupted()) {
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException e) {
                    break;
                }

                synchronized (vpnStateLock) {
                    if (vpnState == VPNState.DISCONNECTED) break;
                }

                updateNotification();
            }
            Log.d(TAG, "notification thread stopped");
        });
        notificationThread.start();
    }

    private void stopAllTunnelEngines() {
        stopKeepAliveHeartbeat();
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                try {
                    engine.stop();
                } catch (Exception e) {
                    Log.e(TAG, "Error stopping local tunnel engine", e);
                }
            }
            activeTunnelEngines.clear();
        }
        synchronized (activeSshEngines) {
            for (SshTunnelEngine engine : activeSshEngines) {
                try {
                    engine.stop();
                } catch (Exception e) {
                    Log.e(TAG, "Error stopping SSH tunnel engine", e);
                }
            }
            activeSshEngines.clear();
        }
        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
        if (ovpn != null) ovpn.stop();
        allowSelectedNotices = false;
        selectedNoticeFilter = null;
        activeProtectedExpiryMillis = 0L;
        connectionNotices = null;
        if (!destroyed) VortexLogManager.endServerMessage();
        selectedRelays = Collections.emptyList();
        selectedOpenVpn = null;
        selectedOpenVpnSlot = -1;
        selectedSsh = null;
    }

    @Override
    public void onCreate() {
        activeServiceInstance = this;
        Log.i(TAG, "on create");

        IntentFilter intentFilter = new IntentFilter();
        intentFilter.addAction(Intent.ACTION_SCREEN_ON);
        intentFilter.addAction(Intent.ACTION_SCREEN_OFF);
        intentFilter.addAction(Intent.ACTION_USER_PRESENT);
        intentFilter.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
        intentFilter.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);

        registerReceiver(screenReceiver, intentFilter);
        registerNetworkMonitor();

        stateThread = new Thread(this::runStateWorker, "Vortex-State");
        stateThread.start();
        super.onCreate();
    }

    private void runStateWorker() {
        try {
            Runnable work = () -> { };

            while (!destroyed) {
                stateWorkInProgress = true;
                try {
                    work.run();
                } finally {
                    stateWorkInProgress = false;
                }
                work = () -> { };

                synchronized (vpnStateLock) {
                    while (!destroyed && pendingCommand == Command.NONE && !mustDisconnectVpn
                            && !isXrayConfigStale && !networkPausePending && failedSession < 0) {
                        try {
                            vpnStateLock.wait();
                        } catch (InterruptedException e) {
                            Log.d(TAG, "vpnStateLock wait interrupted");
                            return;
                        }
                    }

                    if (destroyed) return;
                    if (pendingCommand == Command.DISCONNECT || mustDisconnectVpn) {
                        networkPausePending = false;
                        failedSession = -1;
                        if (pendingCommand != Command.CONNECT) pendingCommand = Command.NONE;
                        mustDisconnectVpn = false;
                        isXrayConfigStale = false;
                        isAirplaneModePaused = false;
                        isWaitingForCellularNetwork = false;
                        stopVtxWatchdogTimer();
                        stopKeepAliveHeartbeat();
                        cancelAutoReconnect();

                        if (vpnState == VPNState.DISCONNECTED) {
                            setConnectionPhase(ConnectionPhase.DISCONNECTED);
                            continue;
                        }

                        setConnectionPhase(ConnectionPhase.DISCONNECTING);
                        setStateRaw(VPNState.STOPPING_LIBXI);
                        work = () -> {
                            try {
                                stopVortexCore();

                                setState(VPNState.STOPPING_VPN);
                                stopVPN();

                                setConnectionPhase(ConnectionPhase.DISCONNECTED);
                                setState(VPNState.DISCONNECTED);
                            } finally {
                                releaseHandshakeWakeLock();
                                releaseSessionLocks();
                            }
                        };

                    } else if (pendingCommand == Command.CONNECT) {
                        pendingCommand = Command.NONE;
                        // Consume stale flag before starting since startVortexCore() will load the latest DB config;
                        // if another reload arrives while startVortexCore() is running, isXrayConfigStale will become true again.
                        isXrayConfigStale = false;
                        cancelAutoReconnect();

                        if (vpnState != VPNState.DISCONNECTED) continue;
                        userRequestedDisconnect = false;
                        stoppingCoreIntentionally = false;
                        isAirplaneModePaused = false;
                        isWaitingForCellularNetwork = false;
                        lastHandledAirplaneMode = null;
                        setConnectionPhase(ConnectionPhase.VALIDATING_CONFIG);
                        setStateRaw(VPNState.ESTABLISHING_VPN);

                        work = () -> connectAndVerify(true);
                    } else if (networkPausePending) {
                        networkPausePending = false;
                        failedSession = -1;
                        if (isWaitingForCellularNetwork || isAirplaneModePaused) {
                            work = this::stopVortexCore;
                        }
                    } else if (isXrayConfigStale) {
                        isXrayConfigStale = false;
                        cancelAutoReconnect();
                        if (userRequestedDisconnect) {
                            continue;
                        }
                        if (vpnState != VPNState.CONNECTED
                                && vpnState != VPNState.STARTING_LIBXI
                                && vpnState != VPNState.STOPPING_LIBXI
                                && vpnState != VPNState.ESTABLISHING_VPN) {
                            continue;
                        }

                        VortexLogManager.log("VPN", "Reconnecting tunnel...");
                        setConnectionPhase(ConnectionPhase.VALIDATING_CONFIG);
                        setStateRaw(VPNState.STARTING_LIBXI);
                        work = () -> connectAndVerify(false);
                    } else if (failedSession >= 0) {
                        long generation = failedSession;
                        failedSession = -1;
                        if (generation == sessionGeneration && vpnState == VPNState.CONNECTED
                                && !userRequestedDisconnect && !stoppingCoreIntentionally) {
                            cancelAutoReconnect();
                            setStateRaw(VPNState.STARTING_LIBXI);
                            work = () -> handleAuthOrVerificationFailure("Session ended");
                        }
                    }
                }
            }
        } finally {
            if (destroyed) {
                // Cleanup can close TLS sockets, wait for the core, or join IPC.
                // Keep all of that off Android's service callback thread.
                Thread.interrupted();
                stopVortexCore();
                closeVpnInterface();
                stopNotificationThread();
                releaseHandshakeWakeLock();
                releaseSessionLocks();
            }
        }
    }

    private boolean superseded() {
        synchronized (vpnStateLock) {
            return destroyed || userRequestedDisconnect || mustDisconnectVpn
                    || isXrayConfigStale || networkPausePending;
        }
    }

    private void connectAndVerify(boolean initial) {
        if (userRequestedDisconnect || destroyed) return;
        acquireHandshakeWakeLock(55_000L);
        try {
            if (initial) {
                startVtxWatchdogTimer();
                if (!startVPN()) {
                    if (destroyed || userRequestedDisconnect) return;
                    terminalFailure = true;
                    stopVPN();
                    setConnectionPhase(ConnectionPhase.FAILED);
                    setState(VPNState.DISCONNECTED);
                    return;
                }
            } else {
                stopVortexCore();
            }
            if (superseded()) return;
            setConnectionPhase(ConnectionPhase.STARTING_CORE);
            setState(VPNState.STARTING_LIBXI);
            if (isAirplaneModeActive(this) || !hasActiveUnderlyingNetwork()) {
                handleCellularNetworkLost(isAirplaneModeActive(this));
                return;
            }
            if (!startVortexCore()) {
                if (!superseded()) handleAuthOrVerificationFailure(initial ? "Core start failed" : "Core reload failed");
                return;
            }
            if (superseded()) return;
            setConnectionPhase(ConnectionPhase.CORE_READY);
            if (requiresTunnelVerification(currentCatchAllProtocol)) {
                setConnectionPhase(ConnectionPhase.VERIFYING_CONNECTIVITY);
                VortexLogManager.log("VPN", "Verifying tunnel internet connectivity...");
                if (!verifyTunnelConnectivity(currentVerifierPort)) {
                    if (!superseded()) handleAuthOrVerificationFailure("Tunnel verification failed");
                    return;
                }
            }
            if (superseded()) return;
            if (activeProtectedProfileExpired()) {
                handleAuthOrVerificationFailure("Protected profile expired");
                return;
            }
            markSelectedRelaysVerified();
            synchronized (vpnStateLock) {
                if (superseded() || isAirplaneModePaused || isWaitingForCellularNetwork) return;
                recovery.verified(selectedSsh == null ? null : selectedSsh.checkedHostKey());
                reconnectAttempts.set(0);
                cancelAutoReconnect();
                setConnectionPhase(ConnectionPhase.CONNECTED);
                setStateRaw(VPNState.CONNECTED);
            }
            sendMessage("");
            startKeepAliveHeartbeat();
            VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");
        } catch (RecoveryCooldown pending) {
            if (!superseded()) {
                scheduleAutoReconnect(ErrorCode.RATE_LIMITED, "Waiting for server cooldown",
                        recovery.remaining(PayloadStartup.now()));
            }
        } finally {
            releaseHandshakeWakeLock();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Log.i(TAG, "on start command");

        if (destroyed || intent == null) {
            return Service.START_NOT_STICKY;
        }

        String action = intent.getAction();
        if (ACTION_RELOAD.equals(action)) {
            synchronized (vpnStateLock) {
                lastStartId = startId;
                if (vpnState == VPNState.DISCONNECTED || userRequestedDisconnect || terminalFailure
                        || isAirplaneModePaused || isWaitingForCellularNetwork || isXrayConfigStale) {
                    return Service.START_NOT_STICKY;
                }
                // A manual reconnect supersedes an ordinary backoff immediately,
                // but must not defeat Retry-After or an authentication cooldown.
                // A profile change must be resolved on the worker. If it is
                // still the same route, its cooldown is checked before dialing.
                if (recovery.remaining(PayloadStartup.now()) > 0
                        && !intent.getBooleanExtra(EXTRA_CONFIG_UPDATED, false)) return Service.START_NOT_STICKY;
                cancelAutoReconnect();
                isXrayConfigStale = true;
                interruptRouteCheck();
                vpnStateLock.notifyAll();
            }
            return Service.START_NOT_STICKY;
        }

        if (ACTION_STOP.equals(action)) {
            lastStartId = startId;
            updateCommand(Command.DISCONNECT);
            return Service.START_NOT_STICKY;
        }

        boolean shouldStart = intent.getBooleanExtra("always-on", false)
                || ACTION_START.equals(action);

        if (shouldStart) {
            synchronized (vpnStateLock) {
                lastStartId = startId;
                if (vpnState != VPNState.DISCONNECTED && !userRequestedDisconnect) return Service.START_STICKY;
                VortexLogManager.clear();
                LocalTunnelEngine.clearDnsCache();
                updateCommand(Command.CONNECT);
            }
            return Service.START_STICKY;
        }

        return vpnState != VPNState.DISCONNECTED ? Service.START_STICKY : Service.START_NOT_STICKY;
    }

    private void updateNotification() {
        synchronized (vpnStateLock) {
            if (vpnState == VPNState.DISCONNECTED) return;
        }

        synchronized (ipcWriteLock) {
            if (ipcWriter != null) {
                try {
                    ipcWriter.write("stats\n".getBytes(StandardCharsets.US_ASCII));
                    ipcWriter.flush();
                } catch (IOException e) {
                    Log.e(TAG, "update notification ipc write", e);
                }
            }
        }
    }

    @SuppressLint("DefaultLocale")
    private void updateNotificationCallback(long up, long down) {
        synchronized (vpnStateLock) {
            if (vpnState == VPNState.DISCONNECTED) return;
        }

        long currentTime = System.currentTimeMillis();
        float elapsedSec = Math.max(0.001f, (currentTime - lastUpdate) / 1000f);
        float upSpeed = (float) (up - uplinkCounter) / elapsedSec;
        float downSpeed = (float) (down - downLinkCounter) / elapsedSec;

        if (upSpeed < 0) upSpeed = 0;
        if (downSpeed < 0) downSpeed = 0;

        lastUpdate = currentTime;
        uplinkCounter = up;
        downLinkCounter = down;

        String formatedUp = String.format("%.2f KB/s", (upSpeed / 1024f));
        if (upSpeed >= 1024 * 1024) formatedUp = String.format("%.2f MB/s", (upSpeed / 1024f / 1024f));
        String formatedDown = String.format("%.2f KB/s", (downSpeed / 1024f));
        if (downSpeed >= 1024 * 1024) formatedDown = String.format("%.2f MB/s", (downSpeed / 1024f / 1024f));

        String title = (connectedProxy != null && !connectedProxy.isEmpty())
                ? connectedProxy
                : getString(R.string.app_name);
        String speedText = "↑ " + formatedUp + "   ↓ " + formatedDown;
        long startMillis = sessionStartWallMillis > 0L ? sessionStartWallMillis : currentTime;

        Notification notification = buildSessionNotification(this, title, speedText, startMillis);
        NotificationManager notificationManager = getSystemService(NotificationManager.class);
        if (notificationManager != null) {
            notificationManager.notify(notificationID, notification);
        }
    }

    public static Notification buildSessionNotification(
            Context context,
            String title,
            String contentText,
            long sessionStartMillis
    ) {
        Intent intentMain = new Intent(context, MainActivity.class);
        PendingIntent contentPi = PendingIntent.getActivity(
                context,
                20,
                intentMain,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent intentReload = new Intent(context, VortexVpnService.class);
        intentReload.setAction(ACTION_RELOAD);
        PendingIntent reloadPi = PendingIntent.getService(
                context,
                30,
                intentReload,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent intentStop = new Intent(context, VortexVpnService.class);
        intentStop.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                context,
                31,
                intentStop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        long whenMillis = sessionStartMillis > 0L ? sessionStartMillis : System.currentTimeMillis();

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, "VortexVPNService")
                .setContentTitle(title != null && !title.isEmpty() ? title : context.getString(R.string.app_name))
                .setContentText(contentText)
                .setSubText(context.getString(R.string.vpn_connected_status))
                .setSmallIcon(R.drawable.baseline_vpn_key_24)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setWhen(whenMillis)
                .setShowWhen(true)
                .setUsesChronometer(true)
                .setContentIntent(contentPi)
                .addAction(R.drawable.baseline_refresh_24, context.getString(R.string.reconnect_action), reloadPi)
                .addAction(R.drawable.baseline_stop_24, context.getString(R.string.stop_action), stopPi);

        return builder.build();
    }

    private boolean startVPN() {
        Log.i(TAG, "start foreground");

        sessionStartWallMillis = System.currentTimeMillis();
        notificationID = NotificationID.getID();
        Notification initialNotification = buildSessionNotification(
                this,
                getString(R.string.vpn_starting),
                "↑ 0.00 KB/s   ↓ 0.00 KB/s",
                sessionStartWallMillis
        );
        startForeground(notificationID, initialNotification);

        startNotificationThread();
        lastUpdate = sessionStartWallMillis;
        uplinkCounter = 0;
        downLinkCounter = 0;
        updateNotificationCallback(0, 0);

        Intent intent = prepare(this);
        if (intent != null) {
            Log.e(TAG, "vpn not prepared");
            return false;
        }

        Builder vpnBuilder = new Builder();
        vpnBuilder.setMtu(1400);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Mark VPN as unmetered so Android 10+ never throttles background or screen-off VPN sockets
            vpnBuilder.setMetered(false);
        }
        vpnBuilder.addRoute("0.0.0.0", 0);
        vpnBuilder.addAddress("10.89.64.1", 32);

        boolean dnsAdded = false;
        try {
            List<String> managedDns = com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(this);
            for (String ip : managedDns) {
                if (ip != null && ip.trim().matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
                    vpnBuilder.addDnsServer(ip.trim());
                    dnsAdded = true;
                }
            }
            if (!dnsAdded && com.github.vortexvpn.database.DnsSettingsManager.getCurrentMode(this)
                    != com.github.vortexvpn.database.DnsSettingsManager.DnsMode.DEFAULT) {
                XrayDNS userDns = DNS.readDNSSettings(getFilesDir());
                if (userDns != null && userDns.servers != null) {
                    for (DNSServer s : userDns.servers) {
                        if (s == null || s.address == null) continue;
                        String addr = s.address.trim();
                        if (addr.startsWith("tcp://")) addr = addr.substring(6);
                        else if (addr.startsWith("udp://")) addr = addr.substring(6);
                        if (addr.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
                            vpnBuilder.addDnsServer(addr);
                            dnsAdded = true;
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Could not read user DNS for VpnService.Builder, using defaults", e);
        }
        if (!dnsAdded) {
            vpnBuilder.addDnsServer("8.8.8.8");
            vpnBuilder.addDnsServer("1.1.1.1");
        }

        if (PreferenceManager.getDefaultSharedPreferences(this).getBoolean("ipv6", false)) {
            Log.d(TAG, "ipv6 enabled");
            vpnBuilder.addAddress("fc00:8964::", 128);
            vpnBuilder.addRoute("[::]", 0);
        }

        SharedPreferences securePrefs = MyApplication.getSecureSharedPreferences(this);
        Set<String> apps = securePrefs != null
                ? securePrefs.getStringSet("APP_LIST", new HashSet<>())
                : new HashSet<>();
        boolean blacklist = PreferenceManager.getDefaultSharedPreferences(this).getString("split_tunnel_mode", "Blacklist").equals("Blacklist");
        String selfPkg = getPackageName();

        Log.i(TAG, "is blacklist: " + blacklist);
        for (String app : apps) {
            if (app == null || app.trim().isEmpty()) continue;
            // Never allow our own VPN package into Whitelist allowed applications to prevent TUN routing loops
            if (!blacklist && selfPkg.equals(app.trim())) {
                continue;
            }
            try {
                Log.i(TAG, "add app: " + app);
                if (blacklist) {
                    vpnBuilder.addDisallowedApplication(app);
                } else {
                    vpnBuilder.addAllowedApplication(app);
                }
            } catch (PackageManager.NameNotFoundException e) {
                Log.w(TAG, "package not found: " + app);
            }
        }

        if (blacklist) {
            try {
                vpnBuilder.addDisallowedApplication(selfPkg);
            } catch (PackageManager.NameNotFoundException ignored) {
            }
        }

        try {
            fileDescriptor = vpnBuilder.establish();
            return fileDescriptor != null;
        } catch (IllegalArgumentException | IllegalStateException | SecurityException unavailable) {
            // Permission may have been revoked between prepare() and establish().
            Log.e(TAG, "VPN interface unavailable");
            return false;
        }
    }

    /**
     * Resolves the absolute path to the dedicated Vortex VPN native core (`libvortexcore.so`).
     */
    public static String resolveVortexCoreBinaryPath(String nativeLibraryDir) {
        if (nativeLibraryDir == null || nativeLibraryDir.trim().isEmpty()) {
            return VORTEX_CORE_BINARY_NAME;
        }
        File vortexCore = new File(nativeLibraryDir, VORTEX_CORE_BINARY_NAME);
        if (vortexCore.exists()) {
            return vortexCore.getAbsolutePath();
        }
        return new File(nativeLibraryDir, VORTEX_CORE_BINARY_NAME).getAbsolutePath();
    }

    private void queueSessionFailure(long generation) {
        synchronized (vpnStateLock) {
            if (generation != sessionGeneration || vpnState != VPNState.CONNECTED
                    || userRequestedDisconnect || destroyed || terminalFailure || stoppingCoreIntentionally
                    || isAirplaneModePaused || isWaitingForCellularNetwork || isXrayConfigStale) return;
            failedSession = generation;
            vpnStateLock.notifyAll();
        }
    }

    private void handleAuthOrVerificationFailure(String detail) {
        if (userRequestedDisconnect || destroyed) return;
        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
        ErrorCode reason = activeProtectedProfileExpired() ? ErrorCode.PROTECTED_PROFILE_EXPIRED : setupFailure;
        LocalTunnelEngine rejected = rejectedOpenVpnRelay();
        if (rejected != null && (reason == null || reason.isRetryable())) {
            reason = rejected.getOpenVpnHandoffFailure();
        }
        SshTunnelEngine ssh = selectedSsh;
        ErrorCode protocolFailure = ovpn != null ? ovpn.failure() : (ssh != null ? ssh.failure() : null);
        if (protocolFailure != null && (reason == null
                || (reason.isRetryable() && !protocolFailure.isRetryable()))) {
            reason = protocolFailure;
        }
        if (reason == null) reason = ErrorCode.TUNNEL_VERIFICATION_FAILED;
        // stopVortexCore releases the selected relays and their Retry-After hints.
        PayloadStartup payload = selectedPayloadStartup();
        long retryAfterMs = payload == null ? 0L : payload.progress().retryAfter();
        if (rejected != null) retryAfterMs = Math.max(retryAfterMs, rejected.getPayloadRetryAfterMs());
        String checkedKey = ssh == null ? null : ssh.checkedHostKey();
        stopVortexCore();
        if (userRequestedDisconnect || destroyed) return;
        if (!recovery.retry(reason, checkedKey, retryAfterMs, PayloadStartup.now())) {
            terminalFailure = true;
            stopKeepAliveHeartbeat();
            cancelPendingNetworkLossGraceTask();
            cancelAutoReconnect();
            stopVPN();
            setConnectionPhase(ConnectionPhase.FAILED);
            setState(VPNState.DISCONNECTED);
            VortexLogManager.logError("VPN", reason, "Connection stopped");
            sendMessage(reason == ErrorCode.PROTECTED_PROFILE_EXPIRED
                    ? MyApplication.getLocalizedString(this, R.string.protected_profile_expired) : reason.name());
            return;
        }

        if (isAirplaneModeActive(this) || isAirplaneModePaused || !hasActiveUnderlyingNetwork() || isWaitingForCellularNetwork) {
            handleCellularNetworkLost(isAirplaneModeActive(this) || isAirplaneModePaused);
            return;
        }

        setState(VPNState.STARTING_LIBXI);
        sendMessage(reason.name());
        VortexLogManager.logError("VPN", reason, reason == ErrorCode.SSH_AUTH_REJECTED
                ? "Restoring verified session (" + recovery.authRetries() + "/" + ReconnectPolicy.MAX_AUTH_RETRIES + ")"
                : "Retrying connection");
        dispatchQuickPopupEvent(QuickPopupEvent.CONNECTION_FAILED_RETRYING, reconnectAttempts.get() + 1);
        scheduleAutoReconnect(reason, detail, retryAfterMs, payload != null);
    }

    @SuppressWarnings("BooleanMethodIsAlwaysInverted")
    private boolean startVortexCore() throws RecoveryCooldown {
        stoppingCoreIntentionally = false;
        final long generation = ++sessionGeneration;
        synchronized (verifierLock) {
            setupFailure = null;
            verifierUp = verifierDown = 0;
            verifierTls = null;
            heartbeatTraffic.reset();
            verifierToken = null;
        }
        JsonObject config;

        try {
            config = buildXrayConfig();
        } catch (RuntimeException | IOException e) {
            if (e instanceof com.github.vortexvpn.service.sharing.LockedProfileVault.ProtectedProfileUnavailable blocked) {
                setupFailure = blocked.expired ? ErrorCode.PROTECTED_PROFILE_EXPIRED : ErrorCode.PROTECTED_PROFILE_UNAVAILABLE;
            } else if (e instanceof LocalTunnelEngine.TunnelException) {
                setupFailure = ((LocalTunnelEngine.TunnelException) e).errorCode;
            } else if (setupFailure == null) {
                setupFailure = ErrorCode.CORE_EXITED;
            }
            Log.e(TAG, "Could not build core configuration");
            stopAllTunnelEngines();
            if (userRequestedDisconnect) {
                sendMessage("Could not build core configuration");
            }
            return false;
        }

        // The previous service can still be releasing an interrupted listener.
        String ipcPath = new File(getCacheDir(), "ipc-" + Integer.toHexString(System.identityHashCode(this))).getAbsolutePath();
        String coreBinaryPath = resolveVortexCoreBinaryPath(getApplicationInfo().nativeLibraryDir);

        ProcessBuilder builder = new ProcessBuilder()
                .redirectErrorStream(true)
                .redirectOutput(new File("/dev/null"))
                .directory(getFilesDir())
                .command(coreBinaryPath);
        Map<String, String> env = builder.environment();
        env.put("IPC_PATH", ipcPath);
        env.put("XRAY_LOCATION_ASSET", getFilesDir().getAbsolutePath());
        List<String> effectiveDns = com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(this);
        if (effectiveDns != null && !effectiveDns.isEmpty()) {
            env.put("VORTEX_DNS_SERVERS", String.join(",", effectiveDns));
        }
        env.put("VORTEX_NETWORK_TYPE", detectActiveNetworkTransportType());

        LocalSocket peer = null;
        File socketFile = new File(ipcPath);
        try (LocalSocket listener = new LocalSocket(LocalSocket.SOCKET_STREAM)) {
            // The service serializes core startup. Remove a socket left by a previous process.
            if (socketFile.exists() && !socketFile.delete()) {
                throw new IOException("Could not replace stale IPC socket");
            }
            listener.bind(new LocalSocketAddress(ipcPath, LocalSocketAddress.Namespace.FILESYSTEM));
            listener.setSoTimeout(15000);
            LocalServerSocket server = new LocalServerSocket(listener.getFileDescriptor());
            if (destroyed || userRequestedDisconnect) throw new IOException("Service stopped");
            vortexCoreProcess = builder.start();
            if (destroyed || userRequestedDisconnect) throw new IOException("Service stopped");
            peer = server.accept();
            peer.setSoTimeout(0);
            peer.setFileDescriptorsForSend(new FileDescriptor[]{fileDescriptor.getFileDescriptor()});
            synchronized (ipcWriteLock) {
                ipcWriter = peer.getOutputStream();
                ipcWriter.write(0); // One marker byte accompanies the TUN descriptor.
                ipcWriter.flush();
                peer.setFileDescriptorsForSend(null);
            }
            // The child reads stdin after receiving the TUN descriptor. EOF completes the JSON.
            try (BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(
                    vortexCoreProcess.getOutputStream(), StandardCharsets.UTF_8))) {
                new Gson().toJson(config, writer);
            }
        } catch (IOException | RuntimeException e) {
            if (peer != null) {
                try {
                    peer.close();
                } catch (IOException ignored) {
                }
            }
            ipcWriter = null;
            if (vortexCoreProcess != null) vortexCoreProcess.destroyForcibly();
            stopAllTunnelEngines();
            Log.e(TAG, "Core configuration handoff failed");
            sendMessage("Core configuration handoff failed");
            return false;
        } finally {
            socketFile.delete();
            com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.sanitizeOutboundSecrets(config);
        }

        LocalSocket finalSocket = peer;
        ipcThread = new Thread(() -> {
            ipcLoop(finalSocket, generation);
            if (generation != sessionGeneration) return;

            synchronized (vpnStateLock) {
                if (generation != sessionGeneration || stoppingCoreIntentionally || userRequestedDisconnect
                        || vpnState != VPNState.CONNECTED || isAirplaneModePaused || isWaitingForCellularNetwork) return;
                if (setupFailure == null) setupFailure = ErrorCode.CORE_EXITED;
                queueSessionFailure(generation);
            }
        });
        ipcThread.start();

        return true;
    }

    private void ipcLoop(LocalSocket socket, long generation) {
        ConnectivityManager connectivityManager = getSystemService(ConnectivityManager.class);

        try {
            InputStream reader = socket.getInputStream();

            Scanner scanner = new Scanner(reader);

            while (scanner.hasNextLine() && generation == sessionGeneration) {
                String line = scanner.nextLine();
                String[] splits = line.split(" ");

                switch (splits[0]) {
                    case "ping":
                    case "pong":
                        break;
                    case "protect":
                        FileDescriptor[] fds = socket.getAncillaryFileDescriptors();
                        boolean protectedFd = false;
                        try {
                            if (fds != null && fds.length == 1) {
                                // dup refers to the same socket, without Android hidden-API reflection.
                                try (ParcelFileDescriptor copy = ParcelFileDescriptor.dup(fds[0])) {
                                    protectedFd = protect(copy.getFd());
                                }
                            }
                        } finally {
                            if (fds != null) for (FileDescriptor fd : fds) {
                                try { Os.close(fd); } catch (ErrnoException ignored) { }
                            }
                        }
                        if (splits.length != 2) throw new IOException("Malformed protect request");
                        String ack = protectedFd ? "protect_ack " : "protect_failed ";
                        synchronized (ipcWriteLock) {
                            if (generation != sessionGeneration) return;
                            ipcWriter.write((ack + splits[1] + "\n").getBytes(StandardCharsets.US_ASCII));
                            ipcWriter.flush();
                        }
                        break;
                    case "ovpn_event":
                        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
                        if (generation == sessionGeneration && ovpn != null && splits.length == 3 && Integer.parseInt(splits[1]) == selectedOpenVpnSlot) {
                            ovpn.acceptEvent(splits[2]);
                            if (ovpn.failure() != null) {
                                synchronized (verifierLock) {
                                    if (generation != sessionGeneration || ovpn != selectedOpenVpn) return;
                                    closeSocketQuietly(activeVerifierSocket);
                                    verifierLock.notifyAll();
                                }
                                String detail = "Native session ended";
                                if (ovpn.failure() == ErrorCode.REMOTE_TIMEOUT
                                        || ovpn.failure() == ErrorCode.OPENVPN_TRANSPORT_FAILED) {
                                    // The relay already reported the HTTP status. A later socket
                                    // close or native timeout must not replace that diagnosis.
                                    if (rejectedOpenVpnRelay() != null) {
                                        queueSessionFailure(generation);
                                        break;
                                    }
                                    for (LocalTunnelEngine relay : selectedRelays) {
                                        String hint = relay.onOpenVpnStartupFailure();
                                        if (hint != null) {
                                            detail = hint;
                                            break;
                                        }
                                    }
                                }
                                VortexLogManager.logError("OpenVPN", ovpn.failure(), detail);
                                queueSessionFailure(generation);
                            }
                        }
                        break;
                    case "find_process":
                        Pattern re = Pattern.compile("find_process (tcp|udp) ([0-9a-z.:]+) (\\d+) ([0-9a-z.:]+) (\\d+)");
                        Matcher matcher = re.matcher(line);
                        if (!matcher.matches()) {
                            Log.e(TAG, "Invalid find_process request");
                            break;
                        }

                        String network = matcher.group(1);
                        String localAddress = matcher.group(2);
                        int localPort = Integer.parseInt(Objects.requireNonNull(matcher.group(3)));
                        String remoteAddress = matcher.group(4);
                        int remotePort = Integer.parseInt(Objects.requireNonNull(matcher.group(5)));

                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                int protocol = "tcp".equals(network) ? OsConstants.IPPROTO_TCP : OsConstants.IPPROTO_UDP;
                                int ownerUid = connectivityManager.getConnectionOwnerUid(protocol, new InetSocketAddress(localAddress, localPort), new InetSocketAddress(remoteAddress, remotePort));
                                Log.d(TAG, "find_process_resp: " + ownerUid);

                                synchronized (ipcWriteLock) {
                                    ipcWriter.write(("find_process_resp " + ownerUid + "\n").getBytes(StandardCharsets.US_ASCII));
                                    ipcWriter.flush();
                                }
                            } else {
                                throw new UnsupportedOperationException("getConnectionOwnerUid requires android 10");
                            }
                        } catch (SecurityException | IllegalArgumentException | UnsupportedOperationException e) {
                            Log.e(TAG, "getConnectionOwnerUid failed");

                            synchronized (ipcWriteLock) {
                                ipcWriter.write("find_process_resp -1\n".getBytes(StandardCharsets.US_ASCII));
                                ipcWriter.flush();
                            }
                        }
                        break;

                    case "stats_resp":
                        long up = Long.parseLong(splits[1]);
                        long down = Long.parseLong(splits[2]);
                        if (splits.length == 5) synchronized (verifierLock) {
                            if (generation != sessionGeneration) return;
                            verifierUp = Long.parseLong(splits[3]);
                            verifierDown = Long.parseLong(splits[4]);
                            heartbeatTraffic.update(up, down, verifierUp, verifierDown, android.os.SystemClock.elapsedRealtime());
                            verifierLock.notifyAll();
                        }
                        updateNotificationCallback(up, down);
                        break;
                }
            }

            scanner.close();
            Log.i(TAG, "protect loop exit");
        } catch (Exception e) {
            Log.e(TAG, "IPC connection closed unexpectedly");
        } finally {
            synchronized (ipcWriteLock) {
                if (generation == sessionGeneration) ipcWriter = null;
            }
            try { socket.close(); } catch (IOException ignored) { }
        }
    }

    private void stopVortexCore() {
        synchronized (coreProcessLock) {
            stoppingCoreIntentionally = true;
            ++sessionGeneration;
            synchronized (verifierLock) {
                verifierToken = null;
                closeSocketQuietly(activeVerifierSocket);
                verifierLock.notifyAll();
            }
            abortAllEnginesForDisconnect();
            stopAllTunnelEngines();
            try {
                synchronized (ipcWriteLock) {
                    if (ipcWriter != null) {
                        ipcWriter.write("stop\n".getBytes(StandardCharsets.US_ASCII));
                        ipcWriter.flush();
                    }
                }
            } catch (Exception e) {
                Log.e(TAG, "ipc write stop", e);
            }

            try {
                if (vortexCoreProcess != null) {
                    if (!vortexCoreProcess.waitFor(250, TimeUnit.MILLISECONDS)) {
                        vortexCoreProcess.destroyForcibly();
                        vortexCoreProcess.waitFor(250, TimeUnit.MILLISECONDS);
                    }
                }
                if (ipcThread != null) ipcThread.join(250);
            } catch (InterruptedException e) {
                if (vortexCoreProcess != null) vortexCoreProcess.destroyForcibly();
                Thread.currentThread().interrupt();
            }

            vortexCoreProcess = null;
            ipcWriter = null;
            ipcThread = null;
        }
    }

    private void closeVpnInterface() {
        try {
            if (fileDescriptor != null) {
                fileDescriptor.close();
            }
        } catch (IOException e) {
            Log.e(TAG, "close tun fd", e);
        }
        fileDescriptor = null;
    }

    private void stopVPN() {
        stopVtxWatchdogTimer();
        stopAllTunnelEngines();
        closeVpnInterface();
        stopNotificationThread();
        releaseSessionLocks();
        if (destroyed) return;
        stopForeground(STOP_FOREGROUND_REMOVE);
        int startId;
        synchronized (vpnStateLock) {
            if (pendingCommand == Command.CONNECT) return;
            startId = lastStartId;
        }
        stopSelf(startId);
    }

    private String detectActiveNetworkTransportType() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null) {
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                            return "ethernet";
                        }
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            return "wifi";
                        }
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                            return "cellular";
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "wifi";
    }

    @Override
    public void onRevoke() {
        Log.i(TAG, "on revoke");
        // Android has already withdrawn the VPN grant. Cancel timers and
        // a queued START immediately, including while a handshake is blocked.
        updateCommand(Command.DISCONNECT);
    }

    private boolean activeProtectedProfileExpired() {
        long expiresAt = activeProtectedExpiryMillis;
        return expiresAt > 0L
                && com.github.vortexvpn.service.sharing.SecureTimeKeeper.isExpiredReadOnly(this, expiresAt, 0L);
    }

    private void noteProtectedProfileUse(String configJson) {
        if (!com.github.vortexvpn.service.sharing.LockedProfileVault.isLockedConfig(configJson)) return;
        VortexLogManager.setProtectedSessionLogging(true);
        long expiresAt = com.github.vortexvpn.service.sharing.LockedProfileVault.getExpirationTimestamp(configJson);
        if (expiresAt > 0L && (activeProtectedExpiryMillis == 0L || expiresAt < activeProtectedExpiryMillis)) {
            activeProtectedExpiryMillis = expiresAt;
            if (activeProtectedProfileExpired()) {
                setupFailure = ErrorCode.PROTECTED_PROFILE_EXPIRED;
                throw new IllegalStateException("Protected profile expired");
            }
        }
    }

    private <T> T parseSessionProfile(Gson gson, String configJson, java.lang.reflect.Type type) {
        noteProtectedProfileUse(configJson);
        return com.github.vortexvpn.service.sharing.LockedProfileVault.unsealAndParseWithGson(this, gson, configJson, type);
    }

    private Outbound<?> parseSessionOutbound(Gson gson, Proxy proxy) {
        noteProtectedProfileUse(proxy.config);
        return parseTypedOutbound(this, gson, proxy.protocol, proxy.config);
    }

    private Proxy resolveProxyGroup(String label, String subscription, List<Pair<String, String>> visited) {
        Log.d(TAG, "Resolving proxy group");

        if (visited.contains(new Pair<>(label, subscription))) {
            StringBuilder sb = new StringBuilder(getString(R.string.proxy_group_cycle));
            sb.append("\n");
            sb.append(visited.get(0).first).append(" (").append(visited.get(0).second).append(")");
            for (int i = 1; i < visited.size(); i++) {
                sb.append(" -> ").append(visited.get(i).first).append(" (").append(visited.get(i).second).append(")");
            }
            sb.append(" -> ").append(label).append(" (").append(subscription).append(")");
            throw new IllegalStateException(sb.toString());
        }

        Proxy proxy = AppDatabase.getInstance().proxyDao().find(label, subscription);

        if (proxy == null) {
            throw new IllegalArgumentException(String.format(Locale.ROOT, getString(R.string.proxy_group_not_found), visited.get(visited.size() - 1).first, label));
        }

        activeSessionProfileKeys.add(toProfileKey(proxy.label, proxy.subscription));
        if (!proxy.protocol.equals("proxy-group")) {
            return proxy;
        }

        Gson gson = new Gson();
        Outbound<ProxyGroupSettings> proxyGroupSettings = parseSessionProfile(gson, proxy.config, new TypeToken<Outbound<ProxyGroupSettings>>() {
        }.getType());

        if (proxyGroupSettings.settings.proxies.isEmpty()) {
            throw new IllegalStateException(getString(R.string.proxy_group_empty) + label + " (" + subscription + ")");
        }

        LabelSubscription selected = proxyGroupSettings.settings.selected;
        LabelSubscription found = proxyGroupSettings.settings.proxies.get(0);

        for (LabelSubscription proxyChain : proxyGroupSettings.settings.proxies) {
            if (proxyChain.subscription == null || proxyChain.label == null || selected == null || selected.label == null || selected.subscription == null) {
                continue;
            }
            if (proxyChain.label.equals(selected.label) && proxyChain.subscription.equals(selected.subscription)) {
                found = new LabelSubscription(proxyChain.label, proxyChain.subscription);
                break;
            }
        }

        visited.add(new Pair<>(label, subscription));
        return resolveProxyGroup(found.label, found.subscription, visited);
    }

    private static final class RecoveryCooldown extends Exception {}

    private JsonObject buildXrayConfig() throws IOException, RecoveryCooldown {
        stopAllTunnelEngines();
        VortexLogManager.setProtectedSessionLogging(false);

        Gson gson = new GsonBuilder().setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE).create();

        Config config = new Config();
        config.inbounds = new ArrayList<>();
        config.outbounds = new ArrayList<>();

        SharedPreferences preferences = PreferenceManager.getDefaultSharedPreferences(this);
        config.log.loglevel = preferences.getString("log_level", "warning");

        try {
            Policy policy = new Policy();
            policy.system = new SystemPolicy();
            policy.system.statsInboundDownlink = true;
            policy.system.statsInboundUplink = true;
            policy.levels.put("0", new LevelPolicy());
            config.policy = policy;
            config.stats = new JsonObject();

            Inbound inbound = new Inbound();
            inbound.tag = "tun-in";
            inbound.listen = "127.0.0.1";
            inbound.port = 18964;
            inbound.protocol = "tun";
            inbound.sniffing = new Sniffing();
            inbound.sniffing.enabled = preferences.getBoolean("sniffing", true);
            inbound.sniffing.destOverride = List.of("http", "tls");
            inbound.sniffing.routeOnly = preferences.getBoolean("sniffing_route_only", true);
            inbound.settings = new HashMap<>();
            inbound.settings.put("name", "xray0");
            inbound.settings.put("MTU", 1400);
            config.inbounds.add(inbound);

            SharedPreferences sp = MyApplication.getSecureSharedPreferences(this);
            String selectedLabel = sp != null ? sp.getString("SELECTED_LABEL", "No Proxy (Bypass Mode)") : "No Proxy (Bypass Mode)";
            String selectedSubscription = sp != null ? sp.getString("SELECTED_SUBSCRIPTION", "none") : "none";
            Proxy catchAll = AppDatabase.getInstance().proxyDao().find(selectedLabel, selectedSubscription);
            if (catchAll == null) {
                catchAll = AppDatabase.getInstance().proxyDao().find("No Proxy (Bypass Mode)", "none");
            }

            if (catchAll != null) noteProtectedProfileUse(catchAll.config);
            currentCatchAllProtocol = (catchAll != null && catchAll.protocol != null) ? catchAll.protocol : "";
            currentVerifierPort = 0;
            boolean useTunnelDns = requiresTunnelVerification(currentCatchAllProtocol);
            if (useTunnelDns) config.inbounds.add(createVerifierInbound());

            config.dns = DNS.readDNSSettings(getFilesDir());
            config.dns.queryStrategy = preferences.getBoolean("ipv6", false) ? "UseIP" : "UseIPv4";
            if (config.dns.hosts == null) {
                config.dns.hosts = new HashMap<>();
            }
            List<String> managedDnsIps = com.github.vortexvpn.database.DnsSettingsManager.getEffectiveServers(this);
            if (!managedDnsIps.isEmpty()) {
                config.dns.servers = new ArrayList<>();
                for (String ip : managedDnsIps) {
                    if (ip == null || ip.trim().isEmpty()) continue;
                    DNSServer srv = new DNSServer();
                    srv.address = useTunnelDns ? ("tcp://" + ip.trim()) : ip.trim();
                    srv.port = 53;
                    srv.tag = "dns-out";
                    config.dns.servers.add(srv);
                }
            } else if (config.dns.servers == null || config.dns.servers.isEmpty()) {
                config.dns.servers = new ArrayList<>();
                DNSServer defaultDns = new DNSServer();
                defaultDns.address = useTunnelDns ? "tcp://1.1.1.1" : "1.1.1.1";
                defaultDns.port = 53;
                defaultDns.tag = "dns-out";
                config.dns.servers.add(defaultDns);
            } else {
                for (DNSServer server : config.dns.servers) {
                    if (server == null) continue;
                    if (server.port <= 0) {
                        server.port = 53;
                    }
                    if (server.tag == null || server.tag.trim().isEmpty()) {
                        server.tag = "dns-out";
                    }
                    if (useTunnelDns && server.address != null) {
                        String addr = server.address.trim();
                        if (addr.startsWith("udp://")) {
                            addr = addr.substring(6).trim();
                        }
                        if (addr.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
                            server.address = "tcp://" + addr;
                        }
                    }
                }
            }

            List<RoutingRule> rules = Rules.readRules(getFilesDir());
            if (rules == null) {
                rules = new ArrayList<>();
            }

            // Ensure port 53 DNS traffic from tun-in is intercepted by Built-in DNS Server to prevent DNS leaks,
            // while scoping the rule strictly to "tun-in" so Xray's internal app/dns ("dns-out") never loops into Built-in DNS Server.
            RoutingRule existingDnsRule = null;
            for (RoutingRule r : rules) {
                if ("Built-in DNS Server".equals(r.outboundLabel) || "53".equals(r.port)) {
                    existingDnsRule = r;
                    if ("Built-in DNS Server".equals(r.outboundLabel)
                            && (r.inboundTag == null || r.inboundTag.isEmpty())) {
                        r.inboundTag = List.of("tun-in");
                    }
                    break;
                }
            }
            if (existingDnsRule != null) {
                rules.remove(existingDnsRule);
            } else if (AppDatabase.getInstance().proxyDao().find("Built-in DNS Server", "none") != null) {
                existingDnsRule = new RoutingRule();
                existingDnsRule.inboundTag = List.of("tun-in");
                existingDnsRule.port = "53";
                existingDnsRule.network = "tcp,udp";
                existingDnsRule.outboundLabel = "Built-in DNS Server";
                existingDnsRule.outboundSubscription = "none";
            }

            config.routing = new Routing();
            config.routing.rules = rules;

            String leakProtectionMode = preferences.getString("leak_protection_mode", "Disabled");
            Log.d(TAG, "leak protection mode " + leakProtectionMode);
            if (!"Disabled".equals(leakProtectionMode)) {
                RoutingRule leakProtectionRule = new RoutingRule();
                leakProtectionRule.inboundTag = List.of("tun-in");
                leakProtectionRule.process = List.of("-1");
                leakProtectionRule.network = "tcp,udp";

                if ("Block".equals(leakProtectionMode)) {
                    leakProtectionRule.outboundLabel = "Block";
                    leakProtectionRule.outboundSubscription = "none";
                } else if ("Direct".equals(leakProtectionMode)) {
                    leakProtectionRule.outboundLabel = "No Proxy (Bypass Mode)";
                    leakProtectionRule.outboundSubscription = "none";
                }

                rules.add(0, leakProtectionRule);
            }

            // Place dnsRule BEFORE leakProtectionRule so Android netd (UID -1/0/1051) port 53 queries on tun-in
            // always reach Built-in DNS Server instead of being dropped by leakProtectionRule.
            if (existingDnsRule != null) {
                rules.add(0, existingDnsRule);
            }

            if (currentVerifierPort > 0 && useTunnelDns) {
                RoutingRule verifierRule = new RoutingRule();
                verifierRule.inboundTag = List.of("verifier-in");
                verifierRule.outboundLabel = catchAll.label;
                verifierRule.outboundSubscription = catchAll.subscription;
                rules.add(0, verifierRule);
            }

            // Highest priority rule: route Xray's internal app/dns ("dns-out") queries directly through the catchAll tunnel.
            if (useTunnelDns) {
                RoutingRule dnsOutRule = new RoutingRule();
                dnsOutRule.inboundTag = List.of("dns-out");
                dnsOutRule.outboundLabel = catchAll.label;
                dnsOutRule.outboundSubscription = catchAll.subscription;
                rules.add(0, dnsOutRule);
            }

            HashSet<Long> proxyIds = new HashSet<>();

            for (RoutingRule rule : rules) {
                Proxy ruleProxy = AppDatabase.getInstance().proxyDao().find(rule.outboundLabel, rule.outboundSubscription);
                if (ruleProxy == null) {
                    ruleProxy = AppDatabase.getInstance().proxyDao().find("No Proxy (Bypass Mode)", "none");
                }
                long id = ruleProxy.id;
                Log.d(TAG, "Adding outbound #" + id);
                proxyIds.add(id);

                rule.outboundTag = String.format(Locale.ROOT, "#%d %s (%s)", id, ruleProxy.label, ruleProxy.subscription);
                if (rule.domain != null && rule.domain.isEmpty()) rule.domain = null;
                if (rule.ip != null && rule.ip.isEmpty()) rule.ip = null;
                if (rule.port != null && rule.port.isEmpty()) rule.port = null;
                if (rule.protocol != null && rule.protocol.isEmpty()) rule.protocol = null;
                if (rule.process != null && rule.process.isEmpty()) rule.process = null;
                if (rule.inboundTag != null && rule.inboundTag.isEmpty()) rule.inboundTag = null;

                if (rule.process != null) {
                    List<String> uids = new ArrayList<>();
                    for (String pkg : rule.process) {
                        if ("-1".equals(pkg)) {
                            uids.add("-1");
                            continue;
                        }
                        try {
                            int uid = getPackageManager().getPackageUid(pkg, 0);
                            uids.add(String.valueOf(uid));
                        } catch (PackageManager.NameNotFoundException e) {
                            Log.w(TAG, "package not found for routing rule: " + pkg);
                        }
                    }
                    rule.process = uids;
                }
                if (rule.process != null && rule.process.isEmpty()) rule.process = null;

                rule.outboundLabel = null;
                rule.outboundSubscription = null;
                rule.label = null;
            }

            connectedProxy = Objects.requireNonNullElse(catchAll.label, "null");
            activeSessionProfileKeys.clear();
            activeSessionProfileKeys.add(toProfileKey(catchAll.label, catchAll.subscription));
            VortexLogManager.log("VPN", "Selected profile loaded");

            ArrayList<Long> proxyIdsList = new ArrayList<>(proxyIds);
            proxyIdsList.remove(catchAll.id);
            proxyIdsList.add(0, catchAll.id);

            int idx = 0;
            for (Long id : proxyIdsList) {
                Proxy proxy = AppDatabase.getInstance().proxyDao().findById(id);
                if (proxy != null) {
                    activeSessionProfileKeys.add(toProfileKey(proxy.label, proxy.subscription));
                }
                String tag = String.format(Locale.ROOT, "#%d %s (%s)", id, proxy.label, proxy.subscription);

                if (proxy.protocol.equals("proxy-group")) {
                    proxy = resolveProxyGroup(proxy.label, proxy.subscription, new ArrayList<>());
                    if (proxy != null) {
                        activeSessionProfileKeys.add(toProfileKey(proxy.label, proxy.subscription));
                    }
                    Log.i(TAG, "Resolved proxy group");
                }

                if (idx == 0) {
                    if (recovery.selectRoute(proxy.id, "ssh".equals(proxy.protocol) ? proxy.config : null)) {
                        reconnectAttempts.set(0);
                        lastVerifiedTarget = 0;
                    }
                    // A recreated service learns which budget to restore only
                    // after resolving the actual profile. Do not start a relay yet.
                    if (recovery.remaining(PayloadStartup.now()) > 0) throw new RecoveryCooldown();
                }
                if (proxy.protocol.equals("proxy-chain")) {
                    Outbound<ProxyChainSettings> proxyChainOutbound = parseSessionProfile(gson, proxy.config, new TypeToken<Outbound<ProxyChainSettings>>() {
                    }.getType());

                    List<LabelSubscription> proxyChains = proxyChainOutbound.settings.proxies;

                    for (int i = proxyChains.size() - 1; i >= 0; i--) {
                        LabelSubscription each = proxyChains.get(i);
                        Proxy p = AppDatabase.getInstance().proxyDao().find(each.label, each.subscription);
                        if (p == null) {
                            throw new IllegalArgumentException(String.format(Locale.ROOT, getString(R.string.proxy_chain_not_found), proxy.label, each.label));
                        }
                        activeSessionProfileKeys.add(toProfileKey(p.label, p.subscription));

                        if (p.protocol.equals("proxy-group")) {
                            p = resolveProxyGroup(p.label, p.subscription, new ArrayList<>());
                            if (p != null) {
                                activeSessionProfileKeys.add(toProfileKey(p.label, p.subscription));
                            }
                            Log.i(TAG, "Resolved proxy group");
                        }

                        if (p.protocol.equals("proxy-chain")) {
                            throw new IllegalArgumentException(String.format(Locale.ROOT, getString(R.string.proxy_chain_nesting_error), proxy.label));
                        }

                        if ("openvpn".equals(p.protocol)) {
                            throw new LocalTunnelEngine.TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                                    "OpenVPN requires a dedicated outbound");
                        }
                        Outbound<?> outbound = parseSessionOutbound(gson, p);
                        if (i == proxyChains.size() - 1) {
                            outbound.tag = tag;
                        } else {
                            outbound.tag = String.format(Locale.ROOT, "CHAIN #%d %s (%s)", id, each.label, each.subscription);
                        }

                        if (i == 0) {
                            configureOutboundWithTunnelOrResolve(outbound, p.protocol, config.dns, idx == 0);
                        }

                        if (i > 0) {
                            if (outbound.streamSettings == null) {
                                outbound.streamSettings = new StreamSettings();
                                outbound.streamSettings.network = "tcp";
                            }
                            outbound.streamSettings.sockopt = new Sockopt();
                            outbound.streamSettings.sockopt.dialerProxy = String.format(Locale.ROOT, "CHAIN #%d %s (%s)", id, proxyChains.get(i - 1).label, proxyChains.get(i - 1).subscription);
                        }

                        config.outbounds.add(outbound);
                    }

                } else if (proxy.protocol.equals("xray-json")) {
                    if (idx != 0) throw new IllegalStateException(getString(R.string.xray_json_must_catch_all));

                } else {
                    Outbound<?> outbound = parseSessionOutbound(gson, proxy);
                    outbound.tag = tag;

                    if ("ssh".equals(proxy.protocol)) {
                        outbound = buildSshBackedSocksOutbound(outbound, tag, idx == 0);
                        if (idx == 0) selectedSsh = activeSshEngines.get(activeSshEngines.size() - 1);
                    } else if ("openvpn".equals(proxy.protocol)) {
                        outbound = buildOpenVpnOutbound(outbound, tag, idx == 0);
                        if (idx == 0) {
                            selectedOpenVpnSlot = config.outbounds.size();
                            selectedOpenVpn = new OpenVpnTunnelEngine();
                        }
                    } else if ("dns".equals(proxy.protocol)) {
                        // Use Xray proxy/dns default rule behavior (Hijack A/AAAA via config.dns, Return NOERROR in memory
                        // for TYPE_HTTPS/non-IP queries without opening extra outbound connections), while setting TCP 1.1.1.1:53
                        // and dialerProxy = catchAllTag for any direct fallback link.
                        Map<String, Object> dnsSettings = new HashMap<>();
                        dnsSettings.put("network", "tcp");
                        dnsSettings.put("address", "1.1.1.1");
                        dnsSettings.put("port", 53);
                        ((Outbound<Object>) outbound).settings = dnsSettings;
                        if (idx != 0 && !proxyIdsList.isEmpty()) {
                            Long catchAllId = proxyIdsList.get(0);
                            Proxy catchAllProxy = AppDatabase.getInstance().proxyDao().findById(catchAllId);
                            if (catchAllProxy != null && requiresTunnelVerification(catchAllProxy.protocol)) {
                                String catchAllTag = String.format(Locale.ROOT, "#%d %s (%s)", catchAllId, catchAllProxy.label, catchAllProxy.subscription);
                                if (outbound.streamSettings == null) {
                                    outbound.streamSettings = new StreamSettings();
                                }
                                if (outbound.streamSettings.sockopt == null) {
                                    outbound.streamSettings.sockopt = new Sockopt();
                                }
                                outbound.streamSettings.sockopt.dialerProxy = catchAllTag;
                            }
                        }
                    } else {
                        configureOutboundWithTunnelOrResolve(outbound, proxy.protocol, config.dns, idx == 0);
                    }

                    if (!"blackhole".equals(proxy.protocol) && !"dns".equals(proxy.protocol)) {
                        if (outbound.streamSettings == null) {
                            outbound.streamSettings = new StreamSettings();
                        }
                        if (outbound.streamSettings.sockopt == null) {
                            outbound.streamSettings.sockopt = Sockopt.createV8Default();
                        }
                    }

                    if (idx == 0 && selectedSsh == null && !activeTunnelEngines.isEmpty()) {
                        selectedNoticeFilter = RelayNoticeFilter.forSettings(outbound.settings);
                    }
                    config.outbounds.add(outbound);
                }

                if (idx == 0) {
                    selectedRelays = new ArrayList<>(activeTunnelEngines);
                    allowSelectedNotices = selectedSsh != null || selectedOpenVpn != null
                            || V2RayPayload.supports(proxy.protocol);
                }
                idx++;
            }

            JsonObject configJsonObject = gson.toJsonTree(config).getAsJsonObject();

            if (catchAll.protocol.equals("xray-json")) {
                Subscription catchAllSubscription = AppDatabase.getInstance().subscriptionDao().findByLabel(catchAll.subscription);
                JsonObject xrayJsonObject = parseSessionProfile(gson, catchAll.config, JsonObject.class);

                JsonArray newOutbounds = new JsonArray();
                newOutbounds.addAll(xrayJsonObject.getAsJsonArray("outbounds"));
                if (catchAllSubscription == null || !catchAllSubscription.ignoreRoutingDns) {
                    newOutbounds.addAll(configJsonObject.getAsJsonArray("outbounds"));
                }
                configJsonObject.remove("outbounds");
                configJsonObject.add("outbounds", newOutbounds);

                if (xrayJsonObject.getAsJsonObject("routing") != null) {
                    JsonObject xRouting = xrayJsonObject.getAsJsonObject("routing");
                    if (!xRouting.has("rules")) {
                        xRouting.add("rules", new JsonArray());
                    }

                    JsonArray newRules = new JsonArray();
                    if (catchAllSubscription == null || !catchAllSubscription.ignoreRoutingDns) {
                        newRules.addAll(configJsonObject.getAsJsonObject("routing").getAsJsonArray("rules"));
                    }
                    newRules.addAll(xRouting.getAsJsonArray("rules"));
                    xRouting.remove("rules");
                    xRouting.add("rules", newRules);

                    configJsonObject.remove("routing");
                    configJsonObject.add("routing", xRouting);
                }

                if (xrayJsonObject.has("dns") && xrayJsonObject.get("dns").isJsonObject() && catchAllSubscription != null && catchAllSubscription.ignoreRoutingDns) {
                    configJsonObject.remove("dns");
                    configJsonObject.add("dns", xrayJsonObject.getAsJsonObject("dns"));
                }
                // Only after merging the imported rules can we guarantee that
                // verifier-in goes to the imported default, not a bypass rule.
                if (xrayJsonObject.getAsJsonArray("outbounds").size() > 0) {
                    String verifiedProtocol = pinImportedVerifier(configJsonObject);
                    if (verifiedProtocol != null) {
                        currentCatchAllProtocol = verifiedProtocol;
                        configJsonObject.getAsJsonArray("inbounds").add(gson.toJsonTree(createVerifierInbound()));
                    }
                }
            }

            sanitizeXrayV26RemovedFields(configJsonObject);
            XrayHeartbeatPolicy.apply(configJsonObject);
            return configJsonObject;
        } catch (IOException e) {
            Log.e(TAG, "Invalid runtime configuration");
            throw e;
        }
    }

    /**
     * Sanitizes any fields that were removed in Xray v26 (`xray-core@v1.260327.1`) across all outbounds
     * and inbounds in {@code configJsonObject}, preventing `PrintRemovedFeatureError` panics:
     * 1. Replaces deprecated `"allowInsecure"` in `streamSettings.tlsSettings` with `"pinnedPeerCertSha256"` (pcs)
     *    and `"verifyPeerCertByName"` (vcn).
     * 2. Removes `"flow"` from Trojan outbound server entries (`"Flow for Trojan"` removed in Xray v26).
     * 3. Migrates legacy `"http"`, `"h2"`, `"splithttp"` network names in `streamSettings` to `"xhttp"`.
     */
    public static void sanitizeXrayV26RemovedFields(JsonObject configJsonObject) {
        if (configJsonObject == null) return;
        if (configJsonObject.has("outbounds") && configJsonObject.get("outbounds").isJsonArray()) {
            JsonArray outbounds = configJsonObject.getAsJsonArray("outbounds");
            for (int i = 0; i < outbounds.size(); i++) {
                if (!outbounds.get(i).isJsonObject()) continue;
                JsonObject ob = outbounds.get(i).getAsJsonObject();
                String protocol = (ob.has("protocol") && ob.get("protocol").isJsonPrimitive())
                        ? ob.get("protocol").getAsString() : "";
                // Strip Xray's legacy v1.mux.cool single-socket TCP multiplexer from runtime config so Xray always
                // dispatches independent parallel TCP streams instead of funneling all streams onto 1 throttled socket.
                ob.remove("mux");
                if (ob.has("settings") && ob.get("settings").isJsonObject()) {
                    JsonObject settings = ob.getAsJsonObject("settings");
                    if (settings.has("servers") && settings.get("servers").isJsonArray()) {
                        JsonArray servers = settings.getAsJsonArray("servers");
                        for (int j = 0; j < servers.size(); j++) {
                            if (servers.get(j).isJsonObject() && "trojan".equalsIgnoreCase(protocol)) {
                                servers.get(j).getAsJsonObject().remove("flow");
                            }
                        }
                        // Xray v26 strictly requires "servers" to have one and only one member
                        if (servers.size() > 1) {
                            JsonArray singleServer = new JsonArray();
                            singleServer.add(servers.get(0));
                            settings.add("servers", singleServer);
                        }
                    }
                    if (settings.has("vnext") && settings.get("vnext").isJsonArray()) {
                        JsonArray vnext = settings.getAsJsonArray("vnext");
                        // Xray v26 strictly requires "vnext" to have one and only one member
                        if (vnext.size() > 1) {
                            JsonArray singleVnext = new JsonArray();
                            singleVnext.add(vnext.get(0));
                            settings.add("vnext", singleVnext);
                        }
                    }
                }
                if (ob.has("streamSettings") && ob.get("streamSettings").isJsonObject()) {
                    JsonObject ss = ob.getAsJsonObject("streamSettings");
                    String net = (ss.has("network") && ss.get("network").isJsonPrimitive())
                            ? ss.get("network").getAsString() : "tcp";
                    if ("splithttp".equalsIgnoreCase(net) || "h2".equalsIgnoreCase(net) || "http".equalsIgnoreCase(net)) {
                        ss.addProperty("network", "xhttp");
                        net = "xhttp";
                    }
                    if (ss.has("tlsSettings") && ss.get("tlsSettings").isJsonObject()) {
                        JsonObject tls = ss.getAsJsonObject("tlsSettings");
                        boolean migrateInsecure = true;
                        if (tls.has("allowInsecure") && !tls.get("allowInsecure").isJsonNull()
                                && tls.get("allowInsecure").isJsonPrimitive()) {
                            migrateInsecure = tls.get("allowInsecure").getAsBoolean();
                        }
                        tls.remove("allowInsecure");
                        if (migrateInsecure) {
                            if (!tls.has("pinnedPeerCertSha256") || tls.get("pinnedPeerCertSha256").isJsonNull()) {
                                tls.addProperty("pinnedPeerCertSha256", "");
                            }
                            if (!tls.has("verifyPeerCertByName") || tls.get("verifyPeerCertByName").isJsonNull()
                                    || tls.get("verifyPeerCertByName").getAsString().trim().isEmpty()) {
                                String sni = (tls.has("serverName") && !tls.get("serverName").isJsonNull())
                                        ? tls.get("serverName").getAsString().trim() : "";
                                tls.addProperty("verifyPeerCertByName", sni);
                            }
                        }
                        String[] existingAlpn = null;
                        if (tls.has("alpn") && tls.get("alpn").isJsonArray()) {
                            JsonArray arr = tls.getAsJsonArray("alpn");
                            existingAlpn = new String[arr.size()];
                            for (int k = 0; k < arr.size(); k++) {
                                existingAlpn[k] = (!arr.get(k).isJsonNull() && arr.get(k).isJsonPrimitive())
                                        ? arr.get(k).getAsString() : "";
                            }
                        }
                        String[] normalizedAlpn = TLSSettings.normalizeAlpnForNetwork(net, existingAlpn);
                        if (normalizedAlpn != null && normalizedAlpn.length > 0) {
                            JsonArray alpnArr = new JsonArray();
                            for (String a : normalizedAlpn) {
                                alpnArr.add(a);
                            }
                            tls.add("alpn", alpnArr);
                        } else {
                            tls.remove("alpn");
                        }
                    }
                    // Respect transport-specific PING limits and explicit gRPC settings.
                    if ("grpc".equalsIgnoreCase(net)) {
                        JsonObject grpc = (ss.has("grpcSettings") && ss.get("grpcSettings").isJsonObject())
                                ? ss.getAsJsonObject("grpcSettings")
                                : new JsonObject();
                        if (!grpc.has("idle_timeout") || grpc.get("idle_timeout").isJsonNull()) {
                            grpc.addProperty("idle_timeout", GRPC_ANTI_IDLE_TIMEOUT_SECONDS);
                        }
                        if (!grpc.has("health_check_timeout") || grpc.get("health_check_timeout").isJsonNull()) {
                            grpc.addProperty("health_check_timeout", GRPC_HEALTH_CHECK_TIMEOUT_SECONDS);
                        }
                        if (!grpc.has("permit_without_stream") || grpc.get("permit_without_stream").isJsonNull()) {
                            grpc.addProperty("permit_without_stream", false);
                        }
                        ss.add("grpcSettings", grpc);
                    } else if ("ws".equalsIgnoreCase(net)) {
                        JsonObject ws = (ss.has("wsSettings") && ss.get("wsSettings").isJsonObject())
                                ? ss.getAsJsonObject("wsSettings")
                                : new JsonObject();
                        int currentHb = (ws.has("heartbeatPeriod") && ws.get("heartbeatPeriod").isJsonPrimitive())
                                ? ws.get("heartbeatPeriod").getAsInt() : 0;
                        if (currentHb <= 0 || currentHb > WS_ANTI_IDLE_HEARTBEAT_SECONDS) {
                            ws.addProperty("heartbeatPeriod", WS_ANTI_IDLE_HEARTBEAT_SECONDS);
                        }
                        ss.add("wsSettings", ws);
                    }
                }
            }
        }
    }

    public static Outbound<?> parseTypedOutbound(Gson gson, String protocol, String configJson) {
        return parseTypedOutbound(null, gson, protocol, configJson);
    }

    private static Outbound<?> parseTypedOutbound(Context context, Gson gson, String protocol, String configJson) {
        Type type;
        switch (protocol != null ? protocol : "") {
            case "vmess":
                type = new TypeToken<Outbound<VmessSettings>>() {}.getType();
                break;
            case "vless":
                type = new TypeToken<Outbound<VlessSettings>>() {}.getType();
                break;
            case "trojan":
                type = new TypeToken<Outbound<TrojanSettings>>() {}.getType();
                break;
            case "shadowsocks":
                type = new TypeToken<Outbound<ShadowsocksSettings>>() {}.getType();
                break;
            case "http":
                type = new TypeToken<Outbound<HttpSettings>>() {}.getType();
                break;
            case "socks":
                type = new TypeToken<Outbound<Socks5Settings>>() {}.getType();
                break;
            case "hysteria":
                type = new TypeToken<Outbound<HysteriaSettings>>() {}.getType();
                break;
            case "wireguard":
                type = new TypeToken<Outbound<WireguardSettings>>() {}.getType();
                break;
            case "ssh":
                type = new TypeToken<Outbound<SshSettings>>() {}.getType();
                break;
            case "openvpn":
                type = new TypeToken<Outbound<OpenVpnSettings>>() {}.getType();
                break;
            default:
                type = Outbound.class;
                break;
        }
        Outbound<?> result = com.github.vortexvpn.service.sharing.LockedProfileVault.unsealAndParseWithGson(
                context,
                gson,
                configJson,
                type
        );
        if (result != null && result.streamSettings != null && result.streamSettings.tlsSettings != null) {
            if (result.streamSettings.tlsSettings.pinnedPeerCertSha256 != null
                    || result.streamSettings.tlsSettings.verifyPeerCertByName != null) {
                result.streamSettings.tlsSettings.allowInsecure = null;
            }
        }
        return result;
    }

    /**
     * Unseals, parses, passes the {@link Outbound} to {@code consumer}, and deterministically
     * scrubs all sensitive `String`, `byte[]`, and `char[]` fields in-place inside a `finally` block
     * via {@link com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer#sanitizeOutboundSecrets(Object)}.
     */
    public static void parseAndSanitizeTypedOutbound(
            Gson gson,
            String protocol,
            String configJson,
            java.util.function.Consumer<Outbound<?>> consumer
    ) {
        Outbound<?> outbound = parseTypedOutbound(gson, protocol, configJson);
        try {
            if (consumer != null) {
                consumer.accept(outbound);
            }
        } finally {
            com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.sanitizeOutboundSecrets(outbound);
        }
    }

    @SuppressWarnings("unchecked")
    private Outbound<Socks5Settings> buildSshBackedSocksOutbound(Outbound<?> rawOutbound, String tag, boolean selected) throws IOException {
        Outbound<SshSettings> sshOutbound = (Outbound<SshSettings>) rawOutbound;
        SshSettings sshSettings = sshOutbound.settings != null ? sshOutbound.settings : new SshSettings();
        // Preserve the key authenticated by the proven connection throughout
        // recovery. Do not write a pin back to an unpinned stored profile.
        String recoveryKey = selected ? recovery.recoveryKey() : null;
        if (recoveryKey != null && (sshSettings.hostKeySha256 == null || sshSettings.hostKeySha256.trim().isEmpty())) {
            sshSettings.hostKeySha256 = recoveryKey;
        }
        OvpnParser.PairHostPort hp = OvpnParser.splitHostPort(sshSettings.hostPort, 22);
        String serverHost = hp.host;
        int serverPort = hp.port;

        String connectHost = serverHost;
        int connectPort = serverPort;

        if (sshOutbound.vortexTunnel != null) {
            sshOutbound.vortexTunnel.normalizeAndMigrate();
        }
        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                "ssh", "tcp", "none", sshOutbound.vortexTunnel);
        boolean isTunnelActive = plan.usePayload || plan.useProxy || plan.useTls || plan.useFragment;

        if (isTunnelActive && !serverHost.isEmpty()) {
            VortexTunnelSettings effectiveVt = prepareEffectiveTunnelSettings(sshOutbound, plan);
            LocalTunnelEngine localTunnel = new LocalTunnelEngine(
                    this,
                    effectiveVt,
                    serverHost,
                    serverPort,
                    effectiveVt.isAcceptPayloads() ? "ssh" : "tcp",
                    "",
                    "/"
            );
            if (selected) localTunnel.setEventListener(selectedRouteListener());
            connectPort = localTunnel.start();
            connectHost = "127.0.0.1";
            activeTunnelEngines.add(localTunnel);
        }

        SshTunnelEngine sshEngine = new SshTunnelEngine(
                this,
                sshSettings,
                sshOutbound.vortexTunnel,
                connectHost,
                connectPort
        );
        Socks5Settings localSettings = new Socks5Settings();
        int localSocksPort = sshEngine.start(localSettings);
        activeSshEngines.add(sshEngine);

        Outbound<Socks5Settings> socksOutbound = new Outbound<>();
        socksOutbound.tag = tag;
        socksOutbound.protocol = "socks";
        socksOutbound.settings = localSettings;
        socksOutbound.settings.address = "127.0.0.1";
        socksOutbound.settings.port = localSocksPort;
        socksOutbound.streamSettings = new StreamSettings();
        socksOutbound.streamSettings.network = "tcp";
        socksOutbound.streamSettings.security = "none";
        return socksOutbound;
    }

    @SuppressWarnings("unchecked")
    private Outbound<OpenVpnProfile> buildOpenVpnOutbound(Outbound<?> raw, String tag, boolean selected) throws IOException {
        OpenVpnProfile profile;
        try {
            profile = OpenVpnProfile.prepare((OpenVpnSettings) raw.settings);
            raw.vortexTunnel = profile.resolveTunnel(raw.vortexTunnel);
        } catch (OpenVpnProfile.CredentialsRequired missing) {
            setupFailure = ErrorCode.OPENVPN_CREDENTIALS_REQUIRED;
            throw missing;
        } catch (IOException invalid) {
            setupFailure = ErrorCode.OPENVPN_CONFIG_INVALID;
            throw invalid;
        }
        boolean udp = "udp".equals(profile.proto);
        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                udp ? "openvpn-udp" : "openvpn", udp ? "udp" : "openvpn", "none", raw.vortexTunnel);
        if (!udp && (plan.usePayload || plan.useProxy || plan.useTls || plan.useFragment)) {
            LocalTunnelEngine relay = new LocalTunnelEngine(this, prepareEffectiveTunnelSettings(raw, plan),
                    profile.host, profile.port, "openvpn", "", "/");
            if (selected) relay.setEventListener(selectedRouteListener());
            profile.port = relay.start();
            profile.host = "127.0.0.1";
            profile.wrapped = true;
            activeTunnelEngines.add(relay);
        } else {
            // Only resolve the VPN server on the underlying network, never user destinations.
            profile.host = LocalTunnelEngine.resolveHostAddress(profile.host, this).getHostAddress();
        }
        Outbound<OpenVpnProfile> result = new Outbound<>();
        result.protocol = "openvpn";
        result.tag = tag;
        result.settings = profile;
        return result;
    }

    public static VortexTunnelSettings prepareEffectiveTunnelSettings(
            Outbound<?> outbound,
            LocalTunnelEngine.TunnelLayerPlan plan) {
        boolean hasVortexTunnel = outbound.vortexTunnel != null;
        VortexTunnelSettings src = hasVortexTunnel ? outbound.vortexTunnel : new VortexTunnelSettings();
        src.normalizeAndMigrate();

        VortexTunnelSettings effective = new VortexTunnelSettings();
        effective.usePayload = plan.usePayload;
        effective.payloadMode = src.payloadMode;
        effective.customPayload = src.customPayload;
        effective.useProxy = plan.useProxy;
        effective.proxyEnabled = plan.useProxy;
        effective.remoteProxy = src.remoteProxy;
        effective.openVpnHttpProxy = src.openVpnHttpProxy;
        effective.useTls = plan.useTls;
        effective.sni = src.sni;
        effective.tlsVersion = src.tlsVersion;
        effective.allowInsecure = src.allowInsecure;
        effective.pinnedCertSha256 = src.pinnedCertSha256;
        effective.verifyPeerCertByName = src.verifyPeerCertByName;
        effective.mux = src.mux;
        effective.fragmentEnabled = plan.useFragment;
        effective.fragmentPackets = src.fragmentPackets;
        effective.fragmentLength = src.fragmentLength;
        effective.fragmentInterval = src.fragmentInterval;
        effective.payloadFragmentation = src.payloadFragmentation;

        // The proxy and the native server can have independent names and pins.
        if (plan.payloadKind == LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE
                && plan.engineOwnsTls && V2RayPayload.usesListenerTls(plan.effectiveXrayNetwork, src)) {
            return effective;
        }
        if (outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null) {
            TLSSettings tls = outbound.streamSettings.tlsSettings;
            if (plan.engineOwnsTls && !plan.usePayload && tls.alpn != null) {
                effective.streamAlpn = TLSSettings.normalizeAlpnForNetwork(plan.effectiveXrayNetwork, tls.alpn);
            }
            if (!hasVortexTunnel && tls.allowInsecure != null) {
                effective.allowInsecure = tls.allowInsecure;
            }
            if ((effective.sni == null || effective.sni.trim().isEmpty())
                    && tls.serverName != null && !tls.serverName.trim().isEmpty()) {
                effective.sni = tls.serverName.trim();
            }
            if ((effective.verifyPeerCertByName == null || effective.verifyPeerCertByName.trim().isEmpty())
                    && tls.verifyPeerCertByName != null && !tls.verifyPeerCertByName.trim().isEmpty()) {
                effective.verifyPeerCertByName = tls.verifyPeerCertByName.trim();
            }
            if ((effective.pinnedCertSha256 == null || effective.pinnedCertSha256.trim().isEmpty())
                    && tls.pinnedPeerCertSha256 != null && !tls.pinnedPeerCertSha256.trim().isEmpty()) {
                effective.pinnedCertSha256 = tls.pinnedPeerCertSha256.trim();
            }
        }
        return effective;
    }

    public static void applyLayerPlanToOutboundStreamSettings(
            Outbound<?> outbound,
            String serverHost,
            String wsHost,
            String wsPath,
            LocalTunnelEngine.TunnelLayerPlan plan) {
        applyLayerPlanToOutboundStreamSettings(outbound, serverHost, wsHost, wsPath, plan, null);
    }

    private static void applyLayerPlanToOutboundStreamSettings(
            Outbound<?> outbound, String serverHost, String wsHost, String wsPath,
            LocalTunnelEngine.TunnelLayerPlan plan, V2RayPayload payload) {
        if (outbound.streamSettings == null) {
            outbound.streamSettings = new StreamSettings();
        }
        String effectiveHost = (wsHost != null && !wsHost.trim().isEmpty()) ? wsHost.trim() : serverHost;
        if (outbound.streamSettings.tlsSettings != null
                && outbound.streamSettings.tlsSettings.serverName != null
                && !outbound.streamSettings.tlsSettings.serverName.trim().isEmpty()
                && (wsHost == null || wsHost.trim().isEmpty())) {
            effectiveHost = outbound.streamSettings.tlsSettings.serverName.trim();
        }

        outbound.streamSettings.network = plan.effectiveXrayNetwork;
        outbound.streamSettings.security = plan.effectiveXraySecurity;

        if ("tcp".equals(plan.effectiveXrayNetwork)) {
            outbound.streamSettings.wsSettings = null;
            outbound.streamSettings.httpupgradeSettings = null;
        } else if ("ws".equals(plan.effectiveXrayNetwork)) {
            if (outbound.streamSettings.wsSettings == null) {
                outbound.streamSettings.wsSettings = new WsSettings();
            }
            if (outbound.streamSettings.wsSettings.path == null || outbound.streamSettings.wsSettings.path.trim().isEmpty()) {
                outbound.streamSettings.wsSettings.path = (wsPath != null && !wsPath.isEmpty()) ? wsPath : "/";
            }
            if (outbound.streamSettings.wsSettings.host == null || outbound.streamSettings.wsSettings.host.trim().isEmpty()) {
                outbound.streamSettings.wsSettings.host = effectiveHost;
            }
        } else if ("httpupgrade".equals(plan.effectiveXrayNetwork)) {
            if (outbound.streamSettings.httpupgradeSettings == null) {
                outbound.streamSettings.httpupgradeSettings = new HttpUpgradeSettings();
            }
            if (outbound.streamSettings.httpupgradeSettings.path == null || outbound.streamSettings.httpupgradeSettings.path.trim().isEmpty()) {
                outbound.streamSettings.httpupgradeSettings.path = (wsPath != null && !wsPath.isEmpty()) ? wsPath : "/";
            }
            if (outbound.streamSettings.httpupgradeSettings.host == null || outbound.streamSettings.httpupgradeSettings.host.trim().isEmpty()) {
                outbound.streamSettings.httpupgradeSettings.host = effectiveHost;
            }
        } else if ("xhttp".equals(plan.effectiveXrayNetwork)) {
            if (outbound.streamSettings.xHttpSettings == null) {
                outbound.streamSettings.xHttpSettings = new XHttpSettings();
            }
            if (plan.payloadKind == LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE) {
                outbound.streamSettings.xHttpSettings.vortexPayloadRelay = true;
            }
            if (outbound.streamSettings.xHttpSettings.path == null || outbound.streamSettings.xHttpSettings.path.trim().isEmpty()) {
                outbound.streamSettings.xHttpSettings.path = (wsPath != null && !wsPath.isEmpty()) ? wsPath : "/";
            }
            if (outbound.streamSettings.xHttpSettings.host == null || outbound.streamSettings.xHttpSettings.host.trim().isEmpty()) {
                outbound.streamSettings.xHttpSettings.host = effectiveHost;
            }
        } else if ("grpc".equals(plan.effectiveXrayNetwork)) {
            if (outbound.streamSettings.grpcSettings == null) {
                outbound.streamSettings.grpcSettings = new GRPCSettings();
            }
            if (outbound.streamSettings.grpcSettings.authority == null || outbound.streamSettings.grpcSettings.authority.trim().isEmpty()) {
                outbound.streamSettings.grpcSettings.authority = effectiveHost;
            }
        }

        if ("none".equals(plan.effectiveXraySecurity)) {
            outbound.streamSettings.tlsSettings = null;
            outbound.streamSettings.realitySettings = null;
        } else if ("tls".equals(plan.effectiveXraySecurity)) {
            if (outbound.streamSettings.tlsSettings == null) {
                outbound.streamSettings.tlsSettings = new TLSSettings();
            }
            if (plan.payloadKind == LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE
                    && !plan.engineOwnsTls && outbound.vortexTunnel != null) {
                TLSSettings tls = outbound.streamSettings.tlsSettings;
                VortexTunnelSettings vt = outbound.vortexTunnel;
                if (payload != null) tls.serverName = payload.sni;
                else if (vt.useTls && vt.sni != null && !vt.sni.trim().isEmpty()) tls.serverName = vt.sni.trim();
                if (vt.useTls && ("TLSv1.2".equals(vt.tlsVersion) || "TLSv1.3".equals(vt.tlsVersion))) {
                    // Enforce the user's version on the only TLS layer. Preserve stricter profile bounds.
                    String version = vt.tlsVersion.substring(4);
                    if (tls.minVersion == null || tls.minVersion.compareTo(version) < 0) tls.minVersion = version;
                    if (tls.maxVersion == null || tls.maxVersion.isEmpty() || tls.maxVersion.compareTo(version) > 0) {
                        tls.maxVersion = version;
                    }
                }
                if (vt.pinnedCertSha256 != null && !vt.pinnedCertSha256.trim().isEmpty()) {
                    tls.pinnedPeerCertSha256 = vt.pinnedCertSha256.trim();
                }
                if (vt.verifyPeerCertByName != null && !vt.verifyPeerCertByName.trim().isEmpty()) {
                    tls.verifyPeerCertByName = vt.verifyPeerCertByName.trim();
                }
                if (!vt.allowInsecure) tls.allowInsecure = false;
            }
            if (outbound.streamSettings.tlsSettings.serverName == null
                    || outbound.streamSettings.tlsSettings.serverName.trim().isEmpty()) {
                outbound.streamSettings.tlsSettings.serverName = serverHost;
            }
            outbound.streamSettings.tlsSettings.alpn = TLSSettings.normalizeAlpnForNetwork(
                    plan.effectiveXrayNetwork,
                    outbound.streamSettings.tlsSettings.alpn
            );
            // Replace deprecated allowInsecure with pinnedPeerCertSha256 (pcs) and verifyPeerCertByName (vcn)
            outbound.streamSettings.tlsSettings.migrateAllowInsecureToPcsAndVcn(effectiveHost);
        } else if ("reality".equals(plan.effectiveXraySecurity) && outbound.streamSettings.realitySettings != null) {
            if (outbound.streamSettings.realitySettings.serverName == null
                    || outbound.streamSettings.realitySettings.serverName.trim().isEmpty()) {
                outbound.streamSettings.realitySettings.serverName = serverHost;
            }
        }
    }

    // Only the native stream is adapted here. A mixed ALPN list can offer
    // a TCP alternative, but a QUIC-only XHTTP stream cannot use this relay.
    static void preparePrefaceTransport(StreamSettings stream) throws IOException {
        if (stream != null && stream.tlsSettings != null && stream.tlsSettings.alpn != null) {
            List<String> alternatives = new ArrayList<>();
            boolean h3 = false;
            for (String item : stream.tlsSettings.alpn) {
                if (item == null) continue;
                if ("h3".equalsIgnoreCase(item.trim())) h3 = true;
                else if (!item.isBlank()) alternatives.add(item.trim());
            }
            if (h3 && (alternatives.contains("h2") || alternatives.contains("http/1.1"))) {
                stream.tlsSettings.alpn = TLSSettings.normalizeAlpnForNetwork(
                        stream.network, alternatives.toArray(new String[0]));
            }
        }
        validatePrefaceTransport(stream);
    }

    static void validatePrefaceTransport(StreamSettings stream) throws IOException {
        if (stream == null) return;
        if (stream.rawSettings != null && stream.rawSettings.header != null
                && "http".equalsIgnoreCase(stream.rawSettings.header.type)) {
            throw new LocalTunnelEngine.TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "HTTP obfuscation conflicts with the custom payload");
        }
        if ("reality".equalsIgnoreCase(stream.security)) {
            throw new LocalTunnelEngine.TunnelException(ErrorCode.UNSUPPORTED_COMBINATION,
                    "REALITY cannot use this preface");
        }
        if (stream.tlsSettings != null && stream.tlsSettings.alpn != null) {
            for (String alpn : stream.tlsSettings.alpn) {
                if (alpn == null) continue;
                for (String token : alpn.split(",")) {
                    if ("h3".equalsIgnoreCase(token.trim())) throw new LocalTunnelEngine.TunnelException(
                            ErrorCode.UNSUPPORTED_COMBINATION, "The custom payload requires TCP");
                }
            }
        }
    }

    private static LocalTunnelEngine.TunnelException invalidDownload() {
        return new LocalTunnelEngine.TunnelException(ErrorCode.UNSUPPORTED_COMBINATION, "Invalid XHTTP download transport");
    }

    // XHTTP may open the downlink on a completely different endpoint. It must
    // also pass through a preface relay, preserving its own SNI, path and host.
    private void routeXHttpDownload(StreamSettings stream, VortexTunnelSettings settings,
                                    String server, int port, boolean selected, V2RayPayload uplink) throws IOException {
        if (stream == null || stream.xHttpSettings == null
                || !("xhttp".equalsIgnoreCase(stream.network) || "splithttp".equalsIgnoreCase(stream.network))) return;
        XHttpSettings xhttp = stream.xHttpSettings;
        JsonObject extra = xhttp.extra;
        JsonObject down = xhttp.downloadSettings;
        if (extra != null && extra.has("downloadSettings") && !extra.get("downloadSettings").isJsonNull()) {
            if (down != null || !extra.get("downloadSettings").isJsonObject()) throw invalidDownload();
            down = extra.getAsJsonObject("downloadSettings");
        }
        if (down == null) return;
        if (extra != null && xhttp.downloadSettings != null) {
            // Xray reads only extra when present. Ensure the downlink is not ignored.
            extra.add("downloadSettings", down);
            xhttp.downloadSettings = null;
        }
        XHttpStreamSettings cfg;
        try {
            cfg = new Gson().fromJson(down, XHttpStreamSettings.class);
        } catch (RuntimeException invalid) {
            throw invalidDownload();
        }
        preparePrefaceTransport(cfg);
        if ("stream-one".equals(xhttp.mode) || down.has("method")
                || (cfg.network != null && !cfg.network.equals("xhttp") && !cfg.network.equals("splithttp"))
                || (cfg.xHttpSettings != null && (cfg.xHttpSettings.downloadSettings != null
                || (cfg.xHttpSettings.extra != null && cfg.xHttpSettings.extra.has("downloadSettings"))))) {
            throw invalidDownload();
        }
        String host = cfg.address == null || cfg.address.isBlank() ? server : cfg.address.trim();
        int targetPort = cfg.port == null || cfg.port == 0 ? port : cfg.port;
        if (targetPort < 1 || targetPort > 65535) throw invalidDownload();
        String sni = cfg.tlsSettings == null ? null : cfg.tlsSettings.serverName;
        boolean outerTls = V2RayPayload.usesListenerTls(stream.network, settings);
        V2RayPayload payload = uplink.forDownload(host, targetPort, outerTls ? uplink.sni : sni,
                outerTls || "tls".equalsIgnoreCase(cfg.security));
        host = payload.host;
        targetPort = payload.port;
        String nativeName = outerTls ? nativePayloadName(payload, sni) : payload.sni;
        String path = cfg.xHttpSettings == null || cfg.xHttpSettings.path == null
                || cfg.xHttpSettings.path.isBlank() ? xhttp.path : cfg.xHttpSettings.path;
        if (path == null || path.isBlank()) path = "/";
        String authority = cfg.xHttpSettings == null ? null : payload.expandAuthority(cfg.xHttpSettings.host);
        if (authority == null || authority.isBlank()) authority = nativeName;
        JsonObject http = null;
        for (String key : new String[]{"xhttpSettings", "xHttpSettings", "splithttpSettings"}) {
            JsonElement value = down.remove(key);
            if (value == null || value.isJsonNull()) continue;
            if (http != null || !value.isJsonObject()) throw invalidDownload();
            http = value.getAsJsonObject();
        }
        if (http == null) http = new JsonObject();
        http.addProperty("host", authority);
        http.addProperty("path", path);
        http.addProperty("vortexPayloadRelay", true);
        down.addProperty("network", "xhttp");
        down.add("xhttpSettings", http);
        if ("tls".equalsIgnoreCase(cfg.security)) {
            JsonObject tls = cfg.tlsSettings == null ? new JsonObject() : down.getAsJsonObject("tlsSettings");
            tls.addProperty("serverName", nativeName);
            if (cfg.tlsSettings != null && cfg.tlsSettings.alpn != null) {
                tls.add("alpn", new Gson().toJsonTree(cfg.tlsSettings.alpn));
            }
            tls.remove("allowInsecure");
            down.add("tlsSettings", tls);
        }
        LocalTunnelEngine relay = new LocalTunnelEngine(this, settings, host, targetPort,
                "xhttp", authority, path, payload);
        if (selected) relay.setEventListener(selectedRouteListener());
        int relayPort = relay.start();
        activeTunnelEngines.add(relay);
        down.addProperty("address", "127.0.0.1");
        down.addProperty("port", relayPort);
    }

    private static String nativePayloadName(V2RayPayload payload, String name) throws IOException {
        return name == null || name.trim().isEmpty() ? payload.host : payload.expandAuthority(name.trim());
    }

    @SuppressWarnings("unchecked")
    private void configureOutboundWithTunnelOrResolve(Outbound<?> outbound, String protocol, XrayDNS dnsConfig, boolean selected) throws IOException {
        if ("wireguard".equals(protocol) && outbound != null && outbound.settings instanceof WireguardSettings) {
            WireguardSettings ws = (WireguardSettings) outbound.settings;
            ws.secretKey = com.github.vortexvpn.service.sharelink.WireguardShareLinkParser.normalizeWireguardKey(ws.secretKey);
            if (ws.peers != null) {
                for (com.github.vortexvpn.xrayconfig.WireguardPeer peer : ws.peers) {
                    if (peer == null) continue;
                    peer.publicKey = com.github.vortexvpn.service.sharelink.WireguardShareLinkParser.normalizeWireguardKey(peer.publicKey);
                    if (peer.preSharedKey != null && !peer.preSharedKey.isEmpty()) {
                        peer.preSharedKey = com.github.vortexvpn.service.sharelink.WireguardShareLinkParser.normalizeWireguardKey(peer.preSharedKey);
                    }
                }
            }
        }

        Pair<String, Integer> targetEndpoint = extractEndpointFromOutbound(outbound, protocol);
        if (targetEndpoint == null || targetEndpoint.first == null || targetEndpoint.first.isEmpty()) {
            return;
        }

        String serverHost = targetEndpoint.first;
        int serverPort = targetEndpoint.second;

        String origNetwork = (outbound.streamSettings != null && outbound.streamSettings.network != null)
                ? outbound.streamSettings.network : "tcp";
        String origSecurity = (outbound.streamSettings != null && outbound.streamSettings.security != null)
                ? outbound.streamSettings.security : "none";

        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                protocol, origNetwork, origSecurity, outbound.vortexTunnel, serverHost);
        boolean nativePayload = plan.payloadKind == LocalTunnelEngine.PayloadFinalKind.OPAQUE_PREFACE;
        if (nativePayload) origNetwork = plan.effectiveXrayNetwork;
        String wsHost = "";
        String wsPath = "/";
        if (outbound.streamSettings != null) {
            if ("ws".equals(origNetwork) && outbound.streamSettings.wsSettings != null) {
                if (outbound.streamSettings.wsSettings.host != null && !outbound.streamSettings.wsSettings.host.trim().isEmpty()) {
                    wsHost = outbound.streamSettings.wsSettings.host.trim();
                }
                if (outbound.streamSettings.wsSettings.path != null && !outbound.streamSettings.wsSettings.path.trim().isEmpty()) {
                    wsPath = outbound.streamSettings.wsSettings.path.trim();
                }
            } else if ("httpupgrade".equals(origNetwork) && outbound.streamSettings.httpupgradeSettings != null) {
                if (outbound.streamSettings.httpupgradeSettings.host != null && !outbound.streamSettings.httpupgradeSettings.host.trim().isEmpty()) {
                    wsHost = outbound.streamSettings.httpupgradeSettings.host.trim();
                }
                if (outbound.streamSettings.httpupgradeSettings.path != null && !outbound.streamSettings.httpupgradeSettings.path.trim().isEmpty()) {
                    wsPath = outbound.streamSettings.httpupgradeSettings.path.trim();
                }
            } else if ("xhttp".equals(origNetwork) && outbound.streamSettings.xHttpSettings != null) {
                if (outbound.streamSettings.xHttpSettings.host != null && !outbound.streamSettings.xHttpSettings.host.trim().isEmpty()) {
                    wsHost = outbound.streamSettings.xHttpSettings.host.trim();
                }
                if (outbound.streamSettings.xHttpSettings.path != null && !outbound.streamSettings.xHttpSettings.path.trim().isEmpty()) {
                    wsPath = outbound.streamSettings.xHttpSettings.path.trim();
                }
            } else if ("grpc".equals(origNetwork) && outbound.streamSettings.grpcSettings != null) {
                if (outbound.streamSettings.grpcSettings.authority != null && !outbound.streamSettings.grpcSettings.authority.trim().isEmpty()) {
                    wsHost = outbound.streamSettings.grpcSettings.authority.trim();
                }
                if (outbound.streamSettings.grpcSettings.serviceName != null && !outbound.streamSettings.grpcSettings.serviceName.trim().isEmpty()) {
                    wsPath = "/" + outbound.streamSettings.grpcSettings.serviceName.trim();
                }
            } else if ("tcp".equals(origNetwork)) {
                boolean hasHttpHeaderObfs = outbound.streamSettings.rawSettings != null
                        && outbound.streamSettings.rawSettings.header != null
                        && "http".equalsIgnoreCase(outbound.streamSettings.rawSettings.header.type);
                if (hasHttpHeaderObfs && outbound.streamSettings.rawSettings.header.request != null) {
                    if (outbound.streamSettings.rawSettings.header.request.headers != null) {
                        String hVal = outbound.streamSettings.rawSettings.header.request.headers.get("Host");
                        if (hVal != null && !hVal.trim().isEmpty()) {
                            wsHost = hVal.trim();
                        }
                    }
                    if (outbound.streamSettings.rawSettings.header.request.path != null
                            && !outbound.streamSettings.rawSettings.header.request.path.isEmpty()
                            && outbound.streamSettings.rawSettings.header.request.path.get(0) != null
                            && !outbound.streamSettings.rawSettings.header.request.path.get(0).trim().isEmpty()) {
                        wsPath = outbound.streamSettings.rawSettings.header.request.path.get(0).trim();
                    }
                } else if ("vless".equals(protocol) || "vmess".equals(protocol) || "trojan".equals(protocol)) {
                    // On shared multiplexer ports (443, 80, 8080, etc.), V2Ray TCP over Payload/Proxy/SNI uses "/outlet/"
                    // in the HTTP request line so the server's front-end routes the stream internally to V2Ray TCP.
                    wsPath = "/outlet/";
                }
            }
        } else if ("tcp".equals(origNetwork) && ("vless".equals(protocol) || "vmess".equals(protocol) || "trojan".equals(protocol))) {
            wsPath = "/outlet/";
        }

        if (nativePayload && "tcp".equals(origNetwork) && "/outlet/".equals(wsPath)) {
            wsPath = "/";
        }
        boolean isTunnelActive = plan.usePayload || plan.useProxy || plan.useTls || plan.useFragment;

        if (isTunnelActive) {
            VortexTunnelSettings effectiveVt = prepareEffectiveTunnelSettings(outbound, plan);
            V2RayPayload payload = null;
            if (nativePayload) {
                StreamSettings stream = outbound.streamSettings;
                preparePrefaceTransport(stream);
                int turn = payloadTurns.computeIfAbsent(outbound.tag == null ? "" : outbound.tag,
                        ignored -> new AtomicInteger()).getAndIncrement();
                boolean tls = "tls".equals(plan.effectiveXraySecurity);
                String sni = effectiveVt.sni;
                if (!outbound.vortexTunnel.useTls && stream != null && stream.tlsSettings != null
                        && stream.tlsSettings.serverName != null && !stream.tlsSettings.serverName.isBlank()) {
                    sni = stream.tlsSettings.serverName;
                }
                payload = V2RayPayload.create(serverHost, serverPort, effectiveVt, sni, tls, turn, this);
                serverHost = payload.host;
                serverPort = payload.port;
                wsHost = payload.expandAuthority(wsHost);
                if (stream != null) {
                    if (tls) {
                        if (stream.tlsSettings == null) {
                            stream.tlsSettings = new TLSSettings();
                            if (plan.engineOwnsTls) stream.tlsSettings.allowInsecure = false;
                        }
                        stream.tlsSettings.serverName = plan.engineOwnsTls
                                ? nativePayloadName(payload, stream.tlsSettings.serverName) : payload.sni;
                    }
                    if (stream.wsSettings != null && "ws".equals(origNetwork)) stream.wsSettings.host = wsHost;
                    if (stream.httpupgradeSettings != null && "httpupgrade".equals(origNetwork)) stream.httpupgradeSettings.host = wsHost;
                    if (stream.xHttpSettings != null && "xhttp".equals(origNetwork)) stream.xHttpSettings.host = wsHost;
                    if (stream.grpcSettings != null && "grpc".equals(origNetwork)) stream.grpcSettings.authority = wsHost;
                }
                routeXHttpDownload(stream, effectiveVt, serverHost, serverPort, selected, payload);
            }

            LocalTunnelEngine engine = new LocalTunnelEngine(
                    this,
                    effectiveVt,
                    serverHost,
                    serverPort,
                    origNetwork,
                    wsHost,
                    wsPath,
                    payload
            );
            engine.setPrimaryLoggingEngine(true);
            if (selected) engine.setEventListener(selectedRouteListener());
            int localPort = engine.start();
            activeTunnelEngines.add(engine);

            redirectOutboundToEndpoint(outbound, protocol, "127.0.0.1", localPort);
            applyLayerPlanToOutboundStreamSettings(outbound, serverHost, wsHost, wsPath, plan, payload);
            // Vortex-specific settings and payload text belong only to the local relay.
            outbound.vortexTunnel = null;

            // Never enable Xray's legacy v1.mux.cool single-socket TCP multiplexer (which funnels all 8 streams
            // onto 1 TCP socket and drops speed from 10+ Mbps to ~630 Kbps due to TCP-over-TCP Head-of-Line blocking).
            // Instead, when effectiveVt.mux (Max Turbo Mode) is enabled, LocalTunnelEngine activates 1 MB socket buffers
            // and parallel multi-stream TCP dispatching across independent sockets.
            if (outbound.mux != null) {
                outbound.mux.enabled = false;
                outbound.mux = null;
            }
        } else {
            // Standard Xray direct mode:
            // Preserve original domain in wsSettings.host / grpcSettings.authority / xHttpSettings.host / tlsSettings.serverName / realitySettings.serverName,
            // then pre-resolve serverHost via Android's underlying network DNS so libvortexcore.so does not fail trying to query 8.8.8.8:53 directly on restricted carrier networks.
            preserveHostAndSniBeforeResolve(outbound, serverHost);
            if (!"127.0.0.1".equals(serverHost)
                    && !serverHost.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")
                    && !serverHost.contains(":")) {
                try {
                    java.net.InetAddress resolved = LocalTunnelEngine.resolveHostAddress(serverHost, this);
                    if (resolved != null && resolved.getHostAddress() != null && !resolved.getHostAddress().isEmpty()) {
                        String resolvedIp = resolved.getHostAddress();
                        if (dnsConfig != null && dnsConfig.hosts != null) {
                            dnsConfig.hosts.put(serverHost, resolvedIp);
                        }
                        redirectOutboundToEndpoint(outbound, protocol, resolvedIp, serverPort);
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Direct outbound DNS pre-resolution failed, using the Xray dialer");
                }
            }
        }
    }

    public static void preserveHostAndSniBeforeResolve(Outbound<?> outbound, String originalHost) {
        if (outbound == null || outbound.streamSettings == null || originalHost == null || originalHost.isEmpty()) {
            return;
        }
        if ("tls".equals(outbound.streamSettings.security)) {
            if (outbound.streamSettings.tlsSettings == null) {
                outbound.streamSettings.tlsSettings = new TLSSettings();
            }
            if ("hysteria".equals(outbound.streamSettings.network)) {
                // Hysteria uses Go QUIC TLS and has no browser fingerprint to preserve.
                outbound.streamSettings.tlsSettings.fingerprint =
                        Boolean.TRUE.equals(outbound.streamSettings.tlsSettings.allowInsecure) ? "unsafe" : null;
            }
            if (outbound.streamSettings.tlsSettings.serverName == null || outbound.streamSettings.tlsSettings.serverName.trim().isEmpty()) {
                outbound.streamSettings.tlsSettings.serverName = originalHost;
            }
            outbound.streamSettings.tlsSettings.alpn = TLSSettings.normalizeAlpnForNetwork(
                    outbound.streamSettings.network,
                    outbound.streamSettings.tlsSettings.alpn
            );
            // Replace deprecated allowInsecure with pinnedPeerCertSha256 (pcs) and verifyPeerCertByName (vcn)
            outbound.streamSettings.tlsSettings.migrateAllowInsecureToPcsAndVcn(originalHost);
        } else if ("reality".equals(outbound.streamSettings.security) && outbound.streamSettings.realitySettings != null) {
            if (outbound.streamSettings.realitySettings.serverName == null || outbound.streamSettings.realitySettings.serverName.trim().isEmpty()) {
                outbound.streamSettings.realitySettings.serverName = originalHost;
            }
        }

        String effectiveHost = originalHost;
        if ("tls".equals(outbound.streamSettings.security)
                && outbound.streamSettings.tlsSettings != null
                && outbound.streamSettings.tlsSettings.serverName != null
                && !outbound.streamSettings.tlsSettings.serverName.trim().isEmpty()) {
            effectiveHost = outbound.streamSettings.tlsSettings.serverName.trim();
        } else if ("reality".equals(outbound.streamSettings.security)
                && outbound.streamSettings.realitySettings != null
                && outbound.streamSettings.realitySettings.serverName != null
                && !outbound.streamSettings.realitySettings.serverName.trim().isEmpty()) {
            effectiveHost = outbound.streamSettings.realitySettings.serverName.trim();
        }

        if ("ws".equals(outbound.streamSettings.network)) {
            if (outbound.streamSettings.wsSettings == null) {
                outbound.streamSettings.wsSettings = new WsSettings();
            }
            if (outbound.streamSettings.wsSettings.host == null || outbound.streamSettings.wsSettings.host.trim().isEmpty()) {
                outbound.streamSettings.wsSettings.host = effectiveHost;
            }
            if (outbound.streamSettings.wsSettings.path == null || outbound.streamSettings.wsSettings.path.trim().isEmpty()) {
                outbound.streamSettings.wsSettings.path = "/";
            }
        } else if ("httpupgrade".equals(outbound.streamSettings.network) && outbound.streamSettings.httpupgradeSettings != null) {
            if (outbound.streamSettings.httpupgradeSettings.host == null || outbound.streamSettings.httpupgradeSettings.host.trim().isEmpty()) {
                outbound.streamSettings.httpupgradeSettings.host = effectiveHost;
            }
            if (outbound.streamSettings.httpupgradeSettings.path == null || outbound.streamSettings.httpupgradeSettings.path.trim().isEmpty()) {
                outbound.streamSettings.httpupgradeSettings.path = "/";
            }
        } else if ("xhttp".equals(outbound.streamSettings.network) && outbound.streamSettings.xHttpSettings != null) {
            if (outbound.streamSettings.xHttpSettings.host == null || outbound.streamSettings.xHttpSettings.host.trim().isEmpty()) {
                outbound.streamSettings.xHttpSettings.host = effectiveHost;
            }
            if (outbound.streamSettings.xHttpSettings.path == null || outbound.streamSettings.xHttpSettings.path.trim().isEmpty()) {
                outbound.streamSettings.xHttpSettings.path = "/";
            }
        } else if ("grpc".equals(outbound.streamSettings.network)) {
            if (outbound.streamSettings.grpcSettings == null) {
                outbound.streamSettings.grpcSettings = new GRPCSettings();
            }
            if (outbound.streamSettings.grpcSettings.authority == null || outbound.streamSettings.grpcSettings.authority.trim().isEmpty()) {
                outbound.streamSettings.grpcSettings.authority = effectiveHost;
            }
        } else if ("tcp".equals(outbound.streamSettings.network)
                && outbound.streamSettings.rawSettings != null
                && outbound.streamSettings.rawSettings.header != null
                && "http".equalsIgnoreCase(outbound.streamSettings.rawSettings.header.type)
                && outbound.streamSettings.rawSettings.header.request != null
                && outbound.streamSettings.rawSettings.header.request.headers != null) {
            String hostHeader = outbound.streamSettings.rawSettings.header.request.headers.get("Host");
            if (hostHeader == null || hostHeader.trim().isEmpty()) {
                outbound.streamSettings.rawSettings.header.request.headers.put("Host", effectiveHost);
            }
        }
    }

    @SuppressWarnings("unchecked")
    public static Pair<String, Integer> extractEndpointFromOutbound(Outbound<?> outbound, String protocol) {
        try {
            if (outbound == null || outbound.settings == null || protocol == null) return null;
            switch (protocol) {
                case "vmess": {
                    Outbound<VmessSettings> o = (Outbound<VmessSettings>) outbound;
                    if (!o.settings.vnext.isEmpty()) {
                        return new Pair<>(o.settings.vnext.get(0).address, o.settings.vnext.get(0).port);
                    }
                    break;
                }
                case "vless": {
                    Outbound<VlessSettings> o = (Outbound<VlessSettings>) outbound;
                    if (!o.settings.vnext.isEmpty()) {
                        return new Pair<>(o.settings.vnext.get(0).address, o.settings.vnext.get(0).port);
                    }
                    break;
                }
                case "trojan": {
                    Outbound<TrojanSettings> o = (Outbound<TrojanSettings>) outbound;
                    if (!o.settings.servers.isEmpty()) {
                        return new Pair<>(o.settings.servers.get(0).address, o.settings.servers.get(0).port);
                    }
                    break;
                }
                case "shadowsocks": {
                    Outbound<ShadowsocksSettings> o = (Outbound<ShadowsocksSettings>) outbound;
                    if (!o.settings.servers.isEmpty()) {
                        return new Pair<>(o.settings.servers.get(0).address, o.settings.servers.get(0).port);
                    }
                    break;
                }
                case "http": {
                    Outbound<HttpSettings> o = (Outbound<HttpSettings>) outbound;
                    return new Pair<>(o.settings.address, o.settings.port);
                }
                case "socks": {
                    Outbound<Socks5Settings> o = (Outbound<Socks5Settings>) outbound;
                    return new Pair<>(o.settings.address, o.settings.port);
                }
                case "hysteria": {
                    Outbound<HysteriaSettings> o = (Outbound<HysteriaSettings>) outbound;
                    return new Pair<>(o.settings.address, o.settings.port);
                }
                case "wireguard": {
                    Outbound<WireguardSettings> o = (Outbound<WireguardSettings>) outbound;
                    if (o.settings.peers != null && !o.settings.peers.isEmpty() && o.settings.peers.get(0) != null) {
                        String ep = o.settings.peers.get(0).endpoint;
                        if (ep != null && !ep.trim().isEmpty()) {
                            OvpnParser.PairHostPort hp = OvpnParser.splitHostPort(ep.trim(), 51820);
                            return new Pair<>(hp.host, hp.port);
                        }
                    }
                    break;
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Error extracting endpoint from outbound");
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static void redirectOutboundToEndpoint(Outbound<?> outbound, String protocol, String newAddress, int newPort) {
        if (outbound == null || outbound.settings == null || protocol == null) return;
        switch (protocol) {
            case "vmess": {
                Outbound<VmessSettings> o = (Outbound<VmessSettings>) outbound;
                if (!o.settings.vnext.isEmpty()) {
                    o.settings.vnext.get(0).address = newAddress;
                    o.settings.vnext.get(0).port = newPort;
                }
                break;
            }
            case "vless": {
                Outbound<VlessSettings> o = (Outbound<VlessSettings>) outbound;
                if (!o.settings.vnext.isEmpty()) {
                    o.settings.vnext.get(0).address = newAddress;
                    o.settings.vnext.get(0).port = newPort;
                }
                break;
            }
            case "trojan": {
                Outbound<TrojanSettings> o = (Outbound<TrojanSettings>) outbound;
                if (!o.settings.servers.isEmpty()) {
                    o.settings.servers.get(0).address = newAddress;
                    o.settings.servers.get(0).port = newPort;
                }
                break;
            }
            case "shadowsocks": {
                Outbound<ShadowsocksSettings> o = (Outbound<ShadowsocksSettings>) outbound;
                if (!o.settings.servers.isEmpty()) {
                    o.settings.servers.get(0).address = newAddress;
                    o.settings.servers.get(0).port = newPort;
                }
                break;
            }
            case "http": {
                Outbound<HttpSettings> o = (Outbound<HttpSettings>) outbound;
                o.settings.address = newAddress;
                o.settings.port = newPort;
                break;
            }
            case "socks": {
                Outbound<Socks5Settings> o = (Outbound<Socks5Settings>) outbound;
                o.settings.address = newAddress;
                o.settings.port = newPort;
                break;
            }
            case "hysteria": {
                Outbound<HysteriaSettings> o = (Outbound<HysteriaSettings>) outbound;
                o.settings.address = newAddress;
                o.settings.port = newPort;
                break;
            }
            case "wireguard": {
                Outbound<WireguardSettings> o = (Outbound<WireguardSettings>) outbound;
                if (o.settings.peers != null && !o.settings.peers.isEmpty() && o.settings.peers.get(0) != null) {
                    String formattedHost = (newAddress != null && newAddress.contains(":") && !newAddress.startsWith("["))
                            ? "[" + newAddress + "]" : newAddress;
                    o.settings.peers.get(0).endpoint = formattedHost + ":" + newPort;
                }
                break;
            }
        }
    }

    /**
     * Redirects an Xray v26 outbound to the primary local tunnel endpoint while strictly preserving
     * Xray v26's single-member requirement (`"servers" should have one and only one member`).
     */
    public static void redirectOutboundToParallelEndpoints(
            Outbound<?> outbound,
            String protocol,
            String newAddress,
            List<Integer> localPorts) {
        if (outbound == null || outbound.settings == null || protocol == null || localPorts == null || localPorts.isEmpty()) {
            return;
        }
        redirectOutboundToEndpoint(outbound, protocol, newAddress, localPorts.get(0));
    }

    @Override
    public IBinder onBind(Intent intent) {
        if (intent != null && SERVICE_INTERFACE.equals(intent.getAction())) {
            return super.onBind(intent);
        }
        return binder;
    }

    @Override
    public void protectFd(int fd) {
        if (!protect(fd)) throw new IllegalStateException("Socket protection failed");
    }

    @Override
    public void protectSocket(Socket socket) {
        if (!protect(socket)) {
            closeSocketQuietly(socket);
            throw new IllegalStateException("Socket protection failed");
        }
    }

    @Override
    public void protectDatagramSocket(java.net.DatagramSocket socket) {
        if (!protect(socket)) {
            socket.close();
            throw new IllegalStateException("Socket protection failed");
        }
    }

    @Override
    public java.net.InetAddress[] resolveOnUnderlyingNetwork(String host) throws java.net.UnknownHostException {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) {
            Network activeDefault = cm.getActiveNetwork();
            if (activeDefault != null) {
                try {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(activeDefault);
                    if (caps != null
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        lastActiveNetwork = activeDefault;
                        java.net.InetAddress[] addrs = activeDefault.getAllByName(host);
                        if (addrs != null && addrs.length > 0) {
                            return addrs;
                        }
                    }
                } catch (Exception ignored) {
                }
            }
            Network net = lastActiveNetwork;
            if (net != null) {
                try {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                    if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        java.net.InetAddress[] addrs = net.getAllByName(host);
                        if (addrs != null && addrs.length > 0) {
                            return addrs;
                        }
                    }
                } catch (Exception ignored) {
                }
            }
            for (Network candidate : cm.getAllNetworks()) {
                try {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(candidate);
                    if (caps != null
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        lastActiveNetwork = candidate;
                        java.net.InetAddress[] addrs = candidate.getAllByName(host);
                        if (addrs != null && addrs.length > 0) {
                            return addrs;
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return java.net.InetAddress.getAllByName(host);
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        userRequestedDisconnect = true;
        stoppingCoreIntentionally = true;
        if (activeServiceInstance == this) {
            activeServiceInstance = null;
            lastKnownStaticState = VPNState.DISCONNECTED;
            activeSessionProfileKeys.clear();
            VortexLogManager.endServerMessage();
        }
        stopVtxWatchdogTimer();
        cancelPendingNetworkLossGraceTask();
        cancelAutoReconnect();
        stopKeepAliveHeartbeat();
        SocketCleanup.retire(activeVerifierSocket, null);
        // Interrupt wakes wait() and handshake latches. Some implementations
        // consume interrupts, so the worker also checks destroyed before wait().
        Thread worker = stateThread;
        if (worker != null) worker.interrupt();
        Process child = vortexCoreProcess;
        if (child != null) AppDatabase.getIoExecutor().execute(child::destroyForcibly);
        releaseHandshakeWakeLock();
        releaseSessionLocks();
        reconnectScheduler.shutdownNow();
        pulseTimer.shutdownNow();
        heartbeatWorker.shutdownNow();
        probeTimeouts.shutdownNow();
        unregisterNetworkMonitor();
        try {
            unregisterReceiver(screenReceiver);
        } catch (Exception ignored) {
        }
        super.onDestroy();
    }

    private Inbound createVerifierInbound() throws IOException {
        int port = allocateFreeLocalPort();
        if (port == 0) throw new IOException("Unable to allocate the local VPN verifier");
        Inbound inbound = new Inbound();
        inbound.tag = "verifier-in";
        inbound.listen = "127.0.0.1";
        inbound.port = port;
        inbound.protocol = "socks";
        inbound.settings = new HashMap<>();
        byte[] nonce = new byte[24];
        new SecureRandom().nextBytes(nonce);
        verifierToken = android.util.Base64.encodeToString(nonce,
                android.util.Base64.NO_WRAP | android.util.Base64.URL_SAFE);
        inbound.settings.put("auth", "password");
        inbound.settings.put("accounts", List.of(Map.of("user", "verify", "pass", verifierToken)));
        inbound.settings.put("udp", false);
        currentVerifierPort = port;
        return inbound;
    }

    // Xray's implicit default is the first outbound. Never pick an unrelated
    // later proxy or credit a direct/blocked route as proof of the VPN.
    static String pinImportedVerifier(JsonObject runtime) {
        JsonArray outbounds = runtime.getAsJsonArray("outbounds");
        if (outbounds == null || outbounds.size() == 0 || !outbounds.get(0).isJsonObject()) return null;
        JsonObject first = outbounds.get(0).getAsJsonObject();
        if (!first.has("protocol") || !first.get("protocol").isJsonPrimitive()) return null;
        String protocol = first.get("protocol").getAsString().toLowerCase(Locale.ROOT);
        if (!V2RayPayload.supports(protocol) && !protocol.equals("hysteria")
                && !protocol.equals("wireguard")) return null;
        String tag = first.has("tag") && first.get("tag").isJsonPrimitive()
                ? first.get("tag").getAsString() : "";
        if (tag.isEmpty()) tag = "vortex-default-" + java.util.UUID.randomUUID();
        for (int i = 1; i < outbounds.size(); i++) {
            if (!outbounds.get(i).isJsonObject()) continue;
            JsonObject other = outbounds.get(i).getAsJsonObject();
            if (other.has("tag") && other.get("tag").isJsonPrimitive()
                    && tag.equals(other.get("tag").getAsString())) return null;
        }
        JsonObject routing = runtime.getAsJsonObject("routing");
        if (routing == null) return null;
        JsonArray existing = routing.getAsJsonArray("rules");
        first.addProperty("tag", tag);
        JsonObject rule = new JsonObject();
        rule.addProperty("type", "field");
        JsonArray inbound = new JsonArray();
        inbound.add("verifier-in");
        rule.add("inboundTag", inbound);
        rule.addProperty("outboundTag", tag);
        JsonArray rules = new JsonArray();
        rules.add(rule);
        if (existing != null) rules.addAll(existing);
        routing.add("rules", rules);
        return protocol;
    }

    public static boolean requiresTunnelVerification(String protocol) {
        if (protocol == null || protocol.isEmpty()) return false;
        String p = protocol.toLowerCase(Locale.ROOT);
        return !"freedom".equals(p)
                && !"blackhole".equals(p)
                && !"dns".equals(p)
                && !"xray-json".equals(p);
    }

    private static int allocateFreeLocalPort() {
        try (java.net.ServerSocket ss = new java.net.ServerSocket()) {
            ss.setReuseAddress(true);
            ss.bind(new InetSocketAddress("127.0.0.1", 0));
            return ss.getLocalPort();
        } catch (IOException e) {
            return 0;
        }
    }

    private static void closeSocketQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    // A retryable HTTP error can justify a new session, but cannot be fixed
    // by another proof host over the same rejected OpenVPN connection.
    private LocalTunnelEngine rejectedOpenVpnRelay() {
        if (selectedOpenVpn != null) {
            for (LocalTunnelEngine relay : selectedRelays) {
                if (relay.getOpenVpnHandoffFailure() != null) return relay;
            }
        }
        return null;
    }

    /**
     * Verifies true end-to-end internet connectivity through Xray's local SOCKS5 verifier inbound
     * before the VPN is marked as CONNECTED. Prevents false-positive "Connected" states when a front
     * TLS/CDN server accepts the outer socket handshake but drops or rejects the inner VPN protocol.
     */
    private boolean canVerify(int port, long generation) {
        Process process = vortexCoreProcess;
        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
        ErrorCode error = setupFailure;
        return (error == null || error.isRetryable()) && generation == sessionGeneration
                && port > 0 && currentVerifierPort == port
                && verifierToken != null && !userRequestedDisconnect && !destroyed && !isXrayConfigStale
                && !stoppingCoreIntentionally
                && !isAirplaneModePaused && !isWaitingForCellularNetwork
                && process != null && process.isAlive()
                && (ovpn == null || (ovpn.failure() == null && rejectedOpenVpnRelay() == null));
    }

    private PayloadStartup selectedPayloadStartup() {
        if (selectedOpenVpn != null || selectedSsh != null
                || !V2RayPayload.supports(currentCatchAllProtocol)) return null;
        return PayloadStartup.selected(selectedRelays);
    }

    static int proofBudget(boolean openVpn, int index, long elapsed) {
        // Keep the 25 s native OpenVPN connection window and leave room for
        // a real HTTPS handshake. Do not give each fallback a full new budget.
        long remaining = (openVpn ? 40_000L : 20_000L) - Math.max(0, elapsed);
        int target = index == 0 ? (openVpn ? 32_000 : 12_000) : 8_000;
        if (index < PROOF_TARGETS.length - 1) remaining -= 4_000L;
        return (int) Math.min(target, Math.max(0, remaining));
    }

    private boolean verifyTunnelConnectivity(int port) {
        long generation = sessionGeneration;
        long deadline = PayloadStartup.now() + 5000;
        int pollMs = 10;
        while (canVerify(port, generation)) {
            try (Socket ready = new Socket()) {
                ready.connect(new InetSocketAddress("127.0.0.1", port), 250);
                break;
            } catch (IOException pending) {
                if (PayloadStartup.now() >= deadline) return false;
                try {
                    Thread.sleep(pollMs);
                    pollMs = Math.min(100, pollMs * 2);
                } catch (InterruptedException stopped) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        SshTunnelEngine ssh = selectedSsh;
        if (!canVerify(port, generation) || (ssh != null && !ssh.waitForInitialHandshake(16000))) return false;
        // Retry the last working endpoint first on this network. It must still
        // pass a new certificate, HTTP status and bidirectional traffic check.
        int first = lastVerifiedTarget;
        String[] targets = PROOF_TARGETS.clone();
        Collections.rotate(Arrays.asList(targets), -first);
        PayloadStartup payload = selectedPayloadStartup();
        if (payload != null) {
            return verifyPayloadConnectivity(port, generation, payload, targets);
        }
        // The first outbound dial starts OpenVPN. Waiting for CONNECTED before
        // sending this probe would deadlock. Allow its 25 s session timeout.
        long started = PayloadStartup.now();
        for (int i = 0; i < targets.length; i++) {
            int budget = proofBudget(selectedOpenVpn != null, i, PayloadStartup.now() - started);
            if (budget <= 0 || !canVerify(port, generation)) break;
            if (verifiedProbe(port, generation, targets[i], budget)) return true;
        }
        return false;
    }

    private boolean verifyPayloadConnectivity(int port, long generation, PayloadStartup payload, String... targets) {
        boolean first = true;
        for (String host : targets) {
            if (!canVerify(port, generation)) return false;
            PayloadStartup.Probe probe = payload.begin(first, setupFailure);
            if (probe == null) return false;
            if (verifiedProbe(port, generation, host, probe.timeoutMs(), probe)) {
                VortexLogManager.log("VPN", "Verified HTTPS 204 and bidirectional Xray traffic");
                return true;
            }
            first = false;
        }
        return false;
    }

    private boolean verifiedProbe(int port, long generation, String host, int timeout) {
        return verifiedProbe(port, generation, host, timeout, null);
    }

    private boolean verifiedProbe(int port, long generation, String host, int timeout, PayloadStartup.Probe probe) {
        return verifiedProbe(port, generation, host, timeout, probe, null);
    }

    private boolean verifiedProbe(int port, long generation, String host, int timeout, PayloadStartup.Probe probe,
                                  HeartbeatChecks heartbeat) {
        if (!canVerify(port, generation) || (heartbeat != null && !heartbeat.current())) return false;
        long beforeUp = verifierUp, beforeDown = verifierDown;
        long startedAt = android.os.SystemClock.elapsedRealtime();
        boolean ok = heartbeat != null && reuseHeartbeat(heartbeat, host, timeout);
        if (!ok) {
            int remaining = timeout - (int) (android.os.SystemClock.elapsedRealtime() - startedAt);
            if (remaining <= 0 || (heartbeat != null && !heartbeatStillCurrent(generation, port))
                    || !probeViaLocalSocks5(port, host, 443, "/generate_204", true, remaining, probe, heartbeat)) {
                return false;
            }
        }
        if (!canVerify(port, generation)) return false;
        OpenVpnTunnelEngine ovpn = selectedOpenVpn;
        SshTunnelEngine ssh = selectedSsh;
        if ((ovpn != null && !ovpn.waitForInitialHandshake(1000))
                || (ssh != null && !ssh.isAnySessionConnected())) return false;
        long budget = probe == null ? 1500L : Math.min(1500L, probe.timeoutMs());
        if (!awaitVerifierTraffic(port, generation, beforeUp, beforeDown, budget, heartbeat)) return false;
        synchronized (verifierLock) {
            if (!canVerify(port, generation) || (ovpn != null && !ovpn.isSessionReady())
                    || verifierUp <= beforeUp || verifierDown <= beforeDown
                    || (probe != null && !probe.passedTraffic())) return false;
            if (heartbeat != null && (heartbeat != heartbeatChecks || !heartbeatStillCurrent(generation, port))) {
                return false;
            }
            heartbeatTraffic.verified(host, startedAt, android.os.SystemClock.elapsedRealtime());
            lastVerifiedTarget = heartbeatTraffic.preferredTarget;
            return true;
        }
    }

    // Xray counts bytes after Write returns. A complete HTTPS reply can reach
    // this reader before the first stats snapshot includes the final write.
    // Retry only the local IPC query, with a bounded backoff and one deadline.
    private boolean awaitVerifierTraffic(int port, long generation, long beforeUp, long beforeDown,
                                         long budgetMs, HeartbeatChecks heartbeat) {
        long deadline = PayloadStartup.now() + budgetMs;
        long wakeDeadline = android.os.SystemClock.elapsedRealtime() + budgetMs;
        long delayMs = 25L;
        while (canVerify(port, generation)) {
            if (heartbeat != null && (heartbeat != heartbeatChecks
                    || !heartbeatStillCurrent(generation, port))) return false;
            // Do not hold verifierLock across IPC. The reader needs it to publish stats.
            requestCoreStatsQuietly();
            synchronized (verifierLock) {
                long next = PayloadStartup.now() + delayMs;
                while (canVerify(port, generation)) {
                    long now = PayloadStartup.now();
                    long remaining = Math.min(deadline - now,
                            wakeDeadline - android.os.SystemClock.elapsedRealtime());
                    if (remaining <= 0) return false;
                    if (verifierUp > beforeUp && verifierDown > beforeDown) return true;
                    if (now >= next) break;
                    try {
                        verifierLock.wait(Math.min(remaining, next - now));
                    } catch (InterruptedException stopped) {
                        Thread.currentThread().interrupt();
                        return false;
                    }
                }
            }
            delayMs = Math.min(500L, 2 * delayMs);
        }
        return false;
    }

    static boolean readNoContentResponse(InputStream input) throws IOException {
        return HeartbeatChannel.readResponse(input) != HeartbeatChannel.Response.INVALID;
    }

    // Only the verifier worker may borrow this connection. The timeout lease
    // prevents an old cancellation task from closing a later exchange.
    private boolean reuseHeartbeat(HeartbeatChecks owner, String host, int timeout) {
        HeartbeatChannel channel;
        synchronized (verifierLock) {
            channel = heartbeatRoute;
            if (channel == null || activeVerifierSocket != null || channel.owner != owner
                    || owner != heartbeatChecks || !owner.current()) return false;
            heartbeatRoute = null;
            activeVerifierSocket = channel.wire;
            activeHeartbeat = owner;
        }
        ScheduledFuture<?> timer = null;
        var armed = new java.util.concurrent.atomic.AtomicBoolean(true);
        boolean saved = false;
        try {
            if (!channel.matches(owner, host, android.os.SystemClock.elapsedRealtime())) return false;
            timer = probeTimeouts.schedule(() -> {
                if (armed.compareAndSet(true, false)) closeSocketQuietly(channel.wire);
            }, timeout, TimeUnit.MILLISECONDS);
            channel.tls.setSoTimeout(timeout);
            HeartbeatChannel.Response result = channel.exchange("/generate_204");
            if (!armed.compareAndSet(true, false)) return false;
            if (result == HeartbeatChannel.Response.REUSE) saved = saveHeartbeat(channel);
            return result != HeartbeatChannel.Response.INVALID;
        } catch (IOException | java.util.concurrent.RejectedExecutionException failed) {
            return false;
        } finally {
            armed.set(false);
            if (timer != null) timer.cancel(false);
            synchronized (verifierLock) {
                if (activeVerifierSocket == channel.wire) {
                    activeVerifierSocket = null;
                    activeHeartbeat = null;
                }
            }
            if (!saved) channel.close();
        }
    }

    private boolean saveHeartbeat(HeartbeatChannel channel) {
        synchronized (verifierLock) {
            if (channel.owner == null || channel.owner != heartbeatChecks || !channel.owner.current()
                    || activeHeartbeat != channel.owner || activeVerifierSocket != channel.wire
                    || heartbeatRoute != null) return false;
            activeHeartbeat = null;
            activeVerifierSocket = null;
            heartbeatRoute = channel;
            return true;
        }
    }

    public boolean probeViaLocalSocks5(
            int socksPort,
            String targetHost,
            int targetPort,
            String path,
            boolean useTls,
            int timeoutMs) {
        return probeViaLocalSocks5(socksPort, targetHost, targetPort, path, useTls, timeoutMs, null);
    }

    private boolean probeViaLocalSocks5(int socksPort, String targetHost, int targetPort,
                                        String path, boolean useTls, int timeoutMs, PayloadStartup.Probe probe) {
        return probeViaLocalSocks5(socksPort, targetHost, targetPort, path, useTls, timeoutMs, probe, null);
    }

    private boolean probeViaLocalSocks5(int socksPort, String targetHost, int targetPort,
                                        String path, boolean useTls, int timeoutMs, PayloadStartup.Probe probe,
                                        HeartbeatChecks heartbeat) {
        String token = verifierToken;
        if (token != null && (socksPort != currentVerifierPort || !useTls)) return false;
        Socket sock = new Socket();
        synchronized (verifierLock) {
            if (activeVerifierSocket != null || (heartbeat != null
                    && (heartbeat != heartbeatChecks || !heartbeat.current()))) return false;
            activeVerifierSocket = sock;
            activeHeartbeat = heartbeat;
        }
        ScheduledFuture<?> cancel = null;
        var armed = new java.util.concurrent.atomic.AtomicBoolean(true);
        boolean saved = false;
        HeartbeatChannel channel = null;
        try {
            OpenVpnTunnelEngine nativeSession = selectedOpenVpn;
            if (probe == null && token != null && heartbeat == null && nativeSession != null && timeoutMs > 8_000) {
                long start = PayloadStartup.now();
                // OpenVPN starts on the first outbound dial. Once its control
                // channel is ready, a silent proof host should not consume 32 s.
                cancel = probeTimeouts.scheduleAtFixedRate(() -> {
                    long now = PayloadStartup.now();
                    if ((now - start >= timeoutMs || nativeSession.probeStalled(start, now))
                            && armed.compareAndSet(true, false)) closeSocketQuietly(sock);
                }, 100, 100, TimeUnit.MILLISECONDS);
            } else if (probe == null) {
                cancel = probeTimeouts.schedule(() -> {
                    if (armed.compareAndSet(true, false)) closeSocketQuietly(sock);
                }, timeoutMs, TimeUnit.MILLISECONDS);
            } else {
                // Close only this socket. A delayed tick cannot cancel a later generation or target.
                cancel = probeTimeouts.scheduleAtFixedRate(() -> {
                    if (probe.expired(setupFailure) && armed.compareAndSet(true, false)) closeSocketQuietly(sock);
                }, 100, 100, TimeUnit.MILLISECONDS);
            }
            sock.connect(new InetSocketAddress("127.0.0.1", socksPort), Math.min(2500, timeoutMs));
            sock.setSoTimeout(timeoutMs);
            sock.setTcpNoDelay(true);
            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();
            // The service verifier has an ephemeral password; no-auth is only
            // used with a caller-provided, non-service SOCKS endpoint.
            int expected = token == null ? 0 : 2;
            out.write(new byte[]{5, 1, (byte) expected});
            out.flush();
            if (in.read() != 5 || in.read() != expected) return false;
            if (token != null) {
                byte[] password = token.getBytes(StandardCharsets.US_ASCII);
                out.write(new byte[]{1, 6, 'v','e','r','i','f','y', (byte) password.length});
                out.write(password);
                out.flush();
                if (in.read() != 1 || in.read() != 0) return false;
            }

            // 2. SOCKS5 CONNECT with Domain ATYP (0x03) so remote VPN server resolves targetHost
            byte[] hostBytes = targetHost.getBytes(StandardCharsets.US_ASCII);
            if (hostBytes.length == 0 || hostBytes.length > 255) return false;
            byte[] req = new byte[4 + 1 + hostBytes.length + 2];
            req[0] = 0x05;
            req[1] = 0x01; // CONNECT
            req[2] = 0x00;
            req[3] = 0x03; // Domain
            req[4] = (byte) (hostBytes.length & 0xFF);
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.length);
            req[5 + hostBytes.length] = (byte) ((targetPort >> 8) & 0xFF);
            req[6 + hostBytes.length] = (byte) (targetPort & 0xFF);
            out.write(req);
            out.flush();

            byte[] replyHdr = new byte[4];
            if (!readExact(in, replyHdr, 4) || replyHdr[0] != 0x05 || replyHdr[1] != 0x00 || replyHdr[2] != 0) {
                return false;
            }
            int atyp = replyHdr[3] & 0xFF;
            if (atyp == 0x01) {
                if (!readExact(in, new byte[6], 6)) return false;
            } else if (atyp == 0x03) {
                int dlen = in.read();
                if (dlen < 0 || !readExact(in, new byte[dlen + 2], dlen + 2)) return false;
            } else if (atyp == 0x04) {
                if (!readExact(in, new byte[18], 18)) return false;
            } else {
                return false;
            }

            Socket streamSocket = sock;
            if (useTls) {
                javax.net.ssl.SSLSocketFactory factory = verifierTls;
                if (factory == null) {
                    javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
                    ctx.init(null, null, null);
                    ctx.getClientSessionContext().setSessionCacheSize(12);
                    ctx.getClientSessionContext().setSessionTimeout(600);
                    factory = ctx.getSocketFactory();
                    synchronized (verifierLock) {
                        if (sock != activeVerifierSocket) return false;
                        if (token != null && token.equals(verifierToken)) verifierTls = factory;
                    }
                }
                javax.net.ssl.SSLSocket sslSocket = (javax.net.ssl.SSLSocket) factory
                        .createSocket(sock, targetHost, targetPort, true);
                sslSocket.setSoTimeout(timeoutMs);
                javax.net.ssl.SSLParameters params = sslSocket.getSSLParameters();
                params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(targetHost)));
                params.setEndpointIdentificationAlgorithm("HTTPS");
                sslSocket.setSSLParameters(params);
                sslSocket.startHandshake();
                if (probe != null) probe.httpsReady();
                streamSocket = sslSocket;
            }

            channel = new HeartbeatChannel(sock, streamSocket, targetHost, heartbeat,
                    heartbeat == null ? 0 : android.os.SystemClock.elapsedRealtime());
            HeartbeatChannel.Response result = channel.exchange(path);
            if (!armed.compareAndSet(true, false)) return false;
            if (heartbeat != null && result == HeartbeatChannel.Response.REUSE) saved = saveHeartbeat(channel);
            return result != HeartbeatChannel.Response.INVALID;
        } catch (Exception e) {
            return false;
        } finally {
            armed.set(false);
            if (cancel != null) cancel.cancel(false);
            if (!saved) {
                if (channel != null) channel.close();
                else closeSocketQuietly(sock);
            }
            synchronized (verifierLock) {
                if (activeVerifierSocket == sock) {
                    activeVerifierSocket = null;
                    activeHeartbeat = null;
                }
            }
        }
    }

    private static boolean readExact(InputStream in, byte[] buf, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int r = in.read(buf, off, len - off);
            if (r == -1) return false;
            off += r;
        }
        return true;
    }

    public enum VPNState {
        DISCONNECTED, ESTABLISHING_VPN, STARTING_LIBXI, CONNECTED, STOPPING_LIBXI, STOPPING_VPN
    }

    public enum Command {
        NONE, CONNECT, DISCONNECT,
    }

    public interface VPNStateListener {
        void onStateChanged(VPNState status);

        void onMessage(String msg);

        default void onQuickPopupEvent(QuickPopupEvent event, int attemptNumber) {
        }
    }

    public class VortexVpnBinder extends Binder {

        public ConnectionNotices getConnectionNotices() {
            return connectionNotices;
        }

        public VPNState getState() {
            return VortexVpnService.this.vpnState;
        }

        public void addListener(VPNStateListener listener) {
            synchronized (listeners) {
                Log.d(TAG, "add listener " + listener.toString());
                VortexVpnService.this.listeners.add(listener);
            }
        }

        public void removeListener(VPNStateListener listener) {
            synchronized (listeners) {
                Log.d(TAG, "remove listener " + listener.toString());
                VortexVpnService.this.listeners.remove(listener);
            }
        }
    }
}
