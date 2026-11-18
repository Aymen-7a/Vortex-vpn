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
import com.google.gson.ToNumberPolicy;

import org.apache.commons.collections4.queue.CircularFifoQueue;

import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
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
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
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

    private static final long AUTO_RECONNECT_BASE_DELAY_MS = 10000L;
    private static final long AUTO_RECONNECT_MAX_DELAY_MS = 120000L;
    public static final long V8_TURBO_RECONNECT_BASE_DELAY_MS = 1500L;
    public static final long V8_TURBO_RECONNECT_MAX_DELAY_MS = 30000L;
    private static final int MAX_AUTO_RECONNECT_ATTEMPTS = Integer.MAX_VALUE;

    private final String TAG = "VortexVpnService";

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
    private boolean isXrayConfigStale = false;
    private volatile boolean userRequestedDisconnect = false;

    // Auto-reconnect and network monitoring
    private final ScheduledExecutorService reconnectScheduler = Executors.newSingleThreadScheduledExecutor();
    private ScheduledFuture<?> pendingReconnectTask = null;
    private final AtomicInteger reconnectAttempts = new AtomicInteger(0);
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
    private final CircularFifoQueue<String> stderrBuffer = new CircularFifoQueue<>(30);
    private Process vortexCoreProcess = null;
    private Thread loggerThread = null;
    private Thread ipcThread = null;

    // ipc
    private OutputStream ipcWriter = null;
    private final Object ipcWriteLock = new Object();

    // Local tunnel engines for custom payloads / TLS wrapping / remote proxy / SSH / OpenVPN
    private final List<LocalTunnelEngine> activeTunnelEngines = Collections.synchronizedList(new ArrayList<>());
    private final List<SshTunnelEngine> activeSshEngines = Collections.synchronizedList(new ArrayList<>());
    private final List<OpenVpnTunnelEngine> activeOpenVpnEngines = Collections.synchronizedList(new ArrayList<>());
    private volatile int currentVerifierPort = 0;
    private volatile String currentCatchAllProtocol = "";
    private volatile Socket activeVerifierSocket = null;
    private ScheduledFuture<?> keepAliveTask = null;
    private ScheduledFuture<?> watchdogTask = null;
    private ScheduledFuture<?> pendingNetworkLossGraceTask = null;
    private volatile boolean stateWorkInProgress = false;
    private final AtomicInteger consecutiveKeepAliveFailures = new AtomicInteger(0);
    private final AtomicInteger consecutiveHealthyBackgroundCycles = new AtomicInteger(0);
    private final java.util.concurrent.atomic.AtomicBoolean heartbeatEvaluationInProgress = new java.util.concurrent.atomic.AtomicBoolean(false);
    private volatile long lastHeartbeatEvaluationTimeMs = 0L;
    private volatile long lastScreenPulseTimeMs = 0L;
    private volatile long lastNearTotalReconnectTimeMs = 0L;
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

    private final LocalTunnelEngine.TunnelEventListener tunnelEventListener = new LocalTunnelEngine.TunnelEventListener() {
        @Override
        public void onPhaseChanged(String phase) {
            try {
                ConnectionPhase next = ConnectionPhase.valueOf(phase);
                if (vpnState == VPNState.CONNECTED && next != ConnectionPhase.CONNECTED && next != ConnectionPhase.DISCONNECTING) {
                    return;
                }
                setConnectionPhase(next);
            } catch (IllegalArgumentException ignored) {
            }
        }

        @Override
        public void onHandshakeSuccess(LocalTunnelEngine.ConnectionMode mode, boolean isWebSocketFramed) {
            consecutiveKeepAliveFailures.set(0);
            if (vpnState == VPNState.CONNECTED && connectionPhase != ConnectionPhase.CONNECTED) {
                setConnectionPhase(ConnectionPhase.CONNECTED);
            }
        }

        @Override
        public void onHandshakeFailure(VortexLogManager.ErrorCode errorCode, String message) {
            if (userRequestedDisconnect) return;
            if (vpnState == VPNState.CONNECTED) {
                // Once end-to-end tunnel connectivity is verified and CONNECTED, never tear down
                // VortexCore or pause LocalTunnelEngine on individual stream failures; clear DNS cache
                // so the next socket resolves fresh CDN/proxy endpoints transparently.
                LocalTunnelEngine.clearDnsCache();
                return;
            }
            if (isAirplaneModePaused || isWaitingForCellularNetwork || isAirplaneModeActive(VortexVpnService.this)) {
                return;
            }
            if (errorCode != null && !errorCode.isRetryable()) {
                // Even if an upstream proxy or carrier portal rejected authentication/redirect on the current
                // cellular IP, keep the VPN session alive and let the auto-reconnect loop retry automatically!
                LocalTunnelEngine.clearDnsCache();
                sendMessage(MyApplication.getLocalizedString(VortexVpnService.this, R.string.status_auth_failed_auto_retrying));
            }
        }
    };

    // notification
    private Toast toast;
    private int notificationID;
    private long uplinkCounter = 0;
    private long downLinkCounter = 0;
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
                // Debounce screen wake/unlock pulses so interacting with the device never triggers
                // overlapping SOCKS5 probes or repeated reconnection attempts.
                if (vpnState == VPNState.CONNECTED && !isAirplaneModePaused && !isWaitingForCellularNetwork) {
                    long now = System.currentTimeMillis();
                    if (now - lastScreenPulseTimeMs >= 3_000L) {
                        lastScreenPulseTimeMs = now;
                        reconnectScheduler.execute(() -> {
                            try {
                                pulseAllActiveTunnelEngines();
                            } catch (Exception ignored) {
                            }
                        });
                    }
                }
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
                // Keep CPU and Wi-Fi radio in active low-latency state and fire a non-disruptive anti-idle pulse
                // so carrier proxies never drop the tunnel when the screen is off or Android enters Doze mode.
                ensureSessionLocksHeld();
                if (vpnState == VPNState.CONNECTED && !isAirplaneModePaused && !isWaitingForCellularNetwork) {
                    long now = System.currentTimeMillis();
                    if (now - lastScreenPulseTimeMs >= 3_000L) {
                        lastScreenPulseTimeMs = now;
                        reconnectScheduler.execute(() -> {
                            try {
                                pulseAllActiveTunnelEngines();
                            } catch (Exception ignored) {
                            }
                        });
                    }
                }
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
        if (phase == null || this.connectionPhase == phase) return;
        ConnectionPhase prev = this.connectionPhase;
        this.connectionPhase = phase;
        Log.d(TAG, "Phase -> " + phase.name());
        if (phase == ConnectionPhase.CONNECTED && prev != ConnectionPhase.CONNECTED && prev != ConnectionPhase.DEGRADED) {
            dispatchQuickPopupEvent(QuickPopupEvent.CONNECTED_SUCCESS, 0);
        } else if (phase == ConnectionPhase.FAILED && prev != ConnectionPhase.FAILED && !userRequestedDisconnect) {
            dispatchQuickPopupEvent(QuickPopupEvent.CONNECTION_FAILED_RETRYING, reconnectAttempts.get() + 1);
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
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                try {
                    ovpn.abortInFlightHandshake();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private void markAllTunnelEnginesVerified() {
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                try {
                    engine.markTunnelVerified();
                } catch (Exception ignored) {
                }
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
                    ssh.sendAntiIdlePulse();
                } catch (Exception ignored) {
                }
            }
        }
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                try {
                    ovpn.sendAntiIdlePulse();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * Stage-1 V8 Zero-Downtime Soft Hot-Heal:
     * Refreshes DNS caches, drains stale warm pools, and establishes fresh upstream connections
     * across all active LocalTunnelEngine, SshTunnelEngine, and OpenVpnTunnelEngine instances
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
                    ssh.softHealSessionPool();
                } catch (Exception ignored) {
                }
            }
        }
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                try {
                    ovpn.softHealSessionPool();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private boolean performZeroDowntimeSoftHeal(int verifierPort) {
        softHealAllActiveTunnelEnginesQuietly();
        if (verifierPort <= 0 || !requiresTunnelVerification(currentCatchAllProtocol)) {
            return true;
        }
        if (probeViaLocalSocks5(verifierPort, "connectivitycheck.gstatic.com", 80, "/generate_204", false, 3000)) {
            return true;
        }
        if (probeViaLocalSocks5(verifierPort, "connectivitycheck.gstatic.com", 443, "/generate_204", true, 3500)) {
            return true;
        }
        if (probeViaLocalSocks5(verifierPort, "cp.cloudflare.com", 80, "/generate_204", false, 3000)) {
            return true;
        }
        return probeIpLiteralViaLocalSocks5(verifierPort, "1.1.1.1", 80, 2500);
    }

    public static final int HEARTBEAT_DEGRADED_THRESHOLD = 2;
    public static final int HEARTBEAT_RECONNECT_THRESHOLD = 4;
    public static final long ANTI_IDLE_PULSE_INTERVAL_SECONDS = 10L;
    public static final long ANTI_IDLE_QUIET_WINDOW_MS = 8_000L;
    public static final long TRANSIENT_NETWORK_LOSS_GRACE_MS = 3_500L;
    public static final long NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS = 250L;
    public static final long HEARTBEAT_MIN_EVAL_INTERVAL_MS = 4_500L;
    public static final long WATCHDOG_INTERVAL_SECONDS = 5L;
    public static final long WATCHDOG_MAX_BACKGROUND_INTERVAL_SECONDS = 30L;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_1 = 3;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_2 = 6;
    public static final int WATCHDOG_BACKGROUND_STREAK_STEP_3 = 12;
    public static final long WATCHDOG_ANTI_IDLE_QUIET_WINDOW_MS = 4_000L;
    public static final int GRPC_ANTI_IDLE_TIMEOUT_SECONDS = 60;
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
        ensureSessionLocksHeld();
        synchronized (taskLock) {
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
            if (userRequestedDisconnect) {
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
                requestCoreStatsQuietly();
                pulseAllActiveTunnelEngines();
                int verifierPort = currentVerifierPort;
                if (verifierPort > 0 && requiresTunnelVerification(currentCatchAllProtocol)) {
                    evaluateTunnelHeartbeat(verifierPort, ANTI_IDLE_QUIET_WINDOW_MS);
                }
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
        stopKeepAliveHeartbeat();
        consecutiveKeepAliveFailures.set(0);
        ensureSessionLocksHeld();
        lastHeartbeatDownlinkBytes = getCombinedDownlinkBytes();
        lastHeartbeatUplinkBytes = getCombinedUplinkBytes();
        synchronized (taskLock) {
            keepAliveTask = reconnectScheduler.scheduleWithFixedDelay(
                    () -> {
                        try {
                            if (userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) {
                                return;
                            }
                            if (vpnState == VPNState.CONNECTED && vortexCoreProcess != null && vortexCoreProcess.isAlive()) {
                                ensureSessionLocksHeld();
                                pulseAllActiveTunnelEngines();
                                int vPort = currentVerifierPort;
                                if (vPort > 0 && requiresTunnelVerification(currentCatchAllProtocol)) {
                                    evaluateTunnelHeartbeat(vPort, ANTI_IDLE_QUIET_WINDOW_MS);
                                }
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

    private long getCombinedDownlinkBytes() {
        long engineDown = 0L;
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                engineDown += engine.getTotalBytesDownlink();
            }
        }
        long sshDown = 0L;
        synchronized (activeSshEngines) {
            for (SshTunnelEngine ssh : activeSshEngines) {
                sshDown += ssh.getTotalBytesDownlink();
            }
        }
        long ovpnDown = 0L;
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                ovpnDown += ovpn.getTotalBytesDownlink();
            }
        }
        return Math.max(downLinkCounter, Math.max(engineDown, Math.max(sshDown, ovpnDown)));
    }

    private long getCombinedUplinkBytes() {
        long engineUp = 0L;
        synchronized (activeTunnelEngines) {
            for (LocalTunnelEngine engine : activeTunnelEngines) {
                engineUp += engine.getTotalBytesUplink();
            }
        }
        long sshUp = 0L;
        synchronized (activeSshEngines) {
            for (SshTunnelEngine ssh : activeSshEngines) {
                sshUp += ssh.getTotalBytesUplink();
            }
        }
        long ovpnUp = 0L;
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                ovpnUp += ovpn.getTotalBytesUplink();
            }
        }
        return Math.max(uplinkCounter, Math.max(engineUp, Math.max(sshUp, ovpnUp)));
    }

    /**
     * Evaluates tunnel health and enforces the Zero-Idle Always-Active policy without disrupting active browsing:
     * - When active user traffic or relay streams are flowing (downDelta > 0, activeStreams > 0, or downlink activity within 8s),
     *   zero extra SOCKS5 probe connections are opened so user traffic gets 100% of tunnel bandwidth.
     * - When the tunnel has been quiet for >= 8 seconds (`ANTI_IDLE_QUIET_WINDOW_MS`), sends a lightweight in-tunnel micro-pulse
     *   through localVerifierPort so neither carrier CGNAT, proxy, server, nor OS ever places the tunnel into an idle state.
     * - Distinguishes between minor transient fluctuations (`انقطاع خفيف`, absorbed in-place via soft-heal with zero teardown)
     *   and confirmed near-total disconnections (`انقطاع شبه كلي`, which immediately trigger a unified reconnection).
     */
    private void evaluateTunnelHeartbeat(int verifierPort) {
        evaluateTunnelHeartbeat(verifierPort, ANTI_IDLE_QUIET_WINDOW_MS);
    }

    private void evaluateTunnelHeartbeat(int verifierPort, long quietWindowMs) {
        long now = System.currentTimeMillis();
        if (now - lastHeartbeatEvaluationTimeMs < HEARTBEAT_MIN_EVAL_INTERVAL_MS) {
            return;
        }
        if (!heartbeatEvaluationInProgress.compareAndSet(false, true)) {
            return;
        }
        try {
            lastHeartbeatEvaluationTimeMs = now;
            requestCoreStatsQuietly();
            long currentDown = getCombinedDownlinkBytes();
            long currentUp = getCombinedUplinkBytes();
            long downDelta = Math.max(0L, currentDown - lastHeartbeatDownlinkBytes);
            long upDelta = Math.max(0L, currentUp - lastHeartbeatUplinkBytes);
            lastHeartbeatDownlinkBytes = currentDown;
            lastHeartbeatUplinkBytes = currentUp;

            long latestDownlinkActivity = 0L;
            int activeStreams = 0;
            int stalledStreams = 0;
            synchronized (activeTunnelEngines) {
                for (LocalTunnelEngine engine : activeTunnelEngines) {
                    latestDownlinkActivity = Math.max(latestDownlinkActivity, engine.getLastDownlinkActivityTimeMs());
                    activeStreams += engine.getActiveRelayStreams();
                    stalledStreams += engine.getStalledKeyExchangeCount();
                }
            }
            synchronized (activeSshEngines) {
                for (SshTunnelEngine ssh : activeSshEngines) {
                    latestDownlinkActivity = Math.max(latestDownlinkActivity, ssh.getLastDownlinkActivityTimeMs());
                    activeStreams += ssh.getActiveRelayStreams();
                }
            }
            synchronized (activeOpenVpnEngines) {
                for (OpenVpnTunnelEngine ovpn : activeOpenVpnEngines) {
                    latestDownlinkActivity = Math.max(latestDownlinkActivity, ovpn.getLastDownlinkActivityTimeMs());
                    activeStreams += ovpn.getActiveRelayStreams();
                }
            }

            long effectiveQuietThresholdMs = Math.max(quietWindowMs, ANTI_IDLE_QUIET_WINDOW_MS);
            boolean oneWayBlackholeSuspected = downDelta == 0L
                    && (upDelta >= LocalTunnelEngine.MIN_KEY_EXCHANGE_UPLINK_BYTES || stalledStreams >= 2)
                    && (latestDownlinkActivity == 0L || (now - latestDownlinkActivity) >= effectiveQuietThresholdMs);

            boolean recentlyActive = !oneWayBlackholeSuspected && (downDelta > 0L
                    || (activeStreams > 0 && latestDownlinkActivity > 0L && (now - latestDownlinkActivity) < effectiveQuietThresholdMs)
                    || (latestDownlinkActivity > 0L && (now - latestDownlinkActivity) < effectiveQuietThresholdMs));
            if (recentlyActive) {
                consecutiveKeepAliveFailures.set(0);
                reconnectAttempts.set(0);
                if (connectionPhase == ConnectionPhase.DEGRADED) {
                    setConnectionPhase(ConnectionPhase.CONNECTED);
                    VortexLogManager.log("Health", "Tunnel downlink traffic restored — phase -> CONNECTED");
                }
                return;
            }

            // Active Anti-Idle Micro-Pulse through the VPN tunnel whenever quiet for >= 8s (or when a one-way blackhole is suspected)
            boolean domainProbeOk = probeViaLocalSocks5(
                    verifierPort, "connectivitycheck.gstatic.com", 80, "/generate_204", false, 3000);
            if (!domainProbeOk) {
                domainProbeOk = probeIpLiteralViaLocalSocks5(verifierPort, "1.1.1.1", 80, 2500);
            }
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

            int fails = consecutiveKeepAliveFailures.incrementAndGet();

            // Tier 1: Minor fluctuation (انقطاع خفيف) — single probe blip without a multi-stream blackhole.
            // Sustain and refresh the tunnel in-place without triggering a reconnect!
            if (fails == 1 && !oneWayBlackholeSuspected) {
                softHealAllActiveTunnelEnginesQuietly();
                return;
            }

            // Tier 2: Test if in-place zero-downtime soft-healing recovers the tunnel immediately.
            boolean softHealed = performZeroDowntimeSoftHeal(verifierPort);
            if (softHealed) {
                consecutiveKeepAliveFailures.set(0);
                reconnectAttempts.set(0);
                if (connectionPhase == ConnectionPhase.DEGRADED) {
                    setConnectionPhase(ConnectionPhase.CONNECTED);
                }
                return;
            }

            // Tier 3: Confirmed near-total disconnection (انقطاع شبه كلي) — trigger immediate single-flight reconnection!
            if (isNearTotalDisconnection(fails, upDelta, downDelta, stalledStreams, false) && !userRequestedDisconnect) {
                consecutiveKeepAliveFailures.set(0);
                triggerNearTotalDisconnectionReconnect(
                        "Confirmed near-total tunnel disconnection (fails=" + fails + ", upDelta=" + upDelta + ", downDelta=" + downDelta + ")");
            }
        } finally {
            heartbeatEvaluationInProgress.set(false);
        }
    }

    private void triggerNearTotalDisconnectionReconnect(String detail) {
        if (userRequestedDisconnect) return;
        long now = System.currentTimeMillis();
        if (now - lastNearTotalReconnectTimeMs < 10_000L) {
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
            if (pendingNetworkLossGraceTask != null && !pendingNetworkLossGraceTask.isDone()) {
                return;
            }
            // Sustain tunnel sockets in-place during brief cellular tower / LTE<->4G+ handoffs (انقطاع خفيف)
            pulseAllActiveTunnelEngines();
            pendingNetworkLossGraceTask = reconnectScheduler.schedule(() -> {
                synchronized (taskLock) {
                    pendingNetworkLossGraceTask = null;
                }
                if (userRequestedDisconnect) return;
                if (isAirplaneModeActive(VortexVpnService.this)) {
                    handleCellularNetworkLost(true);
                    return;
                }
                if (!hasActiveUnderlyingNetwork()) {
                    // Network remained lost past the 3.5s grace window (انقطاع شبه كلي)
                    handleCellularNetworkLost(false);
                } else {
                    // Transient blip recovered within 3.5s — soft-heal in-place without tearing down the tunnel!
                    softHealAllActiveTunnelEnginesQuietly();
                    consecutiveKeepAliveFailures.set(0);
                    if (vpnState == VPNState.CONNECTED) {
                        setConnectionPhase(ConnectionPhase.CONNECTED);
                    }
                }
            }, TRANSIENT_NETWORK_LOSS_GRACE_MS, TimeUnit.MILLISECONDS);
        }
    }

    public boolean probeIpLiteralViaLocalSocks5(int socksPort, String ipLiteral, int port, int timeoutMs) {
        Socket sock = new Socket();
        this.activeVerifierSocket = sock;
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
            this.activeVerifierSocket = null;
            closeSocketQuietly(sock);
        }
    }

    private void stopKeepAliveHeartbeat() {
        synchronized (taskLock) {
            if (keepAliveTask != null) {
                keepAliveTask.cancel(false);
                keepAliveTask = null;
            }
        }
    }

    private void cancelAutoReconnect() {
        synchronized (taskLock) {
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
        if (userRequestedDisconnect) return;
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

    private void handleCellularNetworkLost(boolean dueToAirplaneMode) {
        handleCellularNetworkLost(dueToAirplaneMode, false);
    }

    private void handleCellularNetworkLost(boolean dueToAirplaneMode, boolean forceEvenIfDisconnected) {
        if (userRequestedDisconnect) return;
        synchronized (vpnStateLock) {
            if (vpnState == VPNState.DISCONNECTED && !forceEvenIfDisconnected) return;
        }
        cancelPendingNetworkLossGraceTask();
        boolean wasAlreadyAirplanePaused = isAirplaneModePaused;
        isAirplaneModePaused = dueToAirplaneMode;
        isWaitingForCellularNetwork = true;
        resetWatchdogDynamicBackoff();
        stopKeepAliveHeartbeat();
        cancelAutoReconnect();
        closeSocketQuietly(activeVerifierSocket);
        pauseAllTunnelEnginesForReconnect();
        LocalTunnelEngine.clearDnsCache();

        setConnectionPhase(dueToAirplaneMode
                ? ConnectionPhase.PAUSED_AIRPLANE_MODE
                : ConnectionPhase.WAITING_FOR_NETWORK);

        synchronized (vpnStateLock) {
            isXrayConfigStale = false;
            if (vpnState != VPNState.DISCONNECTED && vpnState != VPNState.STARTING_LIBXI) {
                setStateRaw(VPNState.STARTING_LIBXI);
            }
        }

        reconnectScheduler.execute(this::stopVortexCore);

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
        if (userRequestedDisconnect) return;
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
        reconnectAttempts.set(0);
        cancelAutoReconnect();
        setConnectionPhase(ConnectionPhase.RECONNECTING);

        if (wasWaitingOrPaused) {
            sendMessage(MyApplication.getLocalizedString(this, R.string.status_network_restored_reconnecting));
            VortexLogManager.log("Network", MyApplication.getLocalizedString(this, R.string.log_network_restored_reconnecting));
            dispatchQuickPopupEvent(QuickPopupEvent.NETWORK_RESTORED_RESUMING, 0);
        }

        synchronized (vpnStateLock) {
            if (userRequestedDisconnect) return;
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

    private void scheduleAutoReconnect(VortexLogManager.ErrorCode reason, String detail) {
        scheduleAutoReconnect(reason, detail, 0L);
    }

    private void scheduleAutoReconnect(VortexLogManager.ErrorCode reason, String detail, long retryAfterMs) {
        if (userRequestedDisconnect) return;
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
            pauseAllTunnelEnginesForReconnect();

            int attempt = Math.max(0, reconnectAttempts.getAndIncrement());
            long delayMs;
            if (attempt == 0 && retryAfterMs == NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS) {
                delayMs = NEAR_TOTAL_RECONNECT_IMMEDIATE_DELAY_MS;
            } else if (attempt == 0) {
                delayMs = Math.max(1050L, retryAfterMs);
            } else {
                delayMs = computeV8TurboReconnectDelayMs(attempt, jitterRandom.nextInt(400), retryAfterMs);
            }
            setConnectionPhase(ConnectionPhase.RECONNECTING);
            VortexLogManager.log("Reconnect",
                    "V8 Immortal Reconnect (" + detail + ") — attempt #" + (attempt + 1) + " in " + delayMs + "ms...");

            pendingReconnectTask = reconnectScheduler.schedule(() -> {
                if (userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) return;
                if (isAirplaneModeActive(VortexVpnService.this) || !hasActiveUnderlyingNetwork()) {
                    handleCellularNetworkLost(isAirplaneModeActive(VortexVpnService.this));
                    return;
                }
                synchronized (vpnStateLock) {
                    if (userRequestedDisconnect) return;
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
                    if (userRequestedDisconnect || isAirplaneModeActive(VortexVpnService.this)) return;
                    cancelPendingNetworkLossGraceTask();

                    if (isAirplaneModePaused
                            || isWaitingForCellularNetwork
                            || connectionPhase == ConnectionPhase.PAUSED_AIRPLANE_MODE
                            || connectionPhase == ConnectionPhase.WAITING_FOR_NETWORK) {
                        lastActiveNetwork = network;
                        triggerImmediateNetworkResume("Cellular network available");
                        return;
                    }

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
                                    reconnectScheduler.execute(() -> {
                                        if (userRequestedDisconnect) return;
                                        if (performZeroDowntimeSoftHeal(currentVerifierPort)) {
                                            consecutiveKeepAliveFailures.set(0);
                                            setConnectionPhase(ConnectionPhase.CONNECTED);
                                        } else {
                                            triggerNearTotalDisconnectionReconnect("Network switched and soft-heal probe failed");
                                        }
                                    });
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
                            reconnectScheduler.execute(() -> {
                                if (!userRequestedDisconnect && vpnState == VPNState.CONNECTED) {
                                    softHealAllActiveTunnelEnginesQuietly();
                                }
                            });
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

    private void setStateRaw(VPNState newState) {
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
        if (command == Command.DISCONNECT) {
            userRequestedDisconnect = true;
            stoppingCoreIntentionally = true;
            isAirplaneModePaused = false;
            isWaitingForCellularNetwork = false;
            lastHandledAirplaneMode = null;
            stopVtxWatchdogTimer();
            stopKeepAliveHeartbeat();
            cancelAutoReconnect();
            final Socket verifierSock = activeVerifierSocket;
            final Process proc = vortexCoreProcess;
            AppDatabase.getIoExecutor().execute(() -> {
                closeSocketQuietly(verifierSock);
                abortAllEnginesForDisconnect();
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
        } else if (command == Command.CONNECT) {
            userRequestedDisconnect = false;
            stoppingCoreIntentionally = false;
            isAirplaneModePaused = false;
            isWaitingForCellularNetwork = false;
            lastHandledAirplaneMode = null;
            reconnectAttempts.set(0);
            cancelAutoReconnect();
            startVtxWatchdogTimer();
            synchronized (vpnStateLock) {
                mustDisconnectVpn = false;
                pendingCommand = Command.CONNECT;
                vpnStateLock.notifyAll();
            }
        } else {
            synchronized (vpnStateLock) {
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
        synchronized (activeOpenVpnEngines) {
            for (OpenVpnTunnelEngine engine : activeOpenVpnEngines) {
                try {
                    engine.stop();
                } catch (Exception e) {
                    Log.e(TAG, "Error stopping OpenVPN tunnel engine", e);
                }
            }
            activeOpenVpnEngines.clear();
        }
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

        stateThread = new Thread(() -> {
            Runnable work = () -> { };

            while (true) {
                stateWorkInProgress = true;
                try {
                    work.run();
                } finally {
                    stateWorkInProgress = false;
                }
                work = () -> { };

                synchronized (vpnStateLock) {
                    while (pendingCommand == Command.NONE && !mustDisconnectVpn && !isXrayConfigStale) {
                        try {
                            vpnStateLock.wait();
                        } catch (InterruptedException e) {
                            Log.d(TAG, "vpnStateLock wait interrupted");
                            return;
                        }
                    }

                    if (pendingCommand == Command.DISCONNECT || mustDisconnectVpn) {
                        pendingCommand = Command.NONE;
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

                        setConnectionPhase(ConnectionPhase.VALIDATING_CONFIG);
                        setStateRaw(VPNState.ESTABLISHING_VPN);

                        work = () -> {
                            acquireHandshakeWakeLock(35_000L);
                            ensureSessionLocksHeld();
                            try {
                                if (!startVPN()) {
                                    Log.e(TAG, "start vpn failed");
                                    setConnectionPhase(ConnectionPhase.FAILED);
                                    setState(VPNState.DISCONNECTED);
                                    return;
                                }

                                setConnectionPhase(ConnectionPhase.STARTING_CORE);
                                setState(VPNState.STARTING_LIBXI);

                                if (isAirplaneModeActive(this) || !hasActiveUnderlyingNetwork()) {
                                    handleCellularNetworkLost(isAirplaneModeActive(this));
                                    return;
                                }

                                if (!startVortexCore()) {
                                    Log.e(TAG, "start VortexCore failed");
                                    if (!userRequestedDisconnect) {
                                        handleAuthOrVerificationFailure("Core start failed");
                                        return;
                                    }
                                    stopVPN();
                                    setConnectionPhase(ConnectionPhase.FAILED);
                                    setState(VPNState.DISCONNECTED);
                                    return;
                                }

                                setConnectionPhase(ConnectionPhase.CORE_READY);
                                if (requiresTunnelVerification(currentCatchAllProtocol)) {
                                    setConnectionPhase(ConnectionPhase.VERIFYING_CONNECTIVITY);
                                    VortexLogManager.log("VPN", "Verifying tunnel internet connectivity...");
                                    if (!verifyTunnelConnectivity(currentVerifierPort)) {
                                        if (userRequestedDisconnect) {
                                            return;
                                        }
                                        handleAuthOrVerificationFailure("Tunnel verification failed");
                                        return;
                                    }
                                }
                                if (userRequestedDisconnect) {
                                    return;
                                }
                                isAirplaneModePaused = false;
                                isWaitingForCellularNetwork = false;
                                markAllTunnelEnginesVerified();
                                reconnectAttempts.set(0);
                                cancelAutoReconnect();
                                setConnectionPhase(ConnectionPhase.CONNECTED);
                                setState(VPNState.CONNECTED);
                                sendMessage("");
                                startKeepAliveHeartbeat();
                                VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");
                            } finally {
                                releaseHandshakeWakeLock();
                            }
                        };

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
                        work = () -> {
                            acquireHandshakeWakeLock(35_000L);
                            try {
                                stopVortexCore();

                                if (userRequestedDisconnect) {
                                    return;
                                }
                                if (isAirplaneModeActive(this) || !hasActiveUnderlyingNetwork()) {
                                    handleCellularNetworkLost(isAirplaneModeActive(this));
                                    return;
                                }

                                setConnectionPhase(ConnectionPhase.STARTING_CORE);
                                setState(VPNState.STARTING_LIBXI);
                                if (!startVortexCore()) {
                                    if (!userRequestedDisconnect) {
                                        handleAuthOrVerificationFailure("Core reload failed");
                                        return;
                                    }
                                    stopVPN();
                                    setConnectionPhase(ConnectionPhase.FAILED);
                                    setState(VPNState.DISCONNECTED);
                                    return;
                                }

                                setConnectionPhase(ConnectionPhase.CORE_READY);
                                if (requiresTunnelVerification(currentCatchAllProtocol)) {
                                    setConnectionPhase(ConnectionPhase.VERIFYING_CONNECTIVITY);
                                    VortexLogManager.log("VPN", "Verifying tunnel internet connectivity...");
                                    if (!verifyTunnelConnectivity(currentVerifierPort)) {
                                        if (userRequestedDisconnect) {
                                            return;
                                        }
                                        handleAuthOrVerificationFailure("Tunnel verification failed");
                                        return;
                                    }
                                }
                                if (userRequestedDisconnect) {
                                    return;
                                }
                                isAirplaneModePaused = false;
                                isWaitingForCellularNetwork = false;
                                markAllTunnelEnginesVerified();
                                reconnectAttempts.set(0);
                                cancelAutoReconnect();
                                setConnectionPhase(ConnectionPhase.CONNECTED);
                                setState(VPNState.CONNECTED);
                                sendMessage("");
                                startKeepAliveHeartbeat();
                                VortexLogManager.log("VPN", "Connected — تم الاتصال بنجاح");
                            } finally {
                                releaseHandshakeWakeLock();
                            }
                        };
                    }
                }
            }
        });
        stateThread.start();

        super.onCreate();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Log.i(TAG, "on start command");

        if (intent == null) {
            return Service.START_NOT_STICKY;
        }

        String action = intent.getAction();
        if (ACTION_RELOAD.equals(action)) {
            synchronized (vpnStateLock) {
                if (vpnState != VPNState.DISCONNECTED && !userRequestedDisconnect) {
                    isXrayConfigStale = true;
                    vpnStateLock.notify();
                }
            }
            return Service.START_NOT_STICKY;
        }

        if (ACTION_STOP.equals(action)) {
            updateCommand(Command.DISCONNECT);
            return Service.START_NOT_STICKY;
        }

        boolean shouldStart = intent.getBooleanExtra("always-on", false)
                || ACTION_START.equals(action);

        if (shouldStart) {
            VortexLogManager.clear();
            LocalTunnelEngine.clearDnsCache();
            updateCommand(Command.CONNECT);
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

        fileDescriptor = vpnBuilder.establish();
        return fileDescriptor != null;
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

    private void handleAuthOrVerificationFailure(String detail) {
        if (userRequestedDisconnect) return;
        stopVortexCore();
        if (userRequestedDisconnect) return;

        if (isAirplaneModeActive(this) || isAirplaneModePaused || !hasActiveUnderlyingNetwork() || isWaitingForCellularNetwork) {
            handleCellularNetworkLost(isAirplaneModeActive(this) || isAirplaneModePaused);
            return;
        }

        setState(VPNState.STARTING_LIBXI);
        String retryMsg = MyApplication.getLocalizedString(this, R.string.status_auth_failed_auto_retrying);
        sendMessage(retryMsg);
        VortexLogManager.logError("VPN", VortexLogManager.ErrorCode.PROTOCOL_AUTH_FAILED,
                MyApplication.getLocalizedString(this, R.string.log_auth_failed_auto_retrying));
        dispatchQuickPopupEvent(QuickPopupEvent.CONNECTION_FAILED_RETRYING, reconnectAttempts.get() + 1);
        scheduleAutoReconnect(VortexLogManager.ErrorCode.PROTOCOL_AUTH_FAILED, detail, 0L);
    }

    @SuppressWarnings("BooleanMethodIsAlwaysInverted")
    private boolean startVortexCore() {
        stoppingCoreIntentionally = false;
        JsonObject config;

        try {
            config = buildXrayConfig();
        } catch (RuntimeException | IOException e) {
            Log.e(TAG, "build xray config", e);
            stopAllTunnelEngines();
            if (userRequestedDisconnect) {
                sendMessage("Error: Could not build xray config: " + e.getClass().getName() + ": " + e.getMessage());
            }
            return false;
        }

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        File configFile = new File(getFilesDir(), "config.json");
        try (java.io.OutputStreamWriter writer = new java.io.OutputStreamWriter(
                new FileOutputStream(configFile), StandardCharsets.UTF_8)) {
            gson.toJson(config, writer);
            writer.flush();
            configFile.setReadable(false, false);
            configFile.setReadable(true, true);
        } catch (IOException e) {
            Log.e(TAG, "write xray config", e);
            stopAllTunnelEngines();
            sendMessage("Error: Write xray config to file: " + e.getMessage());
            return false;
        } finally {
            com.github.vortexvpn.service.sharing.ZeroStringFieldSanitizer.sanitizeOutboundSecrets(config);
        }

        String ipcPath = new File(getCacheDir(), "ipcsock").getAbsolutePath();
        String coreBinaryPath = resolveVortexCoreBinaryPath(getApplicationInfo().nativeLibraryDir);

        ProcessBuilder builder = new ProcessBuilder()
                .redirectErrorStream(true)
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

        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_STREAM);
        try {
            socket.bind(new LocalSocketAddress(ipcPath, LocalSocketAddress.Namespace.FILESYSTEM));
        } catch (IOException e) {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(configFile);
            stopAllTunnelEngines();
            Log.e(TAG, "bind ipc sock", e);
            sendMessage("error: bind ipc socket to file: " + e.getMessage());
            return false;
        }
        Log.i(TAG, "ipc sock bound");

        LocalServerSocket serverSocket;
        try {
            serverSocket = new LocalServerSocket(socket.getFileDescriptor());
            vortexCoreProcess = builder.start();
            socket = serverSocket.accept();
            ipcWriter = socket.getOutputStream();
        } catch (IOException e) {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(configFile);
            stopAllTunnelEngines();
            Log.e(TAG, "listen ipc sock", e);
            sendMessage("error: listen on ipc socket: " + e.getMessage());
            return false;
        }

        FileDescriptor[] fds = {fileDescriptor.getFileDescriptor()};
        socket.setFileDescriptorsForSend(fds);
        try {
            synchronized (ipcWriteLock) {
                ipcWriter.write("ping\n".getBytes(StandardCharsets.US_ASCII));
                ipcWriter.flush();
            }
        } catch (IOException e) {
            com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(configFile);
            stopAllTunnelEngines();
            Log.e(TAG, "write tn ipc sock", e);
            sendMessage("error: write to ipc socket: " + e.getMessage());
            return false;
        }

        // Schedule zero-trace wiping of config.json after VortexCore loads it into memory
        reconnectScheduler.schedule(
                () -> com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(configFile),
                1200L,
                TimeUnit.MILLISECONDS
        );

        // Purge any legacy /files/logs/*.txt files; never write core output to persistent disk files
        MyApplication.purgeSensitiveDiskArtifacts(getFilesDir(), getCacheDir());

        stderrBuffer.clear();

        loggerThread = new Thread(() -> {
            Scanner scanner = new Scanner(vortexCoreProcess.getInputStream());
            while (scanner.hasNextLine()) {
                String rawLine = scanner.nextLine();
                if (rawLine.contains("xray starting") || rawLine.contains("vortexcore start")) {
                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(configFile);
                }

                String safeLine = VortexLogManager.redactSensitive(rawLine);
                Log.d("VortexCore", safeLine);

                stderrBuffer.add(safeLine);
                if (rawLine.contains("panic:") || rawLine.contains("Failed to start:")) {
                    VortexLogManager.log("Core", safeLine);
                }
            }
            scanner.close();
        });
        loggerThread.start();

        LocalSocket finalSocket = socket;
        ipcThread = new Thread(() -> {
            ipcLoop(finalSocket);

            boolean shouldTriggerAutoReconnect = false;
            synchronized (vpnStateLock) {
                if (!stoppingCoreIntentionally
                        && !stateWorkInProgress
                        && vpnState == VPNState.CONNECTED
                        && !userRequestedDisconnect
                        && !isAirplaneModePaused
                        && !isWaitingForCellularNetwork) {
                    shouldTriggerAutoReconnect = true;
                }
            }
            if (shouldTriggerAutoReconnect) {
                VortexLogManager.logError("Core", VortexLogManager.ErrorCode.CORE_EXITED,
                        MyApplication.getLocalizedString(VortexVpnService.this, R.string.log_core_restarting_auto));
                scheduleAutoReconnect(VortexLogManager.ErrorCode.CORE_EXITED, "Core exited unexpectedly");
            }
        });
        ipcThread.start();

        return true;
    }

    private void ipcLoop(LocalSocket socket) {
        ConnectivityManager connectivityManager = getSystemService(ConnectivityManager.class);

        try {
            InputStream reader = socket.getInputStream();

            Field fdField = FileDescriptor.class.getDeclaredField("descriptor");
            fdField.setAccessible(true);

            Scanner scanner = new Scanner(reader);

            while (scanner.hasNextLine()) {
                String line = scanner.nextLine();
                String[] splits = line.split(" ");

                Log.i(TAG, "ipc packet: " + Arrays.toString(splits));

                switch (splits[0]) {
                    case "ping":
                    case "pong":
                        break;
                    case "protect":
                        FileDescriptor[] fds = socket.getAncillaryFileDescriptors();
                        if (fds == null) {
                            Log.e(TAG, "null array");
                            break;
                        }
                        if (fds.length != 1) {
                            Log.e(TAG, "expect 1 fd, found " + fds.length);
                            break;
                        }

                        int fd = fdField.getInt(fds[0]);
                        protectFd(fd);
                        configureNativeProtectedFd(fds[0]);

                        try {
                            Os.close(fds[0]);
                        } catch (ErrnoException e) {
                            Log.e(TAG, "protect os.close", e);
                        }

                        Log.i(TAG, "ipc protect " + fd);

                        synchronized (ipcWriteLock) {
                            ipcWriter.write("protect_ack\n".getBytes(StandardCharsets.US_ASCII));
                            ipcWriter.flush();
                        }
                        break;
                    case "find_process":
                        Pattern re = Pattern.compile("find_process (tcp|udp) ([0-9a-z.:]+) (\\d+) ([0-9a-z.:]+) (\\d+)");
                        Matcher matcher = re.matcher(line);
                        if (!matcher.matches()) {
                            Log.e(TAG, "bad find_process request: " + line);
                            break;
                        }

                        String network = matcher.group(1);
                        String localAddress = matcher.group(2);
                        int localPort = Integer.parseInt(Objects.requireNonNull(matcher.group(3)));
                        String remoteAddress = matcher.group(4);
                        int remotePort = Integer.parseInt(Objects.requireNonNull(matcher.group(5)));

                        Log.d(TAG, "find_process: " + network + " " + localAddress + " " + localPort + " " + remoteAddress + " " + remotePort);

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
                            Log.e(TAG, "getConnectionOwnerUid failed", e);

                            synchronized (ipcWriteLock) {
                                ipcWriter.write("find_process_resp -1\n".getBytes(StandardCharsets.US_ASCII));
                                ipcWriter.flush();
                            }
                        }
                        break;

                    case "stats_resp":
                        long up = Long.parseLong(splits[1]);
                        long down = Long.parseLong(splits[2]);
                        updateNotificationCallback(up, down);
                        break;
                }
            }

            scanner.close();
            Log.i(TAG, "protect loop exit");
        } catch (Exception e) {
            Log.e(TAG, "protect loop", e);
        } finally {
            ipcWriter = null;
        }
    }

    private void stopVortexCore() {
        synchronized (coreProcessLock) {
            stoppingCoreIntentionally = true;
            closeSocketQuietly(activeVerifierSocket);
            abortAllEnginesForDisconnect();
            stopAllTunnelEngines();
            try {
                if (getBaseContext() != null && getFilesDir() != null) {
                    File cfg = new File(getFilesDir(), "config.json");
                    if (cfg.exists()) {
                        File tempWipe = new File(getFilesDir(), "config.json.wipe." + System.nanoTime());
                        if (cfg.renameTo(tempWipe)) {
                            AppDatabase.getIoExecutor().execute(() -> {
                                try {
                                    com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(tempWipe);
                                } catch (Throwable ignored) {
                                }
                            });
                        } else {
                            com.github.vortexvpn.service.sharing.VortexNativeBridge.secureWipeAndDeleteFile(cfg);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }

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
                if (loggerThread != null) loggerThread.join(250);
            } catch (InterruptedException e) {
                Log.e(TAG, "wait for VortexCore", e);
            }

            vortexCoreProcess = null;
            ipcThread = null;
            loggerThread = null;
        }
    }

    private void stopVPN() {
        stopVtxWatchdogTimer();
        stopAllTunnelEngines();

        try {
            if (fileDescriptor != null) {
                fileDescriptor.close();
            }
        } catch (IOException e) {
            Log.e(TAG, "close tun fd", e);
        }
        fileDescriptor = null;

        stopNotificationThread();
        releaseSessionLocks();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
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

    private int computeAdaptiveSocketBufferBytes() {
        int buf = 256 * 1024;
        try {
            android.app.ActivityManager am = getSystemService(android.app.ActivityManager.class);
            if (am != null) {
                android.app.ActivityManager.MemoryInfo mi = new android.app.ActivityManager.MemoryInfo();
                am.getMemoryInfo(mi);
                long totalMb = mi.totalMem / (1024L * 1024L);
                long availMb = mi.availMem / (1024L * 1024L);
                if (mi.lowMemory || (totalMb > 0 && totalMb <= 2048) || (availMb > 0 && availMb < 350)) {
                    buf = 64 * 1024;
                } else if ((totalMb > 0 && totalMb <= 4096) || (availMb > 0 && availMb < 800)) {
                    buf = 128 * 1024;
                } else if (totalMb >= 6144 && availMb >= 1500) {
                    buf = 384 * 1024;
                }
            }
        } catch (Throwable ignored) {
        }
        String netType = detectActiveNetworkTransportType();
        if ("cellular".equals(netType) && buf > 128 * 1024) {
            buf = 128 * 1024;
        }
        return buf;
    }

    private void configureNativeProtectedFd(FileDescriptor fd) {
        if (fd == null || !fd.valid()) return;
        int dynamicBuf = computeAdaptiveSocketBufferBytes();
        try {
            Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_SNDBUF, dynamicBuf);
            Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVBUF, dynamicBuf);
        } catch (Throwable ignored) {
        }
        try {
            Os.setsockoptInt(fd, OsConstants.SOL_SOCKET, OsConstants.SO_KEEPALIVE, 1);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, OsConstants.TCP_NODELAY, 1);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, 4, LocalTunnelEngine.KERNEL_TCP_KEEPIDLE_SECONDS);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, 5, LocalTunnelEngine.KERNEL_TCP_KEEPINTVL_SECONDS);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, 6, LocalTunnelEngine.KERNEL_TCP_KEEPCNT);
            Os.setsockoptInt(fd, OsConstants.IPPROTO_TCP, 18, LocalTunnelEngine.KERNEL_TCP_USER_TIMEOUT_MS);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onRevoke() {
        Log.i(TAG, "on revoke");
        synchronized (vpnStateLock) {
            mustDisconnectVpn = true;
            vpnStateLock.notify();
        }
    }

    private Proxy resolveProxyGroup(String label, String subscription, List<Pair<String, String>> visited) {
        Log.d(TAG, "resolve proxy group " + label + " " + subscription + " " + visited.toString());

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

        if (!proxy.protocol.equals("proxy-group")) {
            return proxy;
        }

        Gson gson = new Gson();
        Outbound<ProxyGroupSettings> proxyGroupSettings = gson.fromJson(proxy.config, new TypeToken<Outbound<ProxyGroupSettings>>() {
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

    private JsonObject buildXrayConfig() throws IOException {
        stopAllTunnelEngines();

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

            currentCatchAllProtocol = (catchAll != null && catchAll.protocol != null) ? catchAll.protocol : "";
            currentVerifierPort = requiresTunnelVerification(currentCatchAllProtocol) ? allocateFreeLocalPort() : 0;
            if (currentVerifierPort > 0) {
                Inbound verifierInbound = new Inbound();
                verifierInbound.tag = "verifier-in";
                verifierInbound.listen = "127.0.0.1";
                verifierInbound.port = currentVerifierPort;
                verifierInbound.protocol = "socks";
                verifierInbound.settings = new HashMap<>();
                verifierInbound.settings.put("auth", "noauth");
                verifierInbound.settings.put("udp", true);
                config.inbounds.add(verifierInbound);
            }

            boolean useTunnelDns = requiresTunnelVerification(currentCatchAllProtocol);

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
                Log.d(TAG, "build xray config: add proxy: " + id + " | " + rule.outboundLabel + " | " + rule.outboundSubscription);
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
            VortexLogManager.log("VPN", "Selected profile: " + connectedProxy + " (" + catchAll.protocol.toUpperCase(Locale.ROOT) + ")");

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
                    Log.i(TAG, "resolved proxy group " + tag + " => " + proxy.label + " " + proxy.subscription);
                }

                if (proxy.protocol.equals("proxy-chain")) {
                    Outbound<ProxyChainSettings> proxyChainOutbound = gson.fromJson(proxy.config, new TypeToken<Outbound<ProxyChainSettings>>() {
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
                            Log.i(TAG, "resolved proxy group " + tag + " => " + p.label + " " + p.subscription);
                        }

                        if (p.protocol.equals("proxy-chain")) {
                            throw new IllegalArgumentException(String.format(Locale.ROOT, getString(R.string.proxy_chain_nesting_error), proxy.label));
                        }

                        Outbound<?> outbound = parseTypedOutbound(gson, p.protocol, p.config);
                        if (i == proxyChains.size() - 1) {
                            outbound.tag = tag;
                        } else {
                            outbound.tag = String.format(Locale.ROOT, "CHAIN #%d %s (%s)", id, each.label, each.subscription);
                        }

                        if (i == 0) {
                            configureOutboundWithTunnelOrResolve(outbound, p.protocol, config.dns);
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
                    Outbound<?> outbound = parseTypedOutbound(gson, proxy.protocol, proxy.config);
                    outbound.tag = tag;

                    if ("ssh".equals(proxy.protocol)) {
                        outbound = buildSshBackedSocksOutbound(outbound, tag);
                    } else if ("openvpn".equals(proxy.protocol)) {
                        outbound = buildOpenVpnBackedSocksOutbound(outbound, tag);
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
                        configureOutboundWithTunnelOrResolve(outbound, proxy.protocol, config.dns);
                    }

                    if (!"blackhole".equals(proxy.protocol) && !"dns".equals(proxy.protocol)) {
                        if (outbound.streamSettings == null) {
                            outbound.streamSettings = new StreamSettings();
                        }
                        if (outbound.streamSettings.sockopt == null) {
                            outbound.streamSettings.sockopt = Sockopt.createV8Default();
                        }
                    }

                    config.outbounds.add(outbound);
                }

                idx++;
            }

            JsonObject configJsonObject = gson.toJsonTree(config).getAsJsonObject();

            if (catchAll.protocol.equals("xray-json")) {
                Subscription catchAllSubscription = AppDatabase.getInstance().subscriptionDao().findByLabel(catchAll.subscription);
                JsonObject xrayJsonObject = gson.fromJson(catchAll.config, JsonObject.class);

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
            }

            sanitizeXrayV26RemovedFields(configJsonObject);
            return configJsonObject;
        } catch (IOException e) {
            Log.wtf(TAG, "build xray config", e);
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
                    // Inject native Xray v26 transport-level anti-idle settings so gRPC HTTP/2 and WebSocket
                    // connections send continuous PING frames and never enter an idle state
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
                            grpc.addProperty("permit_without_stream", true);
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
                null,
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
    private Outbound<Socks5Settings> buildSshBackedSocksOutbound(Outbound<?> rawOutbound, String tag) throws IOException {
        Outbound<SshSettings> sshOutbound = (Outbound<SshSettings>) rawOutbound;
        SshSettings sshSettings = sshOutbound.settings != null ? sshOutbound.settings : new SshSettings();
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
                    "tcp",
                    "",
                    "/"
            );
            localTunnel.setEventListener(tunnelEventListener);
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
        int localSocksPort = sshEngine.start();
        activeSshEngines.add(sshEngine);

        Outbound<Socks5Settings> socksOutbound = new Outbound<>();
        socksOutbound.tag = tag;
        socksOutbound.protocol = "socks";
        socksOutbound.settings = new Socks5Settings();
        socksOutbound.settings.address = "127.0.0.1";
        socksOutbound.settings.port = localSocksPort;
        socksOutbound.streamSettings = new StreamSettings();
        socksOutbound.streamSettings.network = "tcp";
        socksOutbound.streamSettings.security = "none";
        return socksOutbound;
    }

    @SuppressWarnings("unchecked")
    private Outbound<Socks5Settings> buildOpenVpnBackedSocksOutbound(Outbound<?> rawOutbound, String tag) throws IOException {
        Outbound<OpenVpnSettings> ovpnOutbound = (Outbound<OpenVpnSettings>) rawOutbound;
        OpenVpnSettings ovpnSettings = ovpnOutbound.settings != null ? ovpnOutbound.settings : new OpenVpnSettings();
        OvpnParser.PairHostPort hp = OvpnParser.splitHostPort(ovpnSettings.remoteHostPort, 1194);
        String serverHost = hp.host;
        int serverPort = hp.port;

        boolean isUdp = "udp".equalsIgnoreCase(ovpnSettings.proto);
        String connectHost = serverHost;
        int connectPort = serverPort;

        if (ovpnOutbound.vortexTunnel != null) {
            ovpnOutbound.vortexTunnel.normalizeAndMigrate();
        }
        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                isUdp ? "openvpn-udp" : "openvpn",
                isUdp ? "udp" : "tcp",
                "none",
                ovpnOutbound.vortexTunnel
        );
        boolean isTunnelActive = !isUdp && (plan.usePayload || plan.useProxy || plan.useTls || plan.useFragment);

        if (isTunnelActive && !serverHost.isEmpty()) {
            VortexTunnelSettings effectiveVt = prepareEffectiveTunnelSettings(ovpnOutbound, plan);
            LocalTunnelEngine localTunnel = new LocalTunnelEngine(
                    this,
                    effectiveVt,
                    serverHost,
                    serverPort,
                    "tcp",
                    "",
                    "/"
            );
            localTunnel.setEventListener(tunnelEventListener);
            connectPort = localTunnel.start();
            connectHost = "127.0.0.1";
            activeTunnelEngines.add(localTunnel);
        }

        OpenVpnTunnelEngine ovpnEngine = new OpenVpnTunnelEngine(
                this,
                ovpnSettings,
                isUdp ? null : ovpnOutbound.vortexTunnel,
                connectHost,
                connectPort
        );
        int localSocksPort = ovpnEngine.start();
        activeOpenVpnEngines.add(ovpnEngine);

        Outbound<Socks5Settings> socksOutbound = new Outbound<>();
        socksOutbound.tag = tag;
        socksOutbound.protocol = "socks";
        socksOutbound.settings = new Socks5Settings();
        socksOutbound.settings.address = "127.0.0.1";
        socksOutbound.settings.port = localSocksPort;
        socksOutbound.streamSettings = new StreamSettings();
        socksOutbound.streamSettings.network = "tcp";
        socksOutbound.streamSettings.security = "none";
        return socksOutbound;
    }

    public static VortexTunnelSettings prepareEffectiveTunnelSettings(
            Outbound<?> outbound,
            LocalTunnelEngine.TunnelLayerPlan plan) {
        boolean hasVortexTunnel = outbound.vortexTunnel != null;
        VortexTunnelSettings src = hasVortexTunnel ? outbound.vortexTunnel : new VortexTunnelSettings();
        src.normalizeAndMigrate();

        VortexTunnelSettings effective = new VortexTunnelSettings();
        effective.usePayload = plan.usePayload;
        effective.customPayload = src.customPayload;
        effective.useProxy = plan.useProxy;
        effective.proxyEnabled = plan.useProxy;
        effective.remoteProxy = src.remoteProxy;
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

        if (outbound.streamSettings != null && outbound.streamSettings.tlsSettings != null) {
            TLSSettings tls = outbound.streamSettings.tlsSettings;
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

    @SuppressWarnings("unchecked")
    private void configureOutboundWithTunnelOrResolve(Outbound<?> outbound, String protocol, XrayDNS dnsConfig) throws IOException {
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

        LocalTunnelEngine.TunnelLayerPlan plan = LocalTunnelEngine.buildLayerPlan(
                protocol, origNetwork, origSecurity, outbound.vortexTunnel);
        boolean isTunnelActive = plan.usePayload || plan.useProxy || plan.useTls || plan.useFragment;

        if (isTunnelActive) {
            VortexTunnelSettings effectiveVt = prepareEffectiveTunnelSettings(outbound, plan);

            LocalTunnelEngine engine = new LocalTunnelEngine(
                    this,
                    effectiveVt,
                    serverHost,
                    serverPort,
                    origNetwork,
                    wsHost,
                    wsPath
            );
            engine.setPrimaryLoggingEngine(true);
            engine.setEventListener(tunnelEventListener);
            int localPort = engine.start();
            activeTunnelEngines.add(engine);

            redirectOutboundToEndpoint(outbound, protocol, "127.0.0.1", localPort);
            applyLayerPlanToOutboundStreamSettings(outbound, serverHost, wsHost, wsPath, plan);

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
                    Log.w(TAG, "Direct outbound DNS pre-resolve failed for " + serverHost + ", falling back to Xray dialer: " + e.getMessage());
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
            Log.e("VortexVpnService", "Error extracting endpoint from outbound", e);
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
        Log.d(TAG, "protect " + fd);
        protect(fd);
    }

    @Override
    public void protectSocket(Socket socket) {
        Log.d(TAG, "protect socket " + socket);
        protect(socket);
    }

    @Override
    public void protectDatagramSocket(java.net.DatagramSocket socket) {
        Log.d(TAG, "protect datagram socket " + socket);
        protect(socket);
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
        Log.i(TAG, "on destroy");

        userRequestedDisconnect = true;
        cancelAutoReconnect();
        stopKeepAliveHeartbeat();
        releaseHandshakeWakeLock();
        releaseSessionLocks();
        reconnectScheduler.shutdownNow();
        unregisterNetworkMonitor();
        stopAllTunnelEngines();

        try {
            if (stateThread != null) {
                Log.d(TAG, "interrupt state thread");
                stateThread.interrupt();
                stateThread.join();
                stateThread = null;
                Log.d(TAG, "state thread stopped");
            }
        } catch (InterruptedException e) {
            Log.e(TAG, "state thread join interrupted");
        }

        try {
            unregisterReceiver(screenReceiver);
        } catch (Exception ignored) {
        }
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

    /**
     * Verifies true end-to-end internet connectivity through Xray's local SOCKS5 verifier inbound
     * before the VPN is marked as CONNECTED. Prevents false-positive "Connected" states when a front
     * TLS/CDN server accepts the outer socket handshake but drops or rejects the inner VPN protocol.
     */
    private boolean verifyTunnelConnectivity(int verifierPort) {
        if (verifierPort <= 0) {
            return true;
        }
        // Wait up to 2.5s for VortexCore to bind 127.0.0.1:verifierPort
        long waitDeadline = System.currentTimeMillis() + 2500L;
        boolean portReady = false;
        while (System.currentTimeMillis() < waitDeadline
                && !userRequestedDisconnect
                && !isAirplaneModePaused
                && !isWaitingForCellularNetwork) {
            if (vortexCoreProcess != null && !vortexCoreProcess.isAlive()) {
                return false;
            }
            try (Socket check = new Socket()) {
                check.connect(new InetSocketAddress("127.0.0.1", verifierPort), 250);
                portReady = true;
                break;
            } catch (IOException ignored) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        if (!portReady || userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) {
            return false;
        }

        // Wait up to 8000ms for any active SSH or OpenVPN engine to complete its initial session handshake
        // before sending SOCKS5 connectivity probes or starting the stalled key-exchange timer.
        List<SshTunnelEngine> sshSnapshot;
        synchronized (activeSshEngines) {
            sshSnapshot = new ArrayList<>(activeSshEngines);
        }
        for (SshTunnelEngine sshEngine : sshSnapshot) {
            if (userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) return false;
            sshEngine.waitForInitialHandshake(8000L);
        }
        List<OpenVpnTunnelEngine> ovpnSnapshot;
        synchronized (activeOpenVpnEngines) {
            ovpnSnapshot = new ArrayList<>(activeOpenVpnEngines);
        }
        for (OpenVpnTunnelEngine ovpnEngine : ovpnSnapshot) {
            if (userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) return false;
            ovpnEngine.waitForInitialHandshake(8000L);
        }

        String[][] probes = new String[][]{
                {"connectivitycheck.gstatic.com", "80", "/generate_204", "false"},
                {"cp.cloudflare.com", "80", "/generate_204", "false"},
                {"connectivitycheck.gstatic.com", "443", "/generate_204", "true"},
                {"www.google.com", "443", "/generate_204", "true"}
        };

        long verifyStartMs = System.currentTimeMillis();
        long initialUp = getCombinedUplinkBytes();
        long initialDown = getCombinedDownlinkBytes();

        for (int attempt = 0; attempt < 2 && !userRequestedDisconnect && !isAirplaneModePaused && !isWaitingForCellularNetwork; attempt++) {
            for (String[] probe : probes) {
                if (userRequestedDisconnect || isAirplaneModePaused || isWaitingForCellularNetwork) return false;
                if (vortexCoreProcess != null && !vortexCoreProcess.isAlive()) return false;
                String host = probe[0];
                int port = Integer.parseInt(probe[1]);
                String path = probe[2];
                boolean useTls = Boolean.parseBoolean(probe[3]);
                if (probeViaLocalSocks5(verifierPort, host, port, path, useTls, 5500)) {
                    long upDelta = Math.max(16L, getCombinedUplinkBytes() - initialUp);
                    long downDelta = Math.max(16L, getCombinedDownlinkBytes() - initialDown);
                    LocalTunnelEngine.KeyExchangeAssessment ke = LocalTunnelEngine.evaluateKeyExchange(
                            upDelta, downDelta, System.currentTimeMillis() - verifyStartMs, false);
                    if (ke.keysExchanged) {
                        VortexLogManager.log("VPN", "Genuine key exchange verified (" + ke.reason + ", " + ke.keyExchangeLatencyMs + "ms)");
                        return true;
                    }
                }
                // Check if active tunnel engines detected stalled key exchange (uplink sent, 0 downlink received)
                boolean backendSessionConnected = false;
                for (SshTunnelEngine sshEngine : sshSnapshot) {
                    if (sshEngine.isAnySessionConnected()) {
                        backendSessionConnected = true;
                        break;
                    }
                }
                if (!backendSessionConnected) {
                    for (OpenVpnTunnelEngine ovpnEngine : ovpnSnapshot) {
                        if (ovpnEngine.isSessionReady()) {
                            backendSessionConnected = true;
                            break;
                        }
                    }
                }
                long curUpDelta = Math.max(0L, getCombinedUplinkBytes() - initialUp);
                long curDownDelta = Math.max(0L, getCombinedDownlinkBytes() - initialDown);
                LocalTunnelEngine.KeyExchangeAssessment stalledCheck = LocalTunnelEngine.evaluateKeyExchange(
                        curUpDelta, curDownDelta, System.currentTimeMillis() - verifyStartMs, false);
                if (stalledCheck.reconnectionNecessary && !backendSessionConnected) {
                    VortexLogManager.logError("VPN", VortexLogManager.ErrorCode.PROTOCOL_AUTH_FAILED,
                            "Keys not exchanged (" + stalledCheck.reason + ") — triggering fast reconnect");
                    return false;
                }
            }
            if (!userRequestedDisconnect && !isAirplaneModePaused && !isWaitingForCellularNetwork
                    && (vortexCoreProcess == null || vortexCoreProcess.isAlive())) {
                if (probeIpLiteralViaLocalSocks5(verifierPort, "1.1.1.1", 80, 4500)) {
                    return true;
                }
            }
            if (attempt == 0 && !userRequestedDisconnect && !isAirplaneModePaused && !isWaitingForCellularNetwork) {
                try {
                    Thread.sleep(250);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
    }

    public boolean probeViaLocalSocks5(
            int socksPort,
            String targetHost,
            int targetPort,
            String path,
            boolean useTls,
            int timeoutMs) {
        Socket sock = new Socket();
        this.activeVerifierSocket = sock;
        try {
            sock.connect(new InetSocketAddress("127.0.0.1", socksPort), Math.min(2500, timeoutMs));
            sock.setSoTimeout(timeoutMs);
            sock.setTcpNoDelay(true);

            InputStream in = sock.getInputStream();
            OutputStream out = sock.getOutputStream();

            // 1. SOCKS5 No-Auth Greeting
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            int ver = in.read();
            int method = in.read();
            if (ver != 0x05 || method != 0x00) {
                return false;
            }

            // 2. SOCKS5 CONNECT with Domain ATYP (0x03) so remote VPN server resolves targetHost
            byte[] hostBytes = targetHost.getBytes(StandardCharsets.US_ASCII);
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
            if (!readExact(in, replyHdr, 4) || replyHdr[0] != 0x05 || replyHdr[1] != 0x00) {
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
                javax.net.ssl.SSLContext sslContext = javax.net.ssl.SSLContext.getInstance("TLS");
                sslContext.init(null, com.github.vortexvpn.Utils.trustAllCerts, new SecureRandom());
                javax.net.ssl.SSLSocket sslSocket = (javax.net.ssl.SSLSocket) sslContext.getSocketFactory()
                        .createSocket(sock, targetHost, targetPort, true);
                sslSocket.setSoTimeout(timeoutMs);
                javax.net.ssl.SSLParameters params = sslSocket.getSSLParameters();
                params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(targetHost)));
                sslSocket.setSSLParameters(params);
                sslSocket.startHandshake();
                streamSocket = sslSocket;
                in = streamSocket.getInputStream();
                out = streamSocket.getOutputStream();
            }

            // 3. Send HTTP GET /generate_204 and verify genuine HTTP 204 No Content response
            String httpReq = "GET " + path + " HTTP/1.1\r\n"
                    + "Host: " + targetHost + "\r\n"
                    + "User-Agent: Mozilla/5.0\r\n"
                    + "Connection: close\r\n\r\n";
            out.write(httpReq.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            StringBuilder statusLine = new StringBuilder();
            int b;
            while (statusLine.length() < 128 && (b = in.read()) != -1) {
                if (b == '\n') break;
                if (b != '\r') statusLine.append((char) b);
            }
            String line = statusLine.toString().trim();
            return line.startsWith("HTTP/1.1 204") || line.startsWith("HTTP/1.0 204");
        } catch (Exception e) {
            Log.d(TAG, "Connectivity probe to " + targetHost + ":" + targetPort + " failed: " + e.getMessage());
            return false;
        } finally {
            this.activeVerifierSocket = null;
            closeSocketQuietly(sock);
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
