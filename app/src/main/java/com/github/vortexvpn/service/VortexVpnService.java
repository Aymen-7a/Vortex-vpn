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
import android.net.VpnService;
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
import java.util.concurrent.TimeUnit;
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
import com.github.vortexvpn.ui.CrashLogActivity;
import com.github.vortexvpn.ui.home.MainActivity;
import com.github.vortexvpn.xrayconfig.Config;
import com.github.vortexvpn.xrayconfig.DNSServer;
import com.github.vortexvpn.xrayconfig.HttpSettings;
import com.github.vortexvpn.xrayconfig.HysteriaSettings;
import com.github.vortexvpn.xrayconfig.Inbound;
import com.github.vortexvpn.xrayconfig.LabelSubscription;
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
import com.github.vortexvpn.xrayconfig.TrojanSettings;
import com.github.vortexvpn.xrayconfig.VlessSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.WireguardSettings;
import com.github.vortexvpn.xrayconfig.WsSettings;
import com.github.vortexvpn.xrayconfig.XrayDNS;

public class VortexVpnService extends VpnService implements SocketProtect {
    public static final String ACTION_START = "com.github.vortexvpn.START";
    public static final String ACTION_STOP = "com.github.vortexvpn.STOP";
    public static final String ACTION_RELOAD = "com.github.vortexvpn.RELOAD";

    private final String TAG = "VortexVpnService";

    // service binder related
    private final IBinder binder = new VortexVpnBinder();
    private final Set<VPNStateListener> listeners = new HashSet<>();

    // vpn state
    private Thread stateThread = null;
    private volatile VPNState vpnState = VPNState.DISCONNECTED;
    private final Object vpnStateLock = new Object();

    // call vpnStateLock.notify() after modifying any of the 3 values below
    private Command pendingCommand = Command.NONE;
    private boolean mustDisconnectVpn = false;
    private boolean isXrayConfigStale = false;

    // libxivpn process
    private ParcelFileDescriptor fileDescriptor;
    private final CircularFifoQueue<String> stderrBuffer = new CircularFifoQueue<>(30);
    private Process libxivpnProcess = null;
    private Thread loggerThread = null;
    private Thread ipcThread = null;

    // ipc
    private OutputStream ipcWriter = null;
    private final Object ipcWriteLock = new Object();

    // Local tunnel engines for custom payloads / TLS wrapping / remote proxy / SSH / OpenVPN
    private final List<LocalTunnelEngine> activeTunnelEngines = Collections.synchronizedList(new ArrayList<>());
    private final List<SshTunnelEngine> activeSshEngines = Collections.synchronizedList(new ArrayList<>());
    private final List<OpenVpnTunnelEngine> activeOpenVpnEngines = Collections.synchronizedList(new ArrayList<>());

    // notification
    private Toast toast;
    private int notificationID;
    private long uplinkCounter = 0;
    private long downLinkCounter = 0;
    private long lastUpdate = 0;
    private String connectedProxy = "";
    private Thread notificationThread = null;
    private final BroadcastReceiver screenReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (Intent.ACTION_SCREEN_ON.equals(intent.getAction())) {
                synchronized (vpnStateLock) {
                    if (vpnState == VPNState.DISCONNECTED) return;
                }
                startNotificationThread();
            } else if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                stopNotificationThread();
            }
        }
    };

    public static void markConfigStale(Context context) {
        Intent intent = new Intent(context, VortexVpnService.class);
        intent.setAction(ACTION_RELOAD);
        context.startService(intent);
    }

    private void setStateRaw(VPNState newState) {
        Log.w(TAG, "state: " + newState.name());
        VortexLogManager.log("VPN", "State changed: " + newState.name());

        new Handler(Looper.getMainLooper()).post(() -> {
            synchronized (listeners) {
                for (VPNStateListener listener : listeners) {
                    listener.onStateChanged(newState);
                }
            }
        });

        vpnState = newState;
    }

    private void setState(VPNState newState) {
        synchronized (vpnStateLock) {
            setStateRaw(newState);
        }
    }

    private void sendMessage(String msg) {
        new Handler(Looper.getMainLooper()).post(() -> {
            synchronized (listeners) {
                for (VPNStateListener listener : listeners) {
                    listener.onMessage(msg);
                }
            }
        });
    }

    private void updateCommand(Command command) {
        synchronized (vpnStateLock) {
            pendingCommand = command;
            vpnStateLock.notify();
        }
    }

    private void stopNotificationThread() {
        if (notificationThread != null) {
            try {
                notificationThread.interrupt();
                notificationThread.join();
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
    }

    @Override
    public void onCreate() {
        Log.i(TAG, "on create");

        IntentFilter intentFilter = new IntentFilter();
        intentFilter.addAction(Intent.ACTION_SCREEN_ON);
        intentFilter.addAction(Intent.ACTION_SCREEN_OFF);

        registerReceiver(screenReceiver, intentFilter);

        stateThread = new Thread(() -> {
            Runnable work = () -> { };

            while (true) {
                work.run();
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

                    isXrayConfigStale = false;

                    if (pendingCommand == Command.CONNECT) {
                        pendingCommand = Command.NONE;

                        if (vpnState != VPNState.DISCONNECTED) continue;

                        setStateRaw(VPNState.ESTABLISHING_VPN);

                        work = () -> {
                            if (!startVPN()) {
                                Log.e(TAG, "start vpn failed");
                                setState(VPNState.DISCONNECTED);
                                return;
                            }

                            setState(VPNState.STARTING_LIBXI);
                            if (!startLibxi()) {
                                Log.e(TAG, "start libxi failed");
                                stopVPN();
                                setState(VPNState.DISCONNECTED);
                                return;
                            }

                            setState(VPNState.CONNECTED);
                        };

                    } else if (pendingCommand == Command.DISCONNECT || mustDisconnectVpn) {
                        pendingCommand = Command.NONE;
                        mustDisconnectVpn = false;

                        if (vpnState != VPNState.CONNECTED) continue;

                        setStateRaw(VPNState.STOPPING_LIBXI);
                        work = () -> {
                            stopLibxivpn();

                            setState(VPNState.STOPPING_VPN);
                            stopVPN();

                            setState(VPNState.DISCONNECTED);
                        };

                    } else {
                        // reload
                        if (vpnState != VPNState.CONNECTED) continue;

                        setStateRaw(VPNState.STOPPING_LIBXI);
                        work = () -> {
                            stopLibxivpn();

                            setState(VPNState.STARTING_LIBXI);
                            if (!startLibxi()) {
                                stopVPN();
                                setState(VPNState.DISCONNECTED);
                                return;
                            }

                            setState(VPNState.CONNECTED);

                            new Handler(Looper.getMainLooper()).post(() -> {
                                if (toast != null) {
                                    toast.cancel();
                                }
                                toast = Toast.makeText(this, R.string.xray_config_reloaded, Toast.LENGTH_SHORT);
                                toast.show();
                            });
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
        if (ACTION_RELOAD.equals(action) || "cn.gov.xivpn2.RELOAD".equals(action)) {
            synchronized (vpnStateLock) {
                isXrayConfigStale = true;
                vpnStateLock.notify();
            }
            return Service.START_NOT_STICKY;
        }

        boolean shouldStart = intent.getBooleanExtra("always-on", true)
                || ACTION_START.equals(action)
                || "cn.gov.xivpn2.START".equals(action);

        if (shouldStart) {
            updateCommand(Command.CONNECT);
        } else if (ACTION_STOP.equals(action) || "cn.gov.xivpn2.STOP".equals(action)) {
            updateCommand(Command.DISCONNECT);
        }

        return Service.START_NOT_STICKY;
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

        Intent intentReload = new Intent(this, VortexVpnService.class);
        intentReload.setAction(ACTION_RELOAD);

        long currentTime = System.currentTimeMillis();
        float upSpeed = (float) (up - uplinkCounter) / ((currentTime - lastUpdate) / 1000f);
        float downSpeed = (float) (down - downLinkCounter) / ((currentTime - lastUpdate) / 1000f);

        if (upSpeed < 0) upSpeed = 0;
        if (downSpeed < 0) downSpeed = 0;

        lastUpdate = currentTime;
        uplinkCounter = up;
        downLinkCounter = down;

        String formatedUp = String.format("%.2f KB/s", (upSpeed / 1024f));
        if (upSpeed >= 1024 * 1024) formatedUp = String.format("%.2f MB/s", (upSpeed / 1024f / 1024f));
        String formatedDown = String.format("%.2f KB/s", (downSpeed / 1024f));
        if (downSpeed >= 1024 * 1024) formatedDown = String.format("%.2f MB/s", (downSpeed / 1024f / 1024f));

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "VortexVPNService");
        builder.setContentTitle(connectedProxy);
        builder.setContentText("↑ " + formatedUp + " ↓ " + formatedDown);
        builder.setSmallIcon(R.drawable.baseline_vpn_key_24);
        builder.setPriority(NotificationCompat.PRIORITY_MAX);
        builder.setOngoing(true);
        builder.setContentIntent(PendingIntent.getActivity(this, 20, new Intent(this, MainActivity.class), PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        builder.addAction(R.drawable.baseline_refresh_24, getString(R.string.restart), PendingIntent.getService(this, 30, intentReload, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));

        NotificationManager notificationManager = getSystemService(NotificationManager.class);
        notificationManager.notify(notificationID, builder.build());
    }

    private boolean startVPN() {
        Log.i(TAG, "start foreground");

        notificationID = NotificationID.getID();
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "VortexVPNService");
        builder.setContentTitle("Starting...");
        builder.setSmallIcon(R.drawable.baseline_vpn_key_24);
        builder.setPriority(NotificationCompat.PRIORITY_MAX);
        builder.setOngoing(true);
        builder.setContentIntent(PendingIntent.getActivity(this, 20, new Intent(this, MainActivity.class), PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        startForeground(notificationID, builder.build());

        startNotificationThread();
        updateNotificationCallback(0, 0);
        lastUpdate = System.currentTimeMillis();
        uplinkCounter = 0;
        downLinkCounter = 0;

        Intent intent = prepare(this);
        if (intent != null) {
            Log.e(TAG, "vpn not prepared");
            return false;
        }

        Builder vpnBuilder = new Builder();
        vpnBuilder.addRoute("0.0.0.0", 0);
        vpnBuilder.addAddress("10.89.64.1", 32);
        vpnBuilder.addDnsServer("8.8.8.8");
        vpnBuilder.addDnsServer("8.8.4.4");

        if (PreferenceManager.getDefaultSharedPreferences(this).getBoolean("ipv6", false)) {
            Log.d(TAG, "ipv6 enabled");
            vpnBuilder.addAddress("fc00:8964::", 128);
            vpnBuilder.addRoute("[::]", 0);
        }

        Set<String> apps = getSharedPreferences(MyApplication.PREFS_NAME, MODE_PRIVATE).getStringSet("APP_LIST", new HashSet<>());
        boolean blacklist = PreferenceManager.getDefaultSharedPreferences(this).getString("split_tunnel_mode", "Blacklist").equals("Blacklist");

        Log.i(TAG, "is blacklist: " + blacklist);
        for (String app : apps) {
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
                vpnBuilder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }
        }

        fileDescriptor = vpnBuilder.establish();
        return fileDescriptor != null;
    }

    @SuppressWarnings("BooleanMethodIsAlwaysInverted")
    private boolean startLibxi() {
        JsonObject config;

        try {
            config = buildXrayConfig();
        } catch (RuntimeException | IOException e) {
            Log.e(TAG, "build xray config", e);
            sendMessage("Error: Could not build xray config: " + e.getClass().getName() + ": " + e.getMessage());
            return false;
        }

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        String xrayConfig = gson.toJson(config);
        Log.i(TAG, "xray config: " + xrayConfig);

        try {
            FileOutputStream configStream = new FileOutputStream(new File(getFilesDir(), "config.json"));
            configStream.write(xrayConfig.getBytes(StandardCharsets.UTF_8));
            configStream.close();
        } catch (IOException e) {
            Log.e(TAG, "write xray config", e);
            sendMessage("Error: Write xray config to file: " + e.getMessage());
            return false;
        }

        String ipcPath = new File(getCacheDir(), "ipcsock").getAbsolutePath();

        ProcessBuilder builder = new ProcessBuilder().redirectErrorStream(true).directory(getFilesDir()).command(getApplicationInfo().nativeLibraryDir + "/libxivpn.so");
        Map<String, String> env = builder.environment();
        env.put("IPC_PATH", ipcPath);
        env.put("XRAY_LOCATION_ASSET", getFilesDir().getAbsolutePath());

        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_STREAM);
        try {
            socket.bind(new LocalSocketAddress(ipcPath, LocalSocketAddress.Namespace.FILESYSTEM));
        } catch (IOException e) {
            Log.e(TAG, "bind ipc sock", e);
            sendMessage("error: bind ipc socket to file: " + e.getMessage());
            return false;
        }
        Log.i(TAG, "ipc sock bound");

        LocalServerSocket serverSocket;
        try {
            serverSocket = new LocalServerSocket(socket.getFileDescriptor());
            libxivpnProcess = builder.start();
            socket = serverSocket.accept();
            ipcWriter = socket.getOutputStream();
        } catch (IOException e) {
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
            Log.e(TAG, "write tn ipc sock", e);
            sendMessage("error: write to ipc socket: " + e.getMessage());
            return false;
        }

        String logFile = "";
        if (PreferenceManager.getDefaultSharedPreferences(this).getBoolean("logs", false)) {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss-SSS", Locale.getDefault());
            String datetime = sdf.format(new Date());
            logFile = getFilesDir().getAbsolutePath() + "/logs/" + datetime + ".txt";
            new File(getFilesDir().getAbsolutePath(), "logs").mkdirs();
        }
        Log.i(TAG, "log file: " + logFile);

        PrintStream log = null;
        if (!logFile.isEmpty()) {
            try {
                log = new PrintStream(logFile);
            } catch (Exception e) {
                Log.e(TAG, "create libxivpn log", e);
                sendMessage("error: create libxivpn log: " + e.getMessage());
                return false;
            }
        }

        stderrBuffer.clear();

        PrintStream log_ = log;
        loggerThread = new Thread(() -> {
            Scanner scanner = new Scanner(libxivpnProcess.getInputStream());
            while (scanner.hasNextLine()) {
                String line = scanner.nextLine();
                Log.d("libxivpn", line);

                if (log_ != null) {
                    log_.println(line);
                }

                stderrBuffer.add(line);
                if (line.contains("[Warning]") || line.contains("[Error]") || line.contains("started") || line.contains("failed")) {
                    VortexLogManager.log("Core", line);
                }
            }
            if (log_ != null) {
                log_.close();
            }
            scanner.close();
        });
        loggerThread.start();

        LocalSocket finalSocket = socket;
        ipcThread = new Thread(() -> {
            ipcLoop(finalSocket);

            synchronized (vpnStateLock) {
                if (vpnState != VPNState.STOPPING_LIBXI) {
                    sendMessage("error: libxivpn exit unexpectedly. check notifications for detail");
                    mustDisconnectVpn = true;
                    vpnStateLock.notify();
                }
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

    private void stopLibxivpn() {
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
            if (libxivpnProcess != null) {
                if (!libxivpnProcess.waitFor(5, TimeUnit.SECONDS)) {
                    sendMessage("error: timeout when waiting for libxivpn exit");
                    libxivpnProcess.destroyForcibly();
                    libxivpnProcess.waitFor();
                }
            }
            if (ipcThread != null) ipcThread.join();
            if (loggerThread != null) loggerThread.join();
        } catch (InterruptedException e) {
            Log.e(TAG, "wait for libxivpn", e);
        }

        if (libxivpnProcess != null) {
            int exitValue = libxivpnProcess.exitValue();
            if (exitValue != 0 && exitValue != 143) {
                Log.e(TAG, "libxivpn process crashed with value " + exitValue);

                SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss-SSS", Locale.getDefault());
                String datetime = sdf.format(new Date());
                File file = new File(getCacheDir(), "crash_" + datetime + ".txt");

                try {
                    FileOutputStream outputStream = new FileOutputStream(file);
                    outputStream.write("Libxivpn exited unexpectedly.\n".getBytes(StandardCharsets.UTF_8));
                    outputStream.write(("Exit code " + exitValue + "\n\n").getBytes(StandardCharsets.UTF_8));
                    outputStream.write("Last 30 lines of log before exit:\n\n".getBytes(StandardCharsets.UTF_8));
                    for (String line : stderrBuffer) {
                        outputStream.write(line.getBytes(StandardCharsets.UTF_8));
                        outputStream.write('\n');
                    }
                    outputStream.close();
                } catch (IOException e) {
                    Log.e(TAG, "write crash log", e);
                }

                Intent intent = new Intent(this, CrashLogActivity.class);
                intent.putExtra("FILE", "crash_" + datetime + ".txt");

                Notification notification = new Notification.Builder(this, "VortexVPNService").setContentTitle(getString(R.string.vpn_process_crashed)).setContentText(getString(R.string.click_to_open_crash_log)).setSmallIcon(R.drawable.baseline_error_24).setContentIntent(PendingIntent.getActivity(this, 1, intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE)).build();
                getSystemService(NotificationManager.class).notify(NotificationID.getID(), notification);
            }
        }
    }

    private void stopVPN() {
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
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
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

            SharedPreferences sp = getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE);
            String selectedLabel = sp.getString("SELECTED_LABEL", "No Proxy (Bypass Mode)");
            String selectedSubscription = sp.getString("SELECTED_SUBSCRIPTION", "none");
            Proxy catchAll = AppDatabase.getInstance().proxyDao().find(selectedLabel, selectedSubscription);
            if (catchAll == null) {
                catchAll = AppDatabase.getInstance().proxyDao().find("No Proxy (Bypass Mode)", "none");
            }

            boolean isTcpOnlyCatchAll = "ssh".equals(catchAll.protocol) || "openvpn".equals(catchAll.protocol);

            config.dns = DNS.readDNSSettings(getFilesDir());
            if (config.dns.hosts == null) {
                config.dns.hosts = new HashMap<>();
            }
            if (isTcpOnlyCatchAll && config.dns.servers != null) {
                for (DNSServer server : config.dns.servers) {
                    if ("1.1.1.1".equals(server.address)) {
                        server.address = "tcp://1.1.1.1";
                    } else if ("1.0.0.1".equals(server.address) || "8.8.8.8".equals(server.address)) {
                        server.address = "tcp://8.8.8.8";
                    }
                }
            }

            List<RoutingRule> rules = Rules.readRules(getFilesDir());
            if (rules == null) {
                rules = new ArrayList<>();
            }

            // Ensure port 53 DNS traffic is intercepted by Built-in DNS Server when using TCP-only SOCKS tunnels (SSH/OpenVPN)
            if (isTcpOnlyCatchAll) {
                boolean hasDnsRule = false;
                for (RoutingRule r : rules) {
                    if ("Built-in DNS Server".equals(r.outboundLabel) || "53".equals(r.port)) {
                        hasDnsRule = true;
                        break;
                    }
                }
                if (!hasDnsRule && AppDatabase.getInstance().proxyDao().find("Built-in DNS Server", "none") != null) {
                    RoutingRule dnsRule = new RoutingRule();
                    dnsRule.inboundTag = List.of("tun-in");
                    dnsRule.port = "53";
                    dnsRule.network = "tcp,udp";
                    dnsRule.outboundLabel = "Built-in DNS Server";
                    dnsRule.outboundSubscription = "none";
                    rules.add(0, dnsRule);
                }
            }

            config.routing = new Routing();
            config.routing.rules = rules;

            String leakProtectionMode = preferences.getString("leak_protection_mode", "Disabled");
            Log.d(TAG, "leak protection mode " + leakProtectionMode);
            if (!"Disabled".equals(leakProtectionMode)) {
                RoutingRule leakProtectionRule = new RoutingRule();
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
            VortexLogManager.log("VPN", "Selected profile: " + connectedProxy + " (" + catchAll.protocol.toUpperCase(Locale.ROOT) + ")");

            ArrayList<Long> proxyIdsList = new ArrayList<>(proxyIds);
            proxyIdsList.remove(catchAll.id);
            proxyIdsList.add(0, catchAll.id);

            int idx = 0;
            for (Long id : proxyIdsList) {
                Proxy proxy = AppDatabase.getInstance().proxyDao().findById(id);
                String tag = String.format(Locale.ROOT, "#%d %s (%s)", id, proxy.label, proxy.subscription);

                if (proxy.protocol.equals("proxy-group")) {
                    proxy = resolveProxyGroup(proxy.label, proxy.subscription, new ArrayList<>());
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

                        if (p.protocol.equals("proxy-group")) {
                            p = resolveProxyGroup(p.label, p.subscription, new ArrayList<>());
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
                        // Strip deprecated nonIPQuery / blockTypes from Built-in DNS Server outbound
                        ((Outbound<Object>) outbound).settings = new HashMap<>();
                    } else {
                        configureOutboundWithTunnelOrResolve(outbound, proxy.protocol, config.dns);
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

            return configJsonObject;
        } catch (IOException e) {
            Log.wtf(TAG, "build xray config", e);
            throw e;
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
        return gson.fromJson(configJson, type);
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

        boolean hasRemoteProxy = sshOutbound.vortexTunnel != null
                && sshOutbound.vortexTunnel.remoteProxy != null
                && !sshOutbound.vortexTunnel.remoteProxy.trim().isEmpty();
        boolean isTunnelActive = sshOutbound.vortexTunnel != null
                && (sshOutbound.vortexTunnel.usePayload || sshOutbound.vortexTunnel.useTls || hasRemoteProxy);

        if (isTunnelActive && !serverHost.isEmpty()) {
            LocalTunnelEngine localTunnel = new LocalTunnelEngine(
                    this,
                    sshOutbound.vortexTunnel,
                    serverHost,
                    serverPort,
                    "tcp",
                    "",
                    "/"
            );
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

        boolean hasRemoteProxy = ovpnOutbound.vortexTunnel != null
                && ovpnOutbound.vortexTunnel.remoteProxy != null
                && !ovpnOutbound.vortexTunnel.remoteProxy.trim().isEmpty();
        boolean isTunnelActive = !isUdp
                && ovpnOutbound.vortexTunnel != null
                && (ovpnOutbound.vortexTunnel.usePayload || ovpnOutbound.vortexTunnel.useTls || hasRemoteProxy);

        if (isTunnelActive && !serverHost.isEmpty()) {
            LocalTunnelEngine localTunnel = new LocalTunnelEngine(
                    this,
                    ovpnOutbound.vortexTunnel,
                    serverHost,
                    serverPort,
                    "tcp",
                    "",
                    "/"
            );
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

    private void configureOutboundWithTunnelOrResolve(Outbound<?> outbound, String protocol, XrayDNS dnsConfig) throws IOException {
        Pair<String, Integer> targetEndpoint = extractEndpointFromOutbound(outbound, protocol);
        if (targetEndpoint == null || targetEndpoint.first == null || targetEndpoint.first.isEmpty()) {
            return;
        }

        String serverHost = targetEndpoint.first;
        int serverPort = targetEndpoint.second;

        boolean hasRemoteProxy = outbound.vortexTunnel != null
                && outbound.vortexTunnel.remoteProxy != null
                && !outbound.vortexTunnel.remoteProxy.trim().isEmpty();
        boolean isTunnelActive = outbound.vortexTunnel != null
                && (outbound.vortexTunnel.usePayload || outbound.vortexTunnel.useTls || hasRemoteProxy);

        if (isTunnelActive) {
            String origNetwork = (outbound.streamSettings != null && outbound.streamSettings.network != null)
                    ? outbound.streamSettings.network : "tcp";
            String wsHost = "";
            String wsPath = "/";

            if (outbound.streamSettings != null) {
                if ("ws".equals(origNetwork) && outbound.streamSettings.wsSettings != null) {
                    if (outbound.streamSettings.wsSettings.host != null && !outbound.streamSettings.wsSettings.host.isEmpty()) {
                        wsHost = outbound.streamSettings.wsSettings.host;
                    }
                    if (outbound.streamSettings.wsSettings.path != null && !outbound.streamSettings.wsSettings.path.isEmpty()) {
                        wsPath = outbound.streamSettings.wsSettings.path;
                    }
                } else if ("httpupgrade".equals(origNetwork) && outbound.streamSettings.httpupgradeSettings != null) {
                    if (outbound.streamSettings.httpupgradeSettings.host != null && !outbound.streamSettings.httpupgradeSettings.host.isEmpty()) {
                        wsHost = outbound.streamSettings.httpupgradeSettings.host;
                    }
                    if (outbound.streamSettings.httpupgradeSettings.path != null && !outbound.streamSettings.httpupgradeSettings.path.isEmpty()) {
                        wsPath = outbound.streamSettings.httpupgradeSettings.path;
                    }
                } else if ("xhttp".equals(origNetwork) && outbound.streamSettings.xHttpSettings != null) {
                    if (outbound.streamSettings.xHttpSettings.host != null && !outbound.streamSettings.xHttpSettings.host.isEmpty()) {
                        wsHost = outbound.streamSettings.xHttpSettings.host;
                    }
                    if (outbound.streamSettings.xHttpSettings.path != null && !outbound.streamSettings.xHttpSettings.path.isEmpty()) {
                        wsPath = outbound.streamSettings.xHttpSettings.path;
                    }
                }

                // Fallback SNI from streamSettings.tlsSettings if tunnel SNI was left blank
                if ((outbound.vortexTunnel.sni == null || outbound.vortexTunnel.sni.trim().isEmpty())
                        && outbound.streamSettings.tlsSettings != null
                        && outbound.streamSettings.tlsSettings.serverName != null
                        && !outbound.streamSettings.tlsSettings.serverName.trim().isEmpty()) {
                    outbound.vortexTunnel.sni = outbound.streamSettings.tlsSettings.serverName.trim();
                }
            }

            LocalTunnelEngine engine = new LocalTunnelEngine(
                    this,
                    outbound.vortexTunnel,
                    serverHost,
                    serverPort,
                    origNetwork,
                    wsHost,
                    wsPath
            );
            int localPort = engine.start();
            activeTunnelEngines.add(engine);

            redirectOutboundToEndpoint(outbound, protocol, "127.0.0.1", localPort);

            if (outbound.vortexTunnel.usePayload) {
                // LocalTunnelEngine performs the HTTP/WebSocket handshake and frames/unframes WS if needed
                outbound.streamSettings = new StreamSettings();
                outbound.streamSettings.network = "tcp";
                outbound.streamSettings.security = "none";
            } else {
                // Only TLS or Remote Proxy is active: preserve Xray's transport (ws, grpc, tcp, etc.) and strip outer TLS
                if (outbound.streamSettings == null) {
                    outbound.streamSettings = new StreamSettings();
                    outbound.streamSettings.network = "tcp";
                }
                if ("ws".equals(outbound.streamSettings.network)) {
                    if (outbound.streamSettings.wsSettings == null) {
                        outbound.streamSettings.wsSettings = new WsSettings();
                        outbound.streamSettings.wsSettings.path = "/";
                    }
                    if (outbound.streamSettings.wsSettings.host == null || outbound.streamSettings.wsSettings.host.isEmpty()) {
                        outbound.streamSettings.wsSettings.host = (outbound.vortexTunnel.sni != null && !outbound.vortexTunnel.sni.isEmpty())
                                ? outbound.vortexTunnel.sni : serverHost;
                    }
                }
                outbound.streamSettings.security = "none";
                outbound.streamSettings.tlsSettings = null;
                outbound.streamSettings.realitySettings = null;
            }

            if (outbound.mux != null && outbound.mux.enabled) {
                if (outbound.mux.concurrency <= 0) outbound.mux.concurrency = 8;
                if (outbound.mux.xudpConcurrency <= 0) outbound.mux.xudpConcurrency = 16;
                if (outbound.mux.xudpProxyUDP443 == null || outbound.mux.xudpProxyUDP443.isEmpty()) {
                    outbound.mux.xudpProxyUDP443 = "reject";
                }
            } else if (outbound.vortexTunnel.mux && "vmess".equals(protocol)) {
                outbound.mux = new MuxSettings();
                outbound.mux.enabled = true;
                outbound.mux.concurrency = 8;
                outbound.mux.xudpConcurrency = 16;
                outbound.mux.xudpProxyUDP443 = "reject";
            }
        } else {
            // Standard Xray direct mode: pre-resolve domain name using Android system DNS so libxivpn.so
            // does not fail when direct UDP to 8.8.8.8:53 is blocked on mobile carrier networks.
            preserveHostAndSniBeforeResolve(outbound, serverHost);
            try {
                String resolvedIp = LocalTunnelEngine.resolveHostAddress(serverHost).getHostAddress();
                if (resolvedIp != null && !resolvedIp.isEmpty() && !resolvedIp.equals(serverHost)) {
                    Log.i(TAG, "Pre-resolved server host " + serverHost + " -> " + resolvedIp);
                    redirectOutboundToEndpoint(outbound, protocol, resolvedIp, serverPort);
                    if (dnsConfig != null && dnsConfig.hosts != null) {
                        dnsConfig.hosts.put(serverHost, resolvedIp);
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Could not pre-resolve host " + serverHost + ", leaving as domain: " + e.getMessage());
            }
        }
    }

    private void preserveHostAndSniBeforeResolve(Outbound<?> outbound, String originalHost) {
        if (outbound.streamSettings == null || originalHost == null || originalHost.isEmpty()) {
            return;
        }
        if ("ws".equals(outbound.streamSettings.network) && outbound.streamSettings.wsSettings != null) {
            if (outbound.streamSettings.wsSettings.host == null || outbound.streamSettings.wsSettings.host.isEmpty()) {
                outbound.streamSettings.wsSettings.host = originalHost;
            }
        } else if ("httpupgrade".equals(outbound.streamSettings.network) && outbound.streamSettings.httpupgradeSettings != null) {
            if (outbound.streamSettings.httpupgradeSettings.host == null || outbound.streamSettings.httpupgradeSettings.host.isEmpty()) {
                outbound.streamSettings.httpupgradeSettings.host = originalHost;
            }
        } else if ("xhttp".equals(outbound.streamSettings.network) && outbound.streamSettings.xHttpSettings != null) {
            if (outbound.streamSettings.xHttpSettings.host == null || outbound.streamSettings.xHttpSettings.host.isEmpty()) {
                outbound.streamSettings.xHttpSettings.host = originalHost;
            }
        }

        if ("tls".equals(outbound.streamSettings.security) && outbound.streamSettings.tlsSettings != null) {
            if (outbound.streamSettings.tlsSettings.serverName == null || outbound.streamSettings.tlsSettings.serverName.isEmpty()) {
                outbound.streamSettings.tlsSettings.serverName = originalHost;
            }
        } else if ("reality".equals(outbound.streamSettings.security) && outbound.streamSettings.realitySettings != null) {
            if (outbound.streamSettings.realitySettings.serverName == null || outbound.streamSettings.realitySettings.serverName.isEmpty()) {
                outbound.streamSettings.realitySettings.serverName = originalHost;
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
        }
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
    public void onDestroy() {
        Log.i(TAG, "on destroy");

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

        unregisterReceiver(screenReceiver);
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
