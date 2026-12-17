package com.github.vortexvpn;

import static org.junit.Assert.*;
import com.github.vortexvpn.tunnel.LocalTunnelEngine;
import com.github.vortexvpn.tunnel.VortexTunnelSettings;
import com.google.gson.Gson;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, manifest = Config.NONE)
public class StrictHttpConnectTest {
    private static ServerSocket listener() throws IOException {
        ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        server.setSoTimeout(3000);
        return server;
    }

    private static VortexTunnelSettings settings(String proxy, boolean tls) {
        VortexTunnelSettings s = new VortexTunnelSettings();
        s.proxyEnabled = true;
        s.useTls = tls;
        s.remoteProxy = proxy;
        return s;
    }

    private static String authority(ServerSocket listener) {
        return "127.0.0.1:" + listener.getLocalPort();
    }

    @Test public void persistedOptionAndLegacyRemainDistinct() throws Exception {
        Gson gson = new Gson();
        VortexTunnelSettings strict = settings("http-connect://127.0.0.1:8123", true);
        VortexTunnelSettings imported = gson.fromJson(gson.toJson(strict), VortexTunnelSettings.class);
        assertEquals(strict.remoteProxy, imported.remoteProxy);
        assertTrue(LocalTunnelEngine.parseRemoteProxy(imported.remoteProxy).requireHttpConnect);
        assertFalse(LocalTunnelEngine.parseRemoteProxy("http://127.0.0.1:8123").requireHttpConnect);
        assertNull(LocalTunnelEngine.parseRemoteProxy("http-connect://user:secret@127.0.0.1:8123"));
        imported.proxyEnabled = false;
        assertFalse(LocalTunnelEngine.buildLayerPlan("ssh", "ssh", "none", imported).useProxy);
    }

    @Test public void sharingKeepsValidOptInAndNeverActivatesInvalidOptIn() {
        for (boolean includeCredentials : new boolean[]{false, true}) {
            for (String endpoint : new String[]{"http-connect://127.0.0.1:8123",
                    "http-connect://synthetic:marker@127.0.0.1:8123"}) {
                com.github.vortexvpn.database.Proxy profile = new com.github.vortexvpn.database.Proxy();
                profile.protocol = "ssh";
                com.google.gson.JsonObject config = new com.google.gson.JsonObject();
                com.google.gson.JsonObject tunnel = new com.google.gson.JsonObject();
                tunnel.addProperty("remoteProxy", endpoint);
                tunnel.addProperty("proxyEnabled", true);
                config.add("vortexTunnel", tunnel);
                profile.config = config.toString();
                var shared = com.github.vortexvpn.service.sharing.SharePayload.profileToEntry(profile, includeCredentials);
                var imported = com.github.vortexvpn.service.sharing.SharePayload.entryToProxy(shared);
                assertFalse(imported.config.contains("marker"));
                var restored = com.google.gson.JsonParser.parseString(imported.config).getAsJsonObject()
                        .getAsJsonObject("vortexTunnel").get("remoteProxy").getAsString();
                if (endpoint.contains("@")) {
                    assertEquals("http-connect://", restored);
                    assertNull(LocalTunnelEngine.parseRemoteProxy(restored));
                } else {
                    assertEquals(endpoint, restored);
                }
            }
        }
    }

    @Test public void explicitConnectRejectsPayloadCombination() throws Exception {
        VortexTunnelSettings s = settings("http-connect://127.0.0.1:8123", true);
        s.usePayload = true;
        s.customPayload = "GET / HTTP/1.1";
        assertEquals("UNSUPPORTED_COMBINATION", assertThrows(LocalTunnelEngine.TunnelException.class,
                () -> LocalTunnelEngine.buildLayerPlan("ssh", "ssh", "none", s)).errorCode.name());
    }

    @Test public void sameEndpointWithTLSStillSendsConnect() throws Exception {
        checkDenied(true, "403 Forbidden", true);
    }

    @Test public void differentEndpointDenialCannotReachOriginDirectly() throws Exception {
        checkDenied(false, "403 Forbidden", true);
    }

    @Test public void standardConnectTransfersBytesThroughProxy() throws Exception {
        try (ServerSocket proxy = listener(); ServerSocket origin = listener()) {
            LocalTunnelEngine engine = new LocalTunnelEngine(null,
                    settings("http-connect://" + authority(proxy), false), "127.0.0.1", origin.getLocalPort());
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<String> reply = worker.submit(() -> {
                    try (Socket accepted = proxy.accept()) {
                        accepted.setSoTimeout(2000);
                        InputStream raw = accepted.getInputStream();
                        BufferedReader reader = new BufferedReader(new InputStreamReader(raw, StandardCharsets.US_ASCII));
                        String request = reader.readLine();
                        String header;
                        while ((header = reader.readLine()) != null && !header.isEmpty()) {}
                        accepted.getOutputStream().write(
                                "HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        int marker = raw.read();
                        accepted.getOutputStream().write(marker + 1);
                        return request;
                    }
                });
                try (Socket client = new Socket("127.0.0.1", engine.start())) {
                    client.setSoTimeout(3000);
                    client.getOutputStream().write(79);
                    assertEquals(80, client.getInputStream().read());
                    assertEquals("CONNECT " + authority(origin) + " HTTP/1.1", reply.get(4, TimeUnit.SECONDS));
                    origin.setSoTimeout(250);
                    assertThrows(SocketTimeoutException.class, () -> origin.accept().close());
                }
            } finally {
                engine.stop();
                worker.shutdownNow();
            }
        }
    }

    @Test public void strictConnectRejectsNonConnectSuccess() throws Exception {
        checkDenied(false, "101 Switching Protocols", false);
    }

    private static void checkDenied(boolean same, String status, boolean tls) throws Exception {
        try (ServerSocket proxy = listener(); ServerSocket origin = listener()) {
            ServerSocket target = same ? proxy : origin;
            LocalTunnelEngine engine = new LocalTunnelEngine(null,
                    settings("http-connect://" + authority(proxy), tls), "127.0.0.1", target.getLocalPort());
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<String> firstLine = worker.submit(() -> {
                    try (Socket accepted = proxy.accept()) {
                        accepted.setSoTimeout(2000);
                        BufferedReader reader = new BufferedReader(new InputStreamReader(
                                accepted.getInputStream(), StandardCharsets.US_ASCII));
                        String request = reader.readLine();
                        if (request != null && request.startsWith("CONNECT ")) {
                            String header;
                            while ((header = reader.readLine()) != null && !header.isEmpty()) {}
                            accepted.getOutputStream().write(
                                    ("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                        }
                        return request;
                    }
                });
                try (Socket client = new Socket("127.0.0.1", engine.start())) {
                    client.setSoTimeout(3000);
                    assertEquals("CONNECT " + authority(target) + " HTTP/1.1", firstLine.get(4, TimeUnit.SECONDS));
                    assertEquals(-1, client.getInputStream().read());
                    target.setSoTimeout(250);
                    assertThrows(SocketTimeoutException.class, () -> target.accept().close());
                }
            } finally {
                engine.stop();
                worker.shutdownNow();
            }
        }
    }
}
