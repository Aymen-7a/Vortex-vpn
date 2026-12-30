package com.github.vortexvpn.tunnel;

import static org.junit.Assert.*;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** Run the installed native core with a packet socket in place of a device VPN.
 * Only Xray's in-memory DNS record can answer. No remote endpoint or user profile.
 */
@RunWith(AndroidJUnit4.class)
public class HevTunnelTest {
    private static final String CONFIG = """
            {
             "stats":{},"policy":{"system":{"statsInboundUplink":true,"statsInboundDownlink":true}},
             "dns":{"hosts":{"full:hev.test":"192.0.2.7"},"servers":["127.0.0.1"]},
             "inbounds":[{"tag":"tun-in","port":18964,"listen":"127.0.0.1","protocol":"tun","settings":{"name":"xray0","MTU":1400}}],
             "outbounds":[{"tag":"deny","protocol":"blackhole"},{"tag":"resolver","protocol":"dns"}],
             "routing":{"rules":[{"type":"field","inboundTag":["tun-in"],"source":["10.77.0.2/32"],"ip":["192.0.2.1/32"],"network":"udp","port":"53","outboundTag":"resolver"}]}
            }
            """;

    @Test public void installedHevRoutesLocalDnsAndCountsBothDirections() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        File dir = new File(context.getApplicationInfo().nativeLibraryDir);
        assertTrue(new File(dir, "libhev-socks5-tunnel.so").isFile());
        File binary = new File(dir, "libvortexcore.so");
        assertTrue(binary.canExecute());
        File ipc = new File(context.getCacheDir(), "hev-" + Long.toHexString(System.nanoTime()));
        ProcessBuilder builder = new ProcessBuilder(binary.getAbsolutePath())
                .directory(context.getFilesDir()).redirectErrorStream(true);
        builder.environment().put("IPC_PATH", ipc.getAbsolutePath());
        FileDescriptor tun = new FileDescriptor(), app = new FileDescriptor();
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, tun, app);
        try (LocalSocket listener = new LocalSocket(LocalSocket.SOCKET_STREAM)) {
            Os.setsockoptTimeval(app, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO,
                    StructTimeval.fromMillis(15_000));
            listener.bind(new LocalSocketAddress(ipc.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            listener.setSoTimeout(15_000);
            LocalServerSocket server = new LocalServerSocket(listener.getFileDescriptor());
            Process child = builder.start();
            try (LocalSocket peer = server.accept()) {
                peer.setSoTimeout(5000);
                peer.setFileDescriptorsForSend(new FileDescriptor[]{tun});
                OutputStream commands = peer.getOutputStream();
                commands.write(0);
                commands.flush();
                peer.setFileDescriptorsForSend(null);
                try (OutputStream config = child.getOutputStream()) {
                    config.write(CONFIG.getBytes(StandardCharsets.UTF_8));
                }
                int bytes = exchange(app, 0x1234) + exchange(app, 0x1235);
                commands.write("stats\n".getBytes(StandardCharsets.US_ASCII));
                commands.flush();
                String stats = new BufferedReader(new InputStreamReader(
                        peer.getInputStream(), StandardCharsets.US_ASCII)).readLine();
                assertEquals("stats_resp 52 " + bytes + " 0 0", stats);
                commands.write("stop\n".getBytes(StandardCharsets.US_ASCII));
                commands.flush();
                assertTrue("native shutdown", child.waitFor(10, TimeUnit.SECONDS));
                assertEquals(0, child.exitValue());
            } finally {
                if (child.isAlive()) child.destroyForcibly();
            }
        } finally {
            Os.close(tun);
            Os.close(app);
            if (ipc.exists()) assertTrue("release temporary IPC socket", ipc.delete());
        }
    }

    private static int exchange(FileDescriptor app, int id) throws Exception {
        byte[] dns = { (byte) (id >> 8), (byte) id, 1,0,0,1,0,0,0,0,0,0,3,'h','e','v',4,'t','e','s','t',0,0,1,0,1 };
        int src = 0x0a4d0002, dst = 0xc0000201;
        ByteBuffer packet = ByteBuffer.allocate(28 + dns.length);
        packet.putShort((short) 0x4500).putShort((short) packet.capacity()).putInt(0)
                .putShort((short) 0x4011).putShort((short) 0).putInt(src).putInt(dst);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += packet.getShort(i) & 0xffff;
        while ((sum >>> 16) != 0) sum = (sum & 0xffff) + (sum >>> 16);
        packet.putShort(10, (short) ~sum);
        packet.putShort((short) 50113).putShort((short) 53).putShort((short) (8 + dns.length))
                .putShort((short) 0).put(dns);
        assertEquals(packet.capacity(), Os.write(app, packet.array(), 0, packet.capacity()));
        byte[] reply = new byte[1500];
        int n = Os.read(app, reply, 0, reply.length);
        assertTrue(n > 28 + dns.length);
        ByteBuffer response = ByteBuffer.wrap(reply, 0, n);
        assertEquals(0x45, reply[0]);
        assertEquals(17, reply[9]);
        assertEquals(dst, response.getInt(12));
        assertEquals(src, response.getInt(16));
        assertEquals(53, response.getShort(20));
        assertEquals(50113, response.getShort(22) & 0xffff);
        assertEquals(n - 20, response.getShort(24));
        assertEquals(id, response.getShort(28) & 0xffff);
        assertEquals(0x80, reply[30] & 0x80);
        assertArrayEquals(new byte[]{(byte)192,0,2,7}, Arrays.copyOfRange(reply, n - 4, n));
        return n - 28;
    }
}
