package com.github.vortexvpn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.github.vortexvpn.tunnel.SshTunnelEngine;
import com.github.vortexvpn.xrayconfig.SshSettings;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

/** No SSH peer is needed: simulate the local listener and ordinary lifecycle interleavings. */
public class SshAcceptLoopTest {
    private static Field field(String name) throws ReflectiveOperationException {
        Field field = SshTunnelEngine.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static void setRunning(SshTunnelEngine engine, boolean running) {
        try {
            field("isRunning").setBoolean(engine, running);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static void acceptLoop(SshTunnelEngine engine, ServerSocket listener) throws Exception {
        field("socksServerSocket").set(engine, listener);
        setRunning(engine, true);
        Method run = SshTunnelEngine.class.getDeclaredMethod("acceptLoop");
        run.setAccessible(true);
        run.invoke(engine);
    }

    private static void assertClosedAndUnregistered(SshTunnelEngine engine, Socket client) throws Exception {
        assertTrue("worker never took ownership; accepted socket must have been closed", client.isClosed());
        assertTrue(((Set<?>) field("activeSockets").get(engine)).isEmpty());
    }

    @Test
    public void busyWorkerClosesAcceptedSocketAndKeepsListenerAlive() throws Exception {
        SshTunnelEngine engine = new SshTunnelEngine(null, new SshSettings(), null, "127.0.0.1", 1);
        AtomicInteger accepts = new AtomicInteger();
        ThreadPoolExecutor busy = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>()) {
            @Override public void execute(Runnable task) { throw new RejectedExecutionException("fixture worker busy"); }
        };
        field("threadPool").set(engine, busy);
        try (Socket client = new Socket(); ServerSocket listener = new ServerSocket() {
            @Override public Socket accept() throws IOException {
                if (accepts.getAndIncrement() == 0) return client;
                setRunning(engine, false);
                throw new SocketException("fixture stopped");
            }
        }) {
            acceptLoop(engine, listener);
            assertClosedAndUnregistered(engine, client);
            assertEquals("listener must return to accept after a worker rejection", 2, accepts.get());
        } finally {
            busy.shutdownNow();
        }
    }

    @Test
    public void stopBetweenAcceptAndRegistrationClosesAcceptedSocket() throws Exception {
        SshTunnelEngine engine = new SshTunnelEngine(null, new SshSettings(), null, "127.0.0.1", 1);
        try (Socket client = new Socket(); ServerSocket listener = new ServerSocket() {
            @Override public Socket accept() {
                setRunning(engine, false);
                return client;
            }
        }) {
            acceptLoop(engine, listener);
            assertClosedAndUnregistered(engine, client);
        }
    }
}
