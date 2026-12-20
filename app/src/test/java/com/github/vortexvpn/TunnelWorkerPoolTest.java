package com.github.vortexvpn;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.LocalTunnelEngine;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.Test;

public final class TunnelWorkerPoolTest {
    @Test public void burstCannotWaitBehindPersistentStreamsWhileCapacityIsAvailable() throws Exception {
        for (int attempt = 0; attempt < 4; attempt++) {
            AtomicLong rejected = new AtomicLong();
            int capacity = 40;
            ThreadPoolExecutor pool = LocalTunnelEngine.createBoundedTunnelExecutor(
                    "Burst-Relay", 8, capacity, 64, rejected);
            CountDownLatch started = new CountDownLatch(capacity);
            CountDownLatch release = new CountDownLatch(1);
            try {
                pool.prestartAllCoreThreads();
                for (int i = 0; i < capacity; i++) {
                    pool.execute(() -> {
                        started.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException stopped) {
                            Thread.currentThread().interrupt();
                        }
                    });
                }
                boolean allRunning = started.await(2, TimeUnit.SECONDS);
                assertTrue("pending=" + started.getCount() + ", workers=" + pool.getPoolSize(), allRunning);
                assertTrue(pool.getLargestPoolSize() <= capacity);
                assertEquals(0, rejected.get());
            } finally {
                release.countDown();
                pool.shutdownNow();
                assertTrue(pool.awaitTermination(2, TimeUnit.SECONDS));
            }
        }
    }
}
