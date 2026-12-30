package com.github.vortexvpn.service;

import static org.junit.Assert.*;

import com.github.vortexvpn.tunnel.OpenVpnTunnelEngine;
import com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 33, application = android.app.Application.class)
public class ReconnectPolicyTest {
    private static final String KEY = "test-host";

    private static ReconnectPolicy proven(ReconnectPolicy.History history) {
        ReconnectPolicy initial = new ReconnectPolicy(history);
        initial.selectRoute(42, "original");
        initial.verified(KEY);
        return initial;
    }

    @Test public void fifteenSpacedRecoveriesSurviveServiceAndEngineReplacement() {
        var history = new ReconnectPolicy.History();
        proven(history);
        var policy = new ReconnectPolicy(history);
        long now = 100;
        for (int i = 1; i <= 15; i++) {
            policy.selectRoute(42, "original");
            assertEquals("check key before sending credentials", KEY, policy.recoveryKey());
            assertTrue(policy.retry(ErrorCode.SSH_AUTH_REJECTED, KEY, 0, now));
            assertEquals(i, policy.authRetries());
            assertEquals(KEY, policy.recoveryKey());
            long delay = policy.remaining(now);
            assertTrue(delay >= 5_000 && delay <= 60_000);
            policy = new ReconnectPolicy(history);
            policy.selectRoute(42, "original");
            assertEquals(i, policy.authRetries());
            assertEquals(delay, policy.remaining(now));
            now += delay;
            assertEquals(0, policy.remaining(now));
        }
        assertFalse(policy.retry(ErrorCode.SSH_AUTH_REJECTED, KEY, 0, now));
        assertNull(policy.recoveryKey());
    }

    @Test public void firstLoginOrChangedIdentityCannotUsePriorAuthorization() {
        var unknown = new ReconnectPolicy(new ReconnectPolicy.History());
        unknown.selectRoute(42, "original");
        assertFalse(unknown.retry(ErrorCode.SSH_AUTH_REJECTED, KEY, 0, 0));
        for (int change = 0; change < 4; change++) {
            var policy = proven(new ReconnectPolicy.History());
            policy.selectRoute(change == 0 ? 43 : 42, change == 1 ? "updated" : "original");
            String key = change == 2 ? null : change == 3 ? "different-host" : KEY;
            assertFalse(policy.retry(ErrorCode.SSH_AUTH_REJECTED, key, 0, 0));
            assertNull(policy.recoveryKey());
        }
        var history = new ReconnectPolicy.History();
        var old = proven(history);
        var next = new ReconnectPolicy(history);
        next.selectRoute(43, "other");
        old.verified(KEY); // late completion from the retired service
        next.selectRoute(42, "original");
        assertNull(next.recoveryKey());
        next.verified("new-key");
        assertFalse(old.retry(ErrorCode.SSH_HOST_KEY_MISMATCH, KEY, 0, 0));
        assertEquals("new-key", next.recoveryKey());
    }

    @Test public void terminalFailuresStayTerminalAfterSuccess() {
        for (ErrorCode reason : new ErrorCode[] {
                ErrorCode.SSH_HOST_KEY_MISMATCH, ErrorCode.CERTIFICATE_VERIFY_FAILED,
                ErrorCode.HOSTNAME_MISMATCH, ErrorCode.PROXY_AUTH_REQUIRED,
                ErrorCode.OPENVPN_AUTH_REJECTED, ErrorCode.OPENVPN_CREDENTIALS_REQUIRED,
                ErrorCode.OPENVPN_TLS_FAILED, ErrorCode.PROTECTED_PROFILE_EXPIRED,
                ErrorCode.PROTECTED_PROFILE_UNAVAILABLE, ErrorCode.PAYLOAD_HTTP_FORBIDDEN,
                ErrorCode.PAYLOAD_INVALID, ErrorCode.SOCKET_PROTECTION_FAILED }) {
            var policy = proven(new ReconnectPolicy.History());
            assertFalse(reason.name(), policy.retry(reason, KEY, 0, 0));
            assertNull(policy.recoveryKey());
        }
    }

    @Test public void retryableTransportErrorsDoNotSpendSshAuthenticationBudget() {
        var policy = proven(new ReconnectPolicy.History());
        for (ErrorCode reason : new ErrorCode[] {
                ErrorCode.OPENVPN_TRANSPORT_FAILED, ErrorCode.SSH_TRANSPORT_FAILED,
                ErrorCode.KEY_EXCHANGE_FAILED, ErrorCode.REMOTE_TIMEOUT,
                ErrorCode.TUNNEL_VERIFICATION_FAILED, ErrorCode.TLS_HANDSHAKE_FAILED,
                ErrorCode.CORE_EXITED, ErrorCode.PROXY_CONNECT_REJECTED, ErrorCode.NETWORK_CHANGED }) {
            for (int i = 0; i <= 15; i++) assertTrue(reason.name(), policy.retry(reason, null, 0, i));
        }
        assertEquals(0, policy.authRetries());
    }

    @Test public void retryAfterSurvivesOtherErrorsUntilVerified() {
        var policy = proven(new ReconnectPolicy.History());
        assertTrue(policy.retry(ErrorCode.RATE_LIMITED, null, 92_000, 10));
        assertTrue(policy.retry(ErrorCode.SSH_AUTH_REJECTED, KEY, 0, 100));
        assertEquals(91_910, policy.remaining(100));
        policy.verified(KEY);
        assertEquals(0, policy.remaining(100));
        assertEquals(0, policy.authRetries());
        assertTrue(policy.retry(ErrorCode.RATE_LIMITED, null, 0, 500));
        assertEquals(5000, policy.remaining(500));
    }

    @Test public void openVpnCanRecoverInPlaceWithoutIndefiniteGrace() {
        OpenVpnTunnelEngine vpn = new OpenVpnTunnelEngine();
        vpn.acceptEvent("RECONNECTING");
        assertFalse(vpn.recovering(PayloadStartup.now()));
        vpn.acceptEvent("CONNECTED");
        vpn.acceptEvent("RECONNECTING");
        long now = PayloadStartup.now();
        assertFalse(vpn.isSessionReady());
        assertTrue(vpn.recovering(now));
        vpn.acceptEvent("RECONNECTING");
        assertFalse(vpn.recovering(now + 25_001));
        vpn.acceptEvent("CONNECTED");
        assertTrue(vpn.isSessionReady());
        assertFalse(vpn.recovering(now));
        vpn.acceptEvent("RECONNECTING");
        vpn.acceptEvent("AUTH_FAILED");
        assertFalse(vpn.recovering(PayloadStartup.now()));
        assertEquals(ErrorCode.OPENVPN_AUTH_REJECTED, vpn.failure());
    }

    @Test public void slowControlHandshakeAndStalledProofUseSeparateDeadlines() {
        OpenVpnTunnelEngine vpn = new OpenVpnTunnelEngine();
        long now = PayloadStartup.now();
        assertFalse(vpn.probeStalled(now, now + 24_000));
        vpn.acceptEvent("CONNECTED");
        now = PayloadStartup.now();
        assertFalse(vpn.probeStalled(now, now + 7_999));
        assertTrue(vpn.probeStalled(now, now + 8_000));
        assertEquals(32_000, VortexVpnService.proofBudget(true, 0, 0));
        assertEquals(12_000, VortexVpnService.proofBudget(false, 0, 0));
        for (boolean nativeVpn : new boolean[]{true, false}) {
            int spent = 0;
            for (int index = 0; index < 3; index++) {
                int timeout = VortexVpnService.proofBudget(nativeVpn, index, spent);
                assertTrue(timeout >= 4000);
                spent += timeout;
            }
            assertEquals(nativeVpn ? 40_000 : 20_000, spent);
            assertEquals(0, VortexVpnService.proofBudget(nativeVpn, 2, spent));
        }
    }

    @Test public void usefulTrafficOnlyBuysBoundedGrace() {
        assertTrue(VortexVpnService.allowTrafficGrace(2, 20, 40, 0, false));
        assertTrue(VortexVpnService.allowTrafficGrace(3, 20, 40, 0, false));
        assertFalse(VortexVpnService.allowTrafficGrace(4, 20, 40, 0, false));
        assertFalse(VortexVpnService.allowTrafficGrace(2, 20, 0, 0, false));
        assertFalse(VortexVpnService.allowTrafficGrace(2, 20, 40, 1, false));
        assertFalse(VortexVpnService.allowTrafficGrace(2, 20, 40, 0, true));
    }

    private static Field field(String name) throws Exception {
        Field f = VortexVpnService.class.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    private static Method method(String name, Class<?>... types) throws Exception {
        Method m = VortexVpnService.class.getDeclaredMethod(name, types);
        m.setAccessible(true);
        return m;
    }

    private static VortexVpnService online() {
        return new VortexVpnService() {
            @Override public boolean hasActiveUnderlyingNetwork() { return true; }
        };
    }

    @Test public void overlappingNotificationsOnlyScheduleOneRetryAndStopInvalidatesIt() throws Exception {
        VortexVpnService service = online();
        try {
            field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
            Method schedule = method("scheduleAutoReconnect", ErrorCode.class, String.class, long.class);
            schedule.invoke(service, ErrorCode.CORE_EXITED, "test", 15_000L);
            Object first = field("pendingReconnectTask").get(service);
            assertNotNull(first);
            long ticket = field("reconnectTicket").getLong(service);
            schedule.invoke(service, ErrorCode.REMOTE_TIMEOUT, "test", 5_000L);
            assertSame(first, field("pendingReconnectTask").get(service));
            Method current = method("retryIsCurrent", long.class, long.class);
            assertTrue((boolean) current.invoke(service, ticket, 0L));
            assertFalse((boolean) current.invoke(service, ticket, 1L));
            method("updateCommand", VortexVpnService.Command.class)
                    .invoke(service, VortexVpnService.Command.DISCONNECT);
            assertTrue(((ScheduledFuture<?>) first).isCancelled());
            assertFalse((boolean) current.invoke(service, ticket, 0L));
            service.runWatchdogValidationCycle();
            assertFalse(service.hasPendingReconnectAttempt());
        } finally {
            service.onDestroy();
        }
    }

    @Test public void serviceSchedulesFifteenConsecutiveRecoveriesForEachTransport() throws Exception {
        Method failure = method("handleAuthOrVerificationFailure", String.class);
        for (ErrorCode reason : new ErrorCode[] { ErrorCode.SSH_TRANSPORT_FAILED,
                ErrorCode.OPENVPN_TRANSPORT_FAILED, ErrorCode.KEY_EXCHANGE_FAILED }) {
            VortexVpnService service = online();
            try {
                field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
                for (int attempt = 1; attempt <= 15; attempt++) {
                    if (reason == ErrorCode.OPENVPN_TRANSPORT_FAILED) {
                        var session = new OpenVpnTunnelEngine();
                        session.acceptEvent("DISCONNECTED");
                        field("selectedOpenVpn").set(service, session);
                    } else {
                        field("setupFailure").set(service, reason);
                    }
                    failure.invoke(service, "local test");
                    assertEquals(VortexVpnService.ConnectionPhase.RECONNECTING, service.getConnectionPhase());
                    var pending = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
                    assertNotNull(reason.name(), pending);
                    assertEquals(attempt, ((java.util.concurrent.atomic.AtomicInteger)
                            field("reconnectAttempts").get(service)).get());
                    // Run the scheduled action directly. No real network or backoff sleep.
                    ((Runnable) pending).run();
                    pending.get(1, TimeUnit.SECONDS);
                    assertTrue(field("isXrayConfigStale").getBoolean(service));
                    // Acknowledge the queued reload as the state worker would.
                    field("isXrayConfigStale").setBoolean(service, false);
                }
            } finally {
                service.onDestroy();
            }
        }
    }

    @Test public void systemRevocationCancelsRetryAndSupersedesQueuedRestart() throws Exception {
        VortexVpnService service = online();
        try {
            field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
            method("scheduleAutoReconnect", ErrorCode.class, String.class, long.class)
                    .invoke(service, ErrorCode.REMOTE_TIMEOUT, "test", 15_000L);
            ScheduledFuture<?> pending = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
            assertNotNull(pending);
            field("pendingCommand").set(service, VortexVpnService.Command.CONNECT);
            service.onRevoke();
            assertTrue(pending.isCancelled());
            assertEquals(VortexVpnService.Command.DISCONNECT, field("pendingCommand").get(service));
            service.runWatchdogValidationCycle();
            service.onStartCommand(new android.content.Intent(VortexVpnService.ACTION_RELOAD), 0, 1);
            assertFalse(service.hasPendingReconnectAttempt());
            assertFalse(field("isXrayConfigStale").getBoolean(service));
        } finally {
            service.onDestroy();
        }
    }

    @Test public void changingProfileDoesNotInheritThePreviousServersDelay() throws Exception {
        VortexVpnService service = online();
        try {
            field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
            ReconnectPolicy policy = (ReconnectPolicy) field("recovery").get(service);
            long now = PayloadStartup.now();
            policy.selectRoute(21, "same-profile");
            policy.verified(KEY);
            assertTrue(policy.retry(ErrorCode.SSH_AUTH_REJECTED, KEY, 0, now));
            method("scheduleAutoReconnect", ErrorCode.class, String.class, long.class)
                    .invoke(service, ErrorCode.SSH_AUTH_REJECTED, "test", 5_000L);
            var pending = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
            var changed = new android.content.Intent(VortexVpnService.ACTION_RELOAD)
                    .putExtra(VortexVpnService.EXTRA_CONFIG_UPDATED, true);
            service.onStartCommand(changed, 0, 1);
            assertTrue(pending.isCancelled());
            assertTrue(field("isXrayConfigStale").getBoolean(service));
            assertFalse(policy.selectRoute(21, "same-profile"));
            assertEquals(5_000L, policy.remaining(now));
            assertEquals(KEY, policy.recoveryKey());
            assertTrue(policy.selectRoute(22, null));
            assertEquals(0, policy.remaining(now));
            assertEquals(0, policy.authRetries());
            assertNull(policy.recoveryKey());
        } finally {
            service.onDestroy();
        }
    }

    @Test public void networkResumeCannotShortenServerDelay() throws Exception {
        VortexVpnService service = online();
        try {
            field("vpnState").set(service, VortexVpnService.VPNState.STARTING_LIBXI);
            ReconnectPolicy policy = (ReconnectPolicy) field("recovery").get(service);
            policy.retry(ErrorCode.RATE_LIMITED, null, 92_000L, PayloadStartup.now());
            method("triggerImmediateNetworkResume", String.class).invoke(service, "network changed");
            ScheduledFuture<?> pending = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
            assertTrue(pending.getDelay(TimeUnit.MILLISECONDS) > 85_000);
            service.onStartCommand(new android.content.Intent(VortexVpnService.ACTION_RELOAD), 0, 1);
            assertSame(pending, field("pendingReconnectTask").get(service));
            assertFalse(field("isXrayConfigStale").getBoolean(service));
        } finally {
            service.onDestroy();
        }
    }

    @Test public void manualReconnectSupersedesOrdinaryBackoffAndCoalescesTaps() throws Exception {
        for (var state : new VortexVpnService.VPNState[] {
                VortexVpnService.VPNState.CONNECTED, VortexVpnService.VPNState.STARTING_LIBXI }) {
            VortexVpnService service = online();
            try {
                field("vpnState").set(service, state);
                var reload = new android.content.Intent(VortexVpnService.ACTION_RELOAD);
                method("scheduleAutoReconnect", ErrorCode.class, String.class, long.class)
                        .invoke(service, ErrorCode.REMOTE_TIMEOUT, "test", 15_000L);
                ScheduledFuture<?> backoff = (ScheduledFuture<?>) field("pendingReconnectTask").get(service);
                service.onStartCommand(reload, 0, 1);
                assertTrue(backoff.isCancelled());
                assertTrue(field("isXrayConfigStale").getBoolean(service));
                long ticket = field("reconnectTicket").getLong(service);
                service.onStartCommand(reload, 0, 2);
                assertEquals(ticket, field("reconnectTicket").getLong(service));
                assertFalse(service.hasPendingReconnectAttempt());
                service.onStartCommand(new android.content.Intent(VortexVpnService.ACTION_STOP), 0, 3);
                service.onStartCommand(reload, 0, 4);
                assertFalse(field("isXrayConfigStale").getBoolean(service));

                // A new connection requested during STOP must be queued after
                // teardown. A later STOP must still win before the worker runs.
                service.onStartCommand(new android.content.Intent(VortexVpnService.ACTION_START), 0, 5);
                assertTrue(field("mustDisconnectVpn").getBoolean(service));
                assertTrue(field("userRequestedDisconnect").getBoolean(service));
                assertEquals(VortexVpnService.Command.CONNECT, field("pendingCommand").get(service));
                service.onStartCommand(new android.content.Intent(VortexVpnService.ACTION_STOP), 0, 6);
                assertEquals(VortexVpnService.Command.DISCONNECT, field("pendingCommand").get(service));
            } finally {
                service.onDestroy();
            }
        }
    }

    @Test public void lateFailureCannotInterruptAnotherSessionOrReviveTerminalState() throws Exception {
        VortexVpnService service = online();
        try {
            field("vpnState").set(service, VortexVpnService.VPNState.CONNECTED);
            field("sessionGeneration").setLong(service, 7L);
            Method report = method("queueSessionFailure", long.class);
            report.invoke(service, 6L);
            assertEquals(-1L, field("failedSession").getLong(service));
            report.invoke(service, 7L);
            assertEquals(7L, field("failedSession").getLong(service));
            field("terminalFailure").setBoolean(service, true);
            service.runWatchdogValidationCycle();
            assertFalse(service.hasPendingReconnectAttempt());
        } finally {
            service.onDestroy();
        }
    }
}
