package net.openconnect_vpn.android.core;

import android.app.Instrumentation;
import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.platform.app.InstrumentationRegistry;
import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import net.openconnect_vpn.android.VpnProfile;
import java.net.DatagramSocket;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.Assert.*;
import static net.openconnect_vpn.android.core.DestinationRulesTest.*;

public class PowerTest {
    private final Instrumentation inst = InstrumentationRegistry.getInstrumentation();
    private final Context ctx = inst.getTargetContext();

    @Test public void heartbeatAndAppSelection() {
        SharedPreferences prefs = ctx.getSharedPreferences("test-power", Context.MODE_PRIVATE);
        prefs.edit().clear().putString("vpn_protocol", "gp").apply();
        assertEquals(0, OpenConnectManagementThread.heartbeatSeconds(prefs));
        prefs.edit().putBoolean("gp_battery", true).apply();
        assertEquals(30, OpenConnectManagementThread.heartbeatSeconds(prefs));
        prefs.edit().putString("vpn_protocol", "anyconnect").apply();
        assertEquals(0, OpenConnectManagementThread.heartbeatSeconds(prefs));
        prefs.edit().putString("vpn_protocol", "gp").putBoolean("dpd_override", true)
                .putString("dpd_value", "45").apply();
        assertEquals(45, OpenConnectManagementThread.heartbeatSeconds(prefs));
        for (String invalid : new String[]{"", "0", "-1", "bad", "2147483647"}) {
            prefs.edit().putString("dpd_value", invalid).apply();
            assertEquals(30, OpenConnectManagementThread.heartbeatSeconds(prefs));
        }
        prefs.edit().putBoolean("gp_battery", false).apply();
        assertEquals(0, OpenConnectManagementThread.heartbeatSeconds(prefs));
        assertTrue(new AppRouting(prefs).includes(ctx.getPackageName()));
        prefs.edit().putString(AppRouting.MODE, AppRouting.ONLY)
                .putStringSet(AppRouting.APPS, Collections.singleton("another.app")).apply();
        assertFalse(new AppRouting(prefs).includes(ctx.getPackageName()));
        prefs.edit().putString(AppRouting.MODE, AppRouting.EXCEPT).apply();
        assertTrue(new AppRouting(prefs).includes(ctx.getPackageName()));
    }

    @Test public void idleRouteTimer() throws Exception {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.DNS.add(DNS);
        DestinationRules fixed = new DestinationRules("", "192.0.2.2", ip);
        assertFalse(fixed.needsDns(false));
        assertTrue(fixed.needsDns(true));
        assertFalse(fixed.matchesKeepalive());
        assertTrue(new DestinationRules(KeepAlive.DNS_HOST, "", ip).matchesKeepalive());
        DestinationRules rules = rules();
        assertTrue(rules.needsDns(false));
        assertEquals(0, rules.nextExpiry());
        rules.observe(packet("a.example.org", false, 1), 20, false, 1);
        assertEquals(0, rules.nextExpiry());
        assertTrue(rules.observe(packet("a.example.org", true, 1), 20, true, 2));
        assertEquals(45000, rules.nextExpiry());
        rules.observe(packet("a.example.org", false, 1), 20, false, 20000);
        assertFalse(rules.observe(packet("a.example.org", true, 1), 20, true, 20001));
        assertFalse(rules.observe(null, 0, false, 45000));
        assertEquals(60000, rules.nextExpiry());
        assertTrue(rules.observe(null, 0, false, 60000));
        assertEquals(0, rules.nextExpiry());
    }

    @Test public void onlyVisibleStatsPoll() throws Exception {
        ArrayBlockingQueue<VPNConnector> ready = new ArrayBlockingQueue<>(1);
        ArrayBlockingQueue<Integer> calls = new ArrayBlockingQueue<>(16);
        AtomicInteger count = new AtomicInteger();
        inst.runOnMainSync(() -> new VPNConnector(ctx, false) {
            public void onUpdate(OpenVpnService service) { ready.offer(this); }
        });
        VPNConnector conn = ready.poll(5, TimeUnit.SECONDS);
        assertNotNull(conn);
        OpenVpnService bound = conn.service;
        try {
            inst.runOnMainSync(() -> conn.service = new OpenVpnService() {
                @Override public int getConnectionState() { return OpenConnectManagementThread.STATE_CONNECTED; }
                @Override public void requestStats() { calls.add(count.incrementAndGet()); }
            });
            assertNull(calls.poll(1250, TimeUnit.MILLISECONDS));
            for (int round = 0; round < 2; round++) {
                inst.runOnMainSync(() -> conn.setStatsVisible(true));
                for (int tick = 1; tick <= 3; tick++) {
                    assertEquals(Integer.valueOf(round * 3 + tick), calls.poll(4, TimeUnit.SECONDS));
                    boolean valid = tick == 3;
                    inst.runOnMainSync(() -> assertEquals(valid, conn.statsValid));
                }
                inst.runOnMainSync(() -> {
                    conn.setStatsVisible(false);
                    assertFalse(conn.statsValid);
                });
                assertNull(calls.poll(1250, TimeUnit.MILLISECONDS));
            }
        } finally {
            inst.runOnMainSync(() -> { conn.service = bound; conn.unbind(); });
        }
    }

    @Test public void stopDuringKeepalive() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        AtomicReference<DatagramSocket> active = new AtomicReference<>();
        AtomicReference<Thread> worker = new AtomicReference<>();
        AtomicInteger alarms = new AtomicInteger();
        DeviceStateReceiver receiver = new DeviceStateReceiver(null,
                ctx.getSharedPreferences("test-power", Context.MODE_PRIVATE), true);
        KeepAlive probe = new KeepAlive(600, "127.0.0.1", receiver) {
            @Override void scheduleNext(Context context, int delay) { alarms.incrementAndGet(); }
            @Override boolean sendDNSQuery(DatagramSocket socket) {
                active.set(socket);
                worker.set(Thread.currentThread());
                started.countDown();
                try {
                    return finished.await(3, TimeUnit.SECONDS);
                } catch (InterruptedException e) { return false; }
            }
        };
        inst.runOnMainSync(() -> {
            probe.start(ctx);
            probe.onReceive(ctx, new android.content.Intent(KeepAlive.ACTION_KEEPALIVE_ALARM));
        });
        try {
            assertTrue(started.await(3, TimeUnit.SECONDS));
        } finally {
            inst.runOnMainSync(() -> probe.stop(ctx));
            finished.countDown();
        }
        assertTrue(active.get().isClosed());
        worker.get().join(3000);
        assertFalse(worker.get().isAlive());
        inst.waitForIdleSync();
        assertEquals(1, alarms.get());
    }

    @Test public void keepaliveReconfiguration() {
        SharedPreferences prefs = ctx.getSharedPreferences("test-worker", Context.MODE_PRIVATE);
        OpenConnectManagementThread vpn = new OpenConnectManagementThread(ctx,
                new VpnProfile(prefs, "00000000-0000-0000-0000-000000000001", "test-worker"), null);
        vpn.prefChanged(); // No native client yet, as during teardown.
        DeviceStateReceiver receiver = new DeviceStateReceiver(vpn, prefs, true);
        inst.runOnMainSync(() -> {
            try (KeepAlive.Controller controller = new KeepAlive.Controller(ctx, receiver)) {
                controller.configure(null, 600);
                assertNull(controller.current());
                controller.configure(DNS, 600);
                KeepAlive first = controller.current();
                assertTrue(first.matches(240, DNS));
                controller.configure(DNS, 600);
                assertSame(first, controller.current());
                controller.configure("192.0.2.54", 600);
                assertNotSame(first, controller.current());
                assertTrue(controller.current().matches(240, "192.0.2.54"));
                controller.configure("192.0.2.54", 900);
                assertTrue(controller.current().matches(360, "192.0.2.54"));
                receiver.setNetworkAvailable(false);
                assertNull(controller.current());
                controller.configure(DNS, 1800);
                assertNull(controller.current());
                receiver.setNetworkAvailable(true);
                assertTrue(controller.current().matches(720, DNS));
                controller.configure(null, 1800);
                assertNull(controller.current());
            }
        });
    }

    @Test public void keepaliveUsesRoutedResolver() {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.DNS.add("2001:db8::53");
        ip.DNS.add(DNS);
        DestinationRules rules = new DestinationRules("*.example.org", "", ip);
        assertEquals(DNS, rules.keepaliveResolver(false));
        assertNull(rules.keepaliveResolver(true));
        assertEquals(DNS, new DestinationRules(KeepAlive.DNS_HOST, "", ip).keepaliveResolver(true));
    }
}
