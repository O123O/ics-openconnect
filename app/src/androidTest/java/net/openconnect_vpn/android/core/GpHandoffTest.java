package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Network;
import androidx.test.platform.app.InstrumentationRegistry;
import net.openconnect_vpn.android.R;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

public class GpHandoffTest {
    @Test public void reconnectingHasDistinctStatus() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String[] states = context.getResources().getStringArray(R.array.connection_states);
        String recovering = states[OpenConnectManagementThread.STATE_RECONNECTING];
        assertNotEquals(states[OpenConnectManagementThread.STATE_CONNECTED], recovering);
        assertNotEquals(states[OpenConnectManagementThread.STATE_DISCONNECTED], recovering);
    }

    @Test public void replaceCarrierAddressAndPreserveKnownPeer() throws Exception {
        InetAddress carrier = InetAddress.getByName("64:ff9b::c000:204");
        InetAddress home = InetAddress.getByName("192.0.2.4");
        InetAddress alt = InetAddress.getByName("192.0.2.5");
        assertEquals(home, new GpHandoff(null).accept(Collections.singletonList(home), "[64:ff9b::c000:204]", 0));
        assertEquals(carrier, new GpHandoff(null).accept(Collections.singletonList(carrier), "192.0.2.4", 0));
        assertEquals(home, new GpHandoff(null).accept(Arrays.asList(alt, home), "192.0.2.4", 0));
        assertNull(new GpHandoff(null).accept(Collections.emptyList(), "192.0.2.4", 0));
        assertNull(new GpHandoff(null).accept(Arrays.asList(InetAddress.getByName("127.0.0.1"),
                InetAddress.getByName("ff02::1")), "192.0.2.4", 0));
    }

    @Test public void followNewNetworksPreferredFamilyAndKeepPreviousAsFallback() throws Exception {
        InetAddress wifi = InetAddress.getByName("192.0.2.4");
        InetAddress mobile = InetAddress.getByName("64:ff9b::c000:204");
        GpHandoff toMobile = new GpHandoff(null);
        assertEquals(mobile, toMobile.accept(Arrays.asList(InetAddress.getByName("127.0.0.1"),
                mobile, wifi, mobile, wifi), "192.0.2.4", 0));
        assertEquals(wifi, toMobile.next());
        assertNull(toMobile.next());

        GpHandoff toWifi = new GpHandoff(null);
        assertEquals(wifi, toWifi.accept(Arrays.asList(wifi, mobile), "[64:ff9b::c000:204]", 0));
        assertEquals(mobile, toWifi.next());
        assertNull(toWifi.next());
    }

    @Test public void retryOnlyTheInitialUnusableHostnameLookupOnce() throws Exception {
        String name = "gateway.example";
        GpHandoff attempt = new GpHandoff(null);
        assertFalse(attempt.retryInitialLookup("192.0.2.4", Collections.emptyList()));
        assertFalse(attempt.retryInitialLookup(null, Collections.emptyList()));
        assertTrue(attempt.retryInitialLookup(name, Collections.emptyList()));
        assertFalse(attempt.retryInitialLookup(name, Collections.emptyList()));
        InetAddress old = InetAddress.getByName("192.0.2.4");
        InetAddress next = InetAddress.getByName("2001:db8::4");
        assertEquals(next, attempt.accept(Arrays.asList(next, old), old.getHostAddress(), 0));
        assertTrue(new GpHandoff(null).retryInitialLookup(name,
                Collections.singletonList(InetAddress.getByName("::1"))));
        GpHandoff ready = new GpHandoff(null);
        assertFalse(ready.retryInitialLookup(name, Collections.singletonList(old)));
        assertEquals(old, ready.accept(Collections.singletonList(old), old.getHostAddress(), 0));
        assertFalse(ready.retryInitialLookup(name, Collections.emptyList()));
    }

    @Test public void rotateAllAnswersAndRetrySlowDns() throws Exception {
        InetAddress a = InetAddress.getByName("192.0.2.4");
        InetAddress b = InetAddress.getByName("2001:db8::1");
        GpHandoff attempt = new GpHandoff(null);
        for (long now : new long[]{0, 10000, 30000, 70000}) {
            assertTrue(attempt.retryDue(now));
            assertNull(attempt.accept(Collections.emptyList(), a.getHostAddress(), now));
            assertFalse(attempt.retryDue(now + 1000));
        }
        assertTrue(attempt.retryDue(130000));
        assertEquals(b, attempt.accept(Arrays.asList(a, b, a, b), a.getHostAddress(), 130000));
        assertTrue(attempt.retryDue(130001));
        assertEquals(a, attempt.next());
        assertNull(attempt.next());
        assertFalse(attempt.retryDue(130002));
        assertTrue(attempt.retryDue(190000));
    }

    @Test public void switchLossAndStaleEvents() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences prefs = context.getSharedPreferences("test-handoff", Context.MODE_PRIVATE);
        prefs.edit().clear().apply();
        Network a = Network.fromNetworkHandle(0x100cafed00dL);
        Network b = Network.fromNetworkHandle(0x101cafed00dL);
        List<String> events = new ArrayList<>();
        DeviceStateReceiver receiver = new DeviceStateReceiver(new OpenVPNManagement() {
            public void reconnect(Network n) { events.add(n.equals(a) ? "a" : "b"); }
            public void pause() { events.add("pause"); }
            public void resume() { events.add("resume"); }
            public void networkLost() { events.add("lost"); }
            public boolean stopVPN() { fail(); return false; }
            public void prefChanged() {}
        }, prefs, true);
        receiver.available(a);
        receiver.available(a);
        assertTrue(events.isEmpty());
        receiver.available(b);
        receiver.lost(a);
        receiver.available(b);
        assertEquals(Collections.singletonList("b"), events);
        receiver.lost(b);
        receiver.lost(b);
        receiver.available(a);
        assertEquals(Arrays.asList("b", "lost", "pause", "a", "resume"), events);
        assertTrue(receiver.networkAvailable());
    }
}
