package net.openconnect_vpn.android.core;

import android.content.*;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import androidx.test.platform.app.InstrumentationRegistry;
import java.net.*;
import java.util.concurrent.*;
import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import static org.junit.Assert.*;
import static net.openconnect_vpn.android.core.DestinationRulesTest.*;

/** Dedicated emulator only. Uses the local test portal via adb reverse. */
public class TunnelTest {
    private final Context ctx = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private OpenVpnService service;
    private ParcelFileDescriptor tun;
    private int replacements;

    private final class Client extends LibOpenConnect {
        final DestinationRules rules = rules();
        boolean install() throws Exception {
            android.net.VpnService.Builder b = service.new Builder();
            b.addAllowedApplication(ctx.getPackageName());
            b.addAddress(CLIENT, 32).addAddress("2001:db8::5", 128).setMtu(1400);
            rules.apply(b);
            ParcelFileDescriptor old = tun;
            tun = b.establish();
            try {
                return tun != null && setupTunFD(tun.getFd()) == 0;
            } finally { if (old != null) old.close(); }
        }
        public int onDnsPacket(byte[] packet, int udp, boolean incoming) {
            if (!rules.observe(packet, udp, incoming, SystemClock.elapsedRealtime())) return DestinationRules.DELIVER;
            replacements++;
            try { return install() ? DestinationRules.DELIVER : DestinationRules.STOP; } catch (Exception e) { throw new AssertionError(e); }
        }
        public int onProcessAuthForm(AuthForm form) { return 1; }
        public void onProgress(int level, String text) {}
    }

    @Test public void tunnelSwap() throws Exception {
        org.junit.Assume.assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("routes")));
        ArrayBlockingQueue<OpenVpnService> services = new ArrayBlockingQueue<>(1);
        ServiceConnection binding = new ServiceConnection() {
            public void onServiceConnected(ComponentName name, IBinder binder) {
                services.add(((OpenVpnService.LocalBinder)binder).getService());
            }
            public void onServiceDisconnected(ComponentName name) {}
        };
        assertTrue(ctx.bindService(new Intent(ctx, OpenVpnService.class).setAction(OpenVpnService.START_SERVICE),
                binding, Context.BIND_AUTO_CREATE));
        Client client = new Client();
        try {
            service = services.poll(5, TimeUnit.SECONDS);
            assertNotNull(service);
            assertNull(android.net.VpnService.prepare(ctx));
            assertEquals(0, client.setProtocol("gp"));
            client.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", "test-profile");
            client.setCSDWrapper("builtin:android", null, null);
            assertEquals(0, client.parseURL("https://127.0.0.1:18443"));
            assertEquals(0, GpSession.authenticate(client, new String[]{"alice","gateway-ticket",null}, true, new String[3]));
            assertEquals(0, client.makeCSTPConnection());
            assertTrue(client.install());
            DestinationRules.watchDns(client);
            FutureTask<Boolean> traffic = new FutureTask<>(() -> {
                try {
                    Thread.sleep(500);
                    try (DatagramSocket socket = new DatagramSocket()) {
                        socket.setSoTimeout(5000);
                        byte[] query = dns("gpu.example.org", false, 1);
                        socket.send(new DatagramPacket(query, query.length, InetAddress.getByName(DNS), 53));
                        DatagramPacket reply = new DatagramPacket(new byte[2048], 2048);
                        socket.receive(reply);
                        assertEquals(DNS, reply.getAddress().getHostAddress());
                    }
                    Thread.sleep(300);
                    try (DatagramSocket socket = new DatagramSocket()) {
                        socket.send(new DatagramPacket(new byte[]{42}, 1, InetAddress.getByName(HOST), 12345));
                    }
                    Thread.sleep(300);
                    return true;
                } finally { client.cancel(); }
            });
            new Thread(traffic).start();
            client.mainloop(-1, 10);
            assertTrue(traffic.get(8, TimeUnit.SECONDS));
            assertEquals(1, replacements);
            assertTrue(client.rules.covers(InetAddress.getByName(HOST)));
        } finally {
            if (tun != null) tun.close();
            client.destroy();
            ctx.unbindService(binding);
        }
    }
}
