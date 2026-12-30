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
    private int replacements, expiryChecks;
    private byte[] rebuildSource;
    private SplitDns split;
    private boolean splitEnabled;
    private final boolean virtual = "true".equals(InstrumentationRegistry.getArguments().getString("virtualDns"));
    private final String resolver = virtual ? "198.18.0.2" : DNS;

    private final class Client extends LibOpenConnect {
        final DestinationRules rules = rules(!virtual, virtual);
        boolean install() throws Exception {
            android.net.VpnService.Builder b = service.new Builder();
            b.addAllowedApplication(ctx.getPackageName());
            b.addAddress(CLIENT, 32).addAddress("2001:db8::5", 128).setMtu(1400);
            rules.apply(b);
            ParcelFileDescriptor old = tun;
            tun = b.establish();
            if (split != null) split.attach(tun, 1400);
            try {
                return tun != null && setupTunFD(tun.getFd()) == 0;
            } finally { if (old != null) old.close(); }
        }
        public int onDnsPacket(byte[] packet, int udp, boolean incoming) {
            int action = rules.inspect(packet, udp, incoming, SystemClock.elapsedRealtime(), split);
            if (packet == null) expiryChecks++;
            if (packet == null || action == DestinationRules.REBUILD) rules.armExpiry(this);
            if (action != DestinationRules.REBUILD) return action;
            replacements++;
            if (packet != null) rebuildSource = java.util.Arrays.copyOfRange(packet, 12, 16);
            try { return install() ? DestinationRules.DELIVER : DestinationRules.STOP; } catch (Exception e) { throw new AssertionError(e); }
        }
        public int onProcessAuthForm(AuthForm form) { return 1; }
        public void onProgress(int level, String text) {}
    }

    private android.net.Network vpnNetwork() {
        android.net.ConnectivityManager cm = ctx.getSystemService(android.net.ConnectivityManager.class);
        android.net.Network vpn = cm.getActiveNetwork();
        assertTrue(cm.getNetworkCapabilities(vpn).hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
        return vpn;
    }

    private void connectDns(DatagramSocket socket, InetAddress peer) throws Exception {
        vpnNetwork().bindSocket(socket);
        socket.connect(peer, 53);
        assertEquals(CLIENT, socket.getLocalAddress().getHostAddress());
        socket.setSoTimeout(4000);
    }

    private void checkRoutedReply(DatagramSocket socket) throws Exception {
        DatagramPacket reply = new DatagramPacket(new byte[2048], 2048);
        socket.receive(reply);
        assertEquals(socket.getInetAddress(), reply.getAddress());
        assertEquals(53, reply.getPort());
        org.xbill.DNS.Message response = new org.xbill.DNS.Message(
                java.util.Arrays.copyOf(reply.getData(), reply.getLength()));
        assertEquals(1234, response.getHeader().getID());
        assertEquals(HOST, response.getSection(org.xbill.DNS.Section.ANSWER).get(0).rdataToString());
    }

    private void fallbackLookup() throws Exception {
        android.net.ConnectivityManager cm = ctx.getSystemService(android.net.ConnectivityManager.class);
        android.net.LinkProperties links = cm.getLinkProperties(vpnNetwork());
        InetAddress fallback = InetAddress.getByName("8.8.8.8");
        assertFalse(links.getDnsServers().contains(fallback));
        assertEquals(java.util.Collections.singletonList(InetAddress.getByName(resolver)), links.getDnsServers());
        assertTrue(links.getRoutes().stream().anyMatch(r -> r.getDestination().getPrefixLength() == 32
                && r.getDestination().contains(fallback)));
        try (DatagramSocket retry = new DatagramSocket(); DatagramSocket primary = new DatagramSocket()) {
            connectDns(retry, fallback);
            byte[] query = dns(virtual ? "fallback.example.org" : "gpu.example.org", false, 1);
            if (virtual) {
                // The gateway holds this request until the fallback query arrives.
                connectDns(primary, InetAddress.getByName(resolver));
                primary.send(new DatagramPacket(query, query.length));
            }
            retry.send(new DatagramPacket(query, query.length));
            if (virtual) {
                // The fallback reply installs a new route before the original
                // reply is delivered through the replacement TUN.
                checkRoutedReply(retry);
                checkRoutedReply(primary);
                InetAddress host = InetAddress.getByName(HOST);
                assertTrue(cm.getLinkProperties(vpnNetwork()).getRoutes().stream()
                        .anyMatch(r -> r.getDestination().getPrefixLength() == 32
                                && r.getDestination().contains(host)));
            }
        }
    }

    // The gateway truncates this UDP answer. Exercise Android's TCP retry on
    // the same virtual server, using the OS resolver rather than a test socket.
    private void truncatedLookup() throws Exception {
        android.net.Network network = vpnNetwork();
        CompletableFuture<byte[]> reply = new CompletableFuture<>();
        android.net.DnsResolver.getInstance().rawQuery(network, dns("large.example.org", false, 1),
                android.net.DnsResolver.FLAG_NO_CACHE_LOOKUP | android.net.DnsResolver.FLAG_NO_CACHE_STORE,
                Runnable::run, null, new android.net.DnsResolver.Callback<byte[]>() {
                    @Override public void onAnswer(byte[] bytes, int code) { reply.complete(bytes); }
                    @Override public void onError(android.net.DnsResolver.DnsException error) {
                        reply.completeExceptionally(error);
                    }
                });
        org.xbill.DNS.Message result = new org.xbill.DNS.Message(reply.get(6, TimeUnit.SECONDS));
        assertEquals("10.0.0.43", result.getSection(org.xbill.DNS.Section.ANSWER).get(0).rdataToString());
    }

    private void outsideLookup(String peer) throws Exception {
        try (DatagramSocket socket = new DatagramSocket()) {
            connectDns(socket, InetAddress.getByName(peer));
            socket.setSoTimeout(7000);
            byte[] query = dns("example.com", false, 1);
            socket.send(new DatagramPacket(query, query.length));
            DatagramPacket reply = new DatagramPacket(new byte[2048], 2048);
            socket.receive(reply);
            assertEquals(peer, reply.getAddress().getHostAddress());
            assertEquals(53, reply.getPort());
            org.xbill.DNS.Message msg = new org.xbill.DNS.Message(
                    java.util.Arrays.copyOf(reply.getData(), reply.getLength()));
            assertEquals(1234, msg.getHeader().getID());
            assertEquals("example.com.", msg.getQuestion().getName().toString());
            assertEquals(0, msg.getRcode());
            assertTrue(msg.getHeader().getCount(org.xbill.DNS.Section.ANSWER) > 0);
            boolean mockAnswer = msg.getSection(org.xbill.DNS.Section.ANSWER).stream()
                    .anyMatch(record -> record.rdataToString().equals(HOST));
            assertEquals(!splitEnabled, mockAnswer);
        }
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
            splitEnabled = "true".equals(InstrumentationRegistry.getArguments().getString("splitDns"));
            if (splitEnabled) split = new SplitDns(ctx);
            assertTrue(client.install());
            client.rules.startWatching(client, splitEnabled);
            // A due timer must fire once and disarm while no addresses are installed.
            DestinationRules.scheduleExpiry(client, SystemClock.elapsedRealtime() + 100);
            FutureTask<Boolean> traffic = new FutureTask<>(() -> {
                try {
                    Thread.sleep(500);
                    if (virtual) truncatedLookup();
                    fallbackLookup();
                    outsideLookup(resolver);
                    if (virtual && splitEnabled) outsideLookup("8.8.8.8");
                    try (DatagramSocket socket = new DatagramSocket()) {
                        socket.setSoTimeout(5000);
                        byte[] query = dns("gpu.example.org", false, 1);
                        socket.send(new DatagramPacket(query, query.length, InetAddress.getByName(resolver), 53));
                        DatagramPacket reply = new DatagramPacket(new byte[2048], 2048);
                        socket.receive(reply);
                        assertEquals(resolver, reply.getAddress().getHostAddress());
                    }
                    Thread.sleep(300);
                    fallbackLookup();
                    outsideLookup(resolver);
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
            assertEquals(1, expiryChecks);
            assertEquals(1, replacements);
            assertArrayEquals(InetAddress.getByName(virtual ? "8.8.8.8" : DNS).getAddress(), rebuildSource);
            String activity = client.rules.history.snapshot(SystemClock.elapsedRealtime());
            String expected = virtual ? "REDIRECTED × " + (splitEnabled ? 3 : 2) : "DROPPED × 2";
            assertTrue(activity, activity.contains(expected));
            assertTrue(activity.contains("VPN 1 · A · NOERROR"));
            assertEquals(splitEnabled, activity.contains("Phone · A · NOERROR"));
            assertTrue(client.rules.covers(InetAddress.getByName(HOST)));
        } finally {
            if (split != null) split.close();
            if (tun != null) tun.close();
            client.destroy();
            ctx.unbindService(binding);
        }
    }
}
