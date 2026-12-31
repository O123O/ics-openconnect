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
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;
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
    private final boolean mdns = "true".equals(InstrumentationRegistry.getArguments().getString("mdns"));
    private final boolean handoff = "true".equals(InstrumentationRegistry.getArguments().getString("handoff"));
    private final boolean espHandoff = "true".equals(InstrumentationRegistry.getArguments().getString("espHandoff"));
    private final boolean smallMtu = "true".equals(InstrumentationRegistry.getArguments().getString("smallMtu"));
    private final boolean stall = "true".equals(InstrumentationRegistry.getArguments().getString("stall"));
    private CountDownLatch retry = new CountDownLatch(1);
    private final CountDownLatch restored = new CountDownLatch(1);
    private int refreshes, rebinds, restorations;
    private long restoredAt;
    private volatile String clientAddress = CLIENT;
    private String clientAddress6 = "2001:db8::5";
    private final boolean rejectRebind = "true".equals(InstrumentationRegistry.getArguments().getString("rejectRebind"));
    private final boolean renumber = "true".equals(InstrumentationRegistry.getArguments().getString("renumber"));
    private int tunnelMtu = 1400;
    private volatile long cancelledAt;
    private final String resolver = virtual ? "198.18.0.2" : DNS;

    private final class Client extends LibOpenConnect {
        DestinationRules rules = rules(!virtual, virtual);
        boolean install() throws Exception {
            android.net.VpnService.Builder b = service.new Builder();
            b.addAllowedApplication(ctx.getPackageName());
            b.addAddress(clientAddress, 32).addAddress(clientAddress6, 128).setMtu(tunnelMtu);
            rules.apply(b);
            ParcelFileDescriptor old = tun;
            tun = b.establish();
            if (split != null) split.attach(tun, tunnelMtu);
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
        public boolean onRebindTunnel() {
            IPInfo current = getIPInfo();
            if (split != null) split.addressChanged();
            clientAddress = current.addr;
            clientAddress6 = current.addr6;
            if (espHandoff) tunnelMtu = current.MTU;
            rebinds++;
            if (rejectRebind) return false;
            assertEquals(java.util.Collections.singletonList(DNS), current.DNS);
            rules = rules.refreshed(current, SystemClock.elapsedRealtime());
            try { return install(); } catch (Exception e) { throw new AssertionError(e); }
        }
        public boolean onRefreshPeer() { refreshes++; return true; }
        public boolean onRetryAllowed() { retry.countDown(); return true; }
        public void onReconnected() {
            restorations++;
            restoredAt = SystemClock.elapsedRealtime();
            restored.countDown();
        }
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
        assertEquals(clientAddress, socket.getLocalAddress().getHostAddress());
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

    private android.net.Network wifiNetwork() {
        android.net.ConnectivityManager cm = ctx.getSystemService(android.net.ConnectivityManager.class);
        return java.util.Arrays.stream(cm.getAllNetworks()).filter(net -> {
            android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            return caps != null && caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)
                    && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        }).findFirst().get();
    }

    // Provide our own responder on the emulator's Wi-Fi interface and
    // drop the initial request to exercise retry and legacy unicast.
    private void multicastLookup() throws Exception {
        android.net.ConnectivityManager cm = ctx.getSystemService(android.net.ConnectivityManager.class);
        android.net.Network wifi = wifiNetwork();
        NetworkInterface nic = NetworkInterface.getByName(cm.getLinkProperties(wifi).getInterfaceName());
        try (MulticastSocket peer = new MulticastSocket(5353); DatagramSocket client = new DatagramSocket()) {
            wifi.bindSocket(peer);
            peer.joinGroup(new InetSocketAddress("224.0.0.251", 5353), nic);
            peer.setSoTimeout(3000);
            connectDns(client, InetAddress.getByName(virtual ? "8.8.8.8" : resolver));
            byte[] query = dns("test-device.local", false, Type.A);
            client.send(new DatagramPacket(query, query.length));
            Message original = new Message(query);
            long first = 0, deadline = SystemClock.elapsedRealtime() + 3000;
            while (true) {
                assertTrue(SystemClock.elapsedRealtime() < deadline);
                DatagramPacket request = new DatagramPacket(new byte[2048], 2048);
                peer.receive(request);
                Message packet = new Message(java.util.Arrays.copyOf(request.getData(), request.getLength()));
                if (!original.getQuestion().equals(packet.getQuestion())) continue;
                assertNotEquals(5353, request.getPort());
                if (first == 0) first = SystemClock.elapsedRealtime();
                // The emulator may immediately reflect multicast back to us.
                if (SystemClock.elapsedRealtime() - first < 300) continue;
                packet.getHeader().setFlag(Flags.QR);
                packet.addRecord(new ARecord(packet.getQuestion().getName(), DClass.IN, 120,
                        InetAddress.getByName("10.0.2.52")), Section.ANSWER);
                byte[] reply = packet.toWire();
                peer.send(new DatagramPacket(reply, reply.length, request.getSocketAddress()));
                break;
            }
            DatagramPacket answer = new DatagramPacket(new byte[2048], 2048);
            client.receive(answer);
            Message result = new Message(java.util.Arrays.copyOf(answer.getData(), answer.getLength()));
            assertEquals(1234, result.getHeader().getID());
            assertTrue(result.getHeader().getFlag(Flags.RD));
            assertEquals(0, result.getRcode());
            assertEquals("10.0.2.52", result.getSection(Section.ANSWER).get(0).rdataToString());
            assertEquals(10, result.getSection(Section.ANSWER).get(0).getTTL());

            // Saturate all four multicast workers with unanswered requests.
            // An exact entry must still answer without waiting for a free slot.
            try (DatagramSocket busy = new DatagramSocket(); DatagramSocket fixed = new DatagramSocket()) {
                connectDns(busy, InetAddress.getByName(resolver));
                connectDns(fixed, InetAddress.getByName(resolver));
                for (int i = 0; i < 4; i++) {
                    byte[] wire = dns("missing-" + i + ".local", false, Type.A);
                    busy.send(new DatagramPacket(wire, wire.length));
                }
                java.util.Set<String> seen = new java.util.HashSet<>();
                deadline = SystemClock.elapsedRealtime() + 1500;
                while (seen.size() < 4) {
                    assertTrue(SystemClock.elapsedRealtime() < deadline);
                    DatagramPacket request = new DatagramPacket(new byte[2048], 2048);
                    peer.receive(request);
                    Message packet = new Message(java.util.Arrays.copyOf(request.getData(), request.getLength()));
                    if (packet.getQuestion() == null) continue;
                    String name = packet.getQuestion().getName().toString();
                    if (name.startsWith("missing-")) seen.add(name);
                }
                byte[] wire = dns("office-printer.local", false, Type.A);
                fixed.send(new DatagramPacket(wire, wire.length));
                fixed.setSoTimeout(500);
                answer.setLength(answer.getData().length);
                fixed.receive(answer);
                result = new Message(java.util.Arrays.copyOf(answer.getData(), answer.getLength()));
                assertEquals(0, result.getRcode());
                assertEquals("10.0.2.51", result.getSection(Section.ANSWER).get(0).rdataToString());
            }
        }
    }

    private void changeGateway(Client client) throws Exception {
        GpSession.watchRetries(client);
        if (espHandoff) {
            // The IP of the gateway can stay unchanged while the client moves
            // networks. Pause with ESP keys and leave the probes unanswered.
            assertEquals(0, client.setupDTLS(60));
            client.pause();
            assertEquals(0, client.mainloop(30, 1));
            assertEquals(0, GpSession.updatePeer(client, InetAddress.getByName("127.0.0.1").getAddress()));
            client.setReqMTU(smallMtu ? 1232 : renumber ? 1416 : 1464);
            return;
        }
        // The active app network is already the VPN. Gateway DNS must bypass it.
        assertFalse(GpHandoff.resolve(wifiNetwork(), "example.com").isEmpty());
        client.pause();
        assertEquals(0, client.mainloop(30, 10));
        String hostname = client.getDNSName();
        int port = client.getPort();
        // Simulate a cached address from an IPv6-only carrier. The test
        // gateway exists only on the emulator's IPv4 ADB reverse socket.
        assertEquals(0, GpSession.updatePeer(client, InetAddress.getByName("2001:db8::123").getAddress()));
        assertEquals("[2001:db8::123]", client.getHostname());
        assertEquals(hostname, client.getDNSName());
        checkDuringRecovery(client);
        assertEquals(1, refreshes);
        assertEquals(0, GpSession.updatePeer(client, InetAddress.getByName("127.0.0.1").getAddress()));
        assertEquals("127.0.0.1", client.getHostname());
        assertEquals(hostname, client.getDNSName());
        assertEquals(port, client.getPort());
        if (stall) {
            // Two truncated responses, then silent peers at ServerHello and START_TUNNEL.
            assertEquals(0, client.mainloop(30, 1));
            assertEquals(0, client.mainloop(30, 1));
            assertEquals(3, refreshes);
            for (int attempt = 4; attempt <= 5; attempt++) {
                long started = SystemClock.elapsedRealtime();
                checkDuringRecovery(client);
                long elapsed = SystemClock.elapsedRealtime() - started;
                assertTrue("timeout " + elapsed, elapsed >= 19000 && elapsed < 27000);
                assertEquals(attempt, refreshes);
            }
        }
    }

    private void checkDuringRecovery(Client client) throws Exception {
        retry = new CountDownLatch(1);
        FutureTask<Boolean> local = new FutureTask<>(() -> {
            assertTrue(retry.await(3, TimeUnit.SECONDS));
            Thread.sleep(400);
            // Fill the 32-packet outgoing queue before the local question.
            try (DatagramSocket flood = new DatagramSocket(); DatagramSocket socket = new DatagramSocket()) {
                vpnNetwork().bindSocket(flood);
                flood.connect(InetAddress.getByName("198.51.100.2"), 5555);
                for (int i = 0; i < 80; i++)
                    flood.send(new DatagramPacket(new byte[32], 32));
                connectDns(socket, InetAddress.getByName(resolver));
                socket.setSoTimeout(1800);
                byte[] wire = dns("office-printer.local", false, Type.A);
                socket.send(new DatagramPacket(wire, wire.length));
                DatagramPacket answer = new DatagramPacket(new byte[2048], 2048);
                socket.receive(answer);
                Message result = new Message(java.util.Arrays.copyOf(answer.getData(), answer.getLength()));
                assertEquals("10.0.2.51", result.getSection(Section.ANSWER).get(0).rdataToString());
            }
            return true;
        });
        new Thread(local).start();
        // Yield after the real native retry delay, without a manual pause.
        assertEquals(0, client.mainloop(30, 3));
        assertTrue(local.get(5, TimeUnit.SECONDS));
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
            // Supply the available UDP payload so the loopback MTU doesn't affect the test.
            if (espHandoff) client.setReqMTU(renumber ? 1464 : 1416);
            assertEquals(0, client.makeCSTPConnection());
            if (espHandoff) {
                tunnelMtu = client.getIPInfo().MTU;
                assertEquals(renumber ? 1422 : 1374, tunnelMtu);
            }
            splitEnabled = "true".equals(InstrumentationRegistry.getArguments().getString("splitDns"));
            if (splitEnabled) split = new SplitDns(ctx, mdns
                    ? WifiMdns.parseHosts("office-printer.local=10.0.2.51") : null);
            assertTrue(client.install());
            client.rules.startWatching(client, splitEnabled);
            if (handoff) changeGateway(client);
            if (rejectRebind) {
                assertTrue(client.mainloop(30, 1) < 0);
                assertEquals(1, rebinds);
                assertEquals(1, refreshes);
                assertEquals(1, restored.getCount());
                return;
            }
            // A due timer must fire once and disarm while no addresses are installed.
            DestinationRules.scheduleExpiry(client, SystemClock.elapsedRealtime() + 100);
            long started = SystemClock.elapsedRealtime();
            FutureTask<Boolean> traffic = new FutureTask<>(() -> {
                try {
                    if (handoff) assertTrue("transport was not restored",
                            restored.await(espHandoff ? 16 : 5, TimeUnit.SECONDS));
                    // Each five-second window uses time() rounded to whole seconds.
                    if (espHandoff) assertTrue("restored during ESP probes",
                            restoredAt - started >= (smallMtu ? 3900 : 7900));
                    assertEquals(renumber || espHandoff ? 1 : 0, rebinds);
                    assertEquals(renumber ? "192.0.2.6" : CLIENT, clientAddress);
                    assertEquals(renumber && virtual ? "2001:db8::6" : "2001:db8::5", clientAddress6);
                    Thread.sleep(500);
                    if (espHandoff) {
                        android.net.ConnectivityManager cm = ctx.getSystemService(android.net.ConnectivityManager.class);
                        assertEquals(smallMtu ? 1280 : renumber ? 1374 : 1422,
                                cm.getLinkProperties(vpnNetwork()).getMtu());
                    }
                    if (mdns) {
                        InetAddress[] resolved = vpnNetwork().getAllByName("office-printer.local");
                        assertEquals("10.0.2.51", resolved[0].getHostAddress());
                        multicastLookup();
                    }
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
                } finally {
                    cancelledAt = SystemClock.elapsedRealtime();
                    client.cancel();
                }
            });
            new Thread(traffic).start();
            client.mainloop(handoff ? 30 : -1, 10);
            assertTrue(traffic.get(8, TimeUnit.SECONDS));
            if (espHandoff) assertEquals(1, restorations);
            if (stall) {
                long logout = SystemClock.elapsedRealtime() - cancelledAt;
                assertTrue("logout " + logout, logout >= 3500 && logout < 7000);
            }
            assertEquals(1, expiryChecks);
            assertEquals(1, replacements);
            assertArrayEquals(InetAddress.getByName(virtual ? "8.8.8.8" : DNS).getAddress(), rebuildSource);
            String activity = client.rules.history.snapshot(SystemClock.elapsedRealtime());
            String expected = virtual ? "REDIRECTED × " + (mdns ? 4 : splitEnabled ? 3 : 2) : "DROPPED × 2";
            assertTrue(activity, activity.contains(expected));
            assertTrue(activity.contains("VPN 1 · A · NOERROR"));
            assertEquals(splitEnabled, activity.contains("Phone · A · NOERROR"));
            assertEquals(activity, mdns, activity.contains("Wi-Fi mDNS · A · NOERROR"));
            assertTrue(client.rules.covers(InetAddress.getByName(HOST)));
        } finally {
            if (split != null) split.close();
            if (tun != null) tun.close();
            client.destroy();
            ctx.unbindService(binding);
        }
    }
}
