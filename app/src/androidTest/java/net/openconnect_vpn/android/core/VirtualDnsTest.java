package net.openconnect_vpn.android.core;

import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static androidx.test.platform.app.InstrumentationRegistry.getInstrumentation;
import static net.openconnect_vpn.android.core.DestinationRules.*;
import static net.openconnect_vpn.android.core.DestinationRulesTest.*;
import static org.junit.Assert.*;

public class VirtualDnsTest {
    private static final String V4 = "198.18.0.2", V6 = "fd34:4f43:444e:5300::2";
    private static final String CLIENT6 = "2001:db8::5", DNS6 = "2001:db8::53";
    private static final String FALLBACK = "8.8.8.8";

    private static LibOpenConnect.IPInfo gateway() {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.addr6 = CLIENT6;
        ip.DNS.add(DNS);
        ip.DNS.add("192.0.2.54");
        ip.DNS.add(DNS6);
        return ip;
    }

    private static DestinationRules virtual() {
        return new DestinationRules("", "", gateway(), false, false, true);
    }

    private static int sum(byte[] packet, int from, int to, int value) {
        for (int i = from; i < to; i++) value += (packet[i] & 255) << ((i & 1) == 0 ? 8 : 0);
        while ((value >>> 16) != 0) value = (value & 65535) + (value >>> 16);
        return value;
    }

    private static byte[] make(String server, boolean incoming, boolean tcp, byte[] payload) throws Exception {
        boolean v4 = !server.contains(":");
        int off = v4 ? 20 : 40;
        int len = (tcp ? 20 : 8) + payload.length;
        int protocol = tcp ? 6 : 17;
        byte[] packet = new byte[off + len];
        ByteBuffer b = ByteBuffer.wrap(packet);
        if (v4) b.putInt(0x45000000 | packet.length).putInt(0).put((byte)64).put((byte)protocol).putShort((short)0);
        else b.putInt(0x60000000).putShort((short)len).put((byte)protocol).put((byte)64);
        String local = v4 ? CLIENT : CLIENT6;
        b.put(InetAddress.getByName(incoming ? server : local).getAddress());
        b.put(InetAddress.getByName(incoming ? local : server).getAddress());
        if (v4) b.putShort(10, (short)~sum(packet, 0, 20, 0));
        b.putShort((short)(incoming ? 53 : 32109)).putShort((short)(incoming ? 32109 : 53));
        if (tcp) b.putInt(1).putInt(0).putShort((short)(incoming ? 0x5012 : 0x5002)).putShort((short)4096).putInt(0);
        else b.putShort((short)len).putShort((short)0);
        b.put(payload);
        b.putShort(off + (tcp ? 16 : 6), (short)~sum(packet, v4 ? 12 : 8, packet.length, protocol + len));
        return packet;
    }

    private static void checkPeer(byte[] packet, String expected, boolean incoming) throws Exception {
        boolean v4 = packet[0] == 0x45;
        int off = v4 ? 20 : 40, base = v4 ? 12 : 8, width = v4 ? 4 : 16;
        int server = incoming ? base : base + width;
        assertArrayEquals(InetAddress.getByName(expected).getAddress(), Arrays.copyOfRange(packet, server, server + width));
        if (v4) assertEquals(65535, sum(packet, 0, 20, 0));
        assertEquals(65535, sum(packet, base, packet.length, packet.length - off + packet[v4 ? 9 : 6]));
    }

    @Test public void sourceRestoredForEveryServerAndFallback() throws Exception {
        DestinationRules r = virtual();
        assertTrue(r.needsDns(false));
        assertFalse(r.covers(InetAddress.getByName("203.0.113.99")));
        String[][] paths = {{V4, DNS}, {"198.18.0.3", "192.0.2.54"}, {V6, DNS6},
                {FALLBACK, DNS}, {DNS, DNS}};
        for (String[] path : paths) {
            int off = path[0].contains(":") ? 40 : 20;
            byte[] query = make(path[0], false, false, dns("host.example.org", false, Type.A));
            assertEquals(DELIVER, r.inspect(query, off, false, 1, null));
            checkPeer(query, path[1], false);
            byte[] answer = make(path[1], true, false, dns("host.example.org", true, Type.A));
            assertEquals(DELIVER, r.inspect(answer, off, true, 2, null));
            checkPeer(answer, path[0], true);
        }
        assertTrue(r.history.snapshot(3).contains("REDIRECTED × 1"));
    }

    @Test public void pendingRequestsCannotBeStolenOrReplayed() throws Exception {
        DestinationRules r = new DestinationRules("*.example.org", "", gateway(), false, false, true);
        byte[] body = dns("host.example.org", false, Type.A);
        byte[] answer = dns("host.example.org", true, Type.A);
        assertEquals(DELIVER, r.inspect(make(V4, false, false, body), 20, false, 0, null));
        assertEquals(DROP, r.inspect(make(FALLBACK, false, false, body), 20, false, 1, null));
        assertTrue(r.history.snapshot(1).contains("DROPPED × 1"));
        assertFalse(r.history.snapshot(1).contains("REDIRECTED"));
        assertEquals(DROP, r.inspect(make("192.0.2.54", true, false, answer), 20, true, 2, null));
        assertEquals(DROP, r.inspect(make(V4, true, false, answer), 20, true, 2, null));
        assertEquals(DROP, r.inspect(make(FALLBACK, true, false, answer), 20, true, 2, null));
        byte[] valid = make(DNS, true, false, answer);
        assertEquals(REBUILD, r.inspect(valid, 20, true, 3, null));
        checkPeer(valid, V4, true);
        assertTrue(r.covers(InetAddress.getByName(HOST)));
        assertEquals(DROP, r.inspect(make(DNS, true, false, answer), 20, true, 4, null));
        assertEquals(DELIVER, r.inspect(make(V4, false, false, body), 20, false, 5, null));
        assertEquals(DROP, r.inspect(make(DNS, true, false, answer), 20, true, 30005, null));
    }

    @Test public void fallbackCannotExposeExpiringAlias() throws Exception {
        DestinationRules r = new DestinationRules("*.example.org", "", gateway(), false, false, true);
        try (SplitDns phone = new SplitDns(getInstrumentation().getTargetContext())) {
            byte[] original = dns("host.example.org", false, Type.A);
            Message alias = new Message(original);
            alias.getHeader().setFlag(Flags.QR);
            alias.addRecord(new CNAMERecord(alias.getQuestion().getName(), DClass.IN, 1,
                    Name.fromString("example.com.")), Section.ANSWER);
            assertEquals(DELIVER, r.inspect(make(V4, false, false, original), 20, false, 0, phone));
            assertEquals(DELIVER, r.inspect(make(DNS, true, false, alias.toWire()), 20, true, 0, phone));
            byte[] question = dns("example.com", false, Type.A);
            assertEquals(DELIVER, r.inspect(make(V4, false, false, question), 20, false, 998, phone));
            r.inspect(null, 0, false, 1001, phone);
            byte[] retry = make(FALLBACK, false, false, question);
            retry[21]++;  // independent fallback socket
            retry[29]++;  // different DNS transaction
            retry[26] = retry[27] = 0;  // omit UDP checksum on IPv4
            assertEquals(DROP, r.inspect(retry, 20, false, 1998, phone));
            String log = r.history.snapshot(1998);
            assertTrue(log, log.contains("DROPPED × 1"));
            assertFalse(log, log.contains("Phone"));
            byte[] answer = dns("example.com", true, Type.A);
            assertEquals(DROP, r.inspect(make(DNS, true, false, answer), 20, true, 2000, phone));
            assertFalse(r.covers(InetAddress.getByName(HOST)));
            // The original wire mapping is gone, but Android is still waiting.
            assertEquals(DROP, r.inspect(retry, 20, false, 2100, phone));
            assertTrue(r.history.snapshot(2100).contains("DROPPED × 2"));
            assertFalse(r.history.snapshot(2100).contains("Phone"));
            LibOpenConnect.IPInfo replacement = gateway();
            replacement.DNS.set(0, "192.0.2.97");
            r = r.refreshed(replacement, 3000);
            r.inspect(null, 0, false, 3001, phone);
            assertEquals(DROP, r.inspect(retry, 20, false, 30997, phone));
            assertFalse(r.history.snapshot(30997).contains("Phone"));
            // Neither the late reply nor retries can extend the original deadline.
            assertEquals(DROP, r.inspect(retry, 20, false, 30998, phone));
            assertTrue(r.history.snapshot(30998).contains("Phone"));
        }
    }

    @Test public void refreshPreservesOnlyCompatibleTranslations() throws Exception {
        for (String change : new String[]{"mtu", "client", "dns"}) {
            LibOpenConnect.IPInfo ip = gateway();
            DestinationRules r = new DestinationRules("", "", ip, false, false, true);
            byte[] query = dns("test.example.org", false, Type.A);
            assertEquals(DELIVER, r.inspect(make(V4, false, false, query), 20, false, 1, null));
            assertEquals(DELIVER, r.inspect(make(V4, false, true, new byte[0]), 20, false, 2, null));
            assertEquals(DELIVER, r.inspect(make(DNS, true, true, new byte[0]), 20, true, 3, null));
            if (change.equals("dns")) ip.DNS.set(1, "192.0.2.99");
            if (change.equals("client")) ip.addr = "192.0.2.111";
            ip.MTU = 1350;
            r = r.refreshed(ip, 4);
            byte[] reply = make(DNS, true, false, dns("test.example.org", true, Type.A));
            byte[] ack = tcpPacket(V4, 32109, 0x10);
            if (change.equals("mtu")) {
                assertEquals(DELIVER, r.inspect(reply, 20, true, 5, null));
                checkPeer(reply, V4, true);
                assertEquals(DELIVER, r.inspect(ack, 20, false, 6, null));
                checkPeer(ack, DNS, false);
                byte[] data = make(DNS, true, true, new byte[]{42});
                assertEquals(DELIVER, r.inspect(data, 20, true, 7, null));
                checkPeer(data, V4, true);
            } else {
                assertEquals(DROP, r.inspect(reply, 20, true, 5, null));
                if (change.equals("client")) assertEquals(DROP, r.inspect(ack, 20, false, 6, null));
                else assertFalse(r.covers(InetAddress.getByName(V4)));
            }
        }
    }

    private static byte[] tcpPacket(String peer, int port, int flags) throws Exception {
        byte[] packet = make(peer, false, true, new byte[0]);
        ByteBuffer.wrap(packet).putShort(20, (short)port).put(33, (byte)flags).putShort(36, (short)0)
                .putShort(36, (short)~sum(packet, 12, packet.length, 6 + 20));
        return packet;
    }

    @Test public void tcpRetriesSurviveClosedAndAbandonedConnections() throws Exception {
        DestinationRules r = virtual();
        for (int i = 0; i < 128; i++)
            assertEquals(DELIVER, r.inspect(tcpPacket(V4, 31000 + i, 2), 20, false, 1, null));
        assertEquals(DROP, r.inspect(tcpPacket(V4, 32000, 2), 20, false, 2, null));
        assertEquals(DELIVER, r.inspect(tcpPacket(V4, 31000, 0x11), 20, false, 3, null));
        assertEquals(DELIVER, r.inspect(tcpPacket(V4, 32000, 2), 20, false, 4, null));
        assertEquals(DELIVER, r.inspect(tcpPacket(V4, 32001, 2), 20, false, 30001, null));
    }

    @Test public void errorsTruncationAndOtherRecordTypes() throws Exception {
        DestinationRules r = virtual();
        for (int type : new int[]{Type.AAAA, Type.TXT, Type.HTTPS}) {
            byte[] question = dns("host.example.org", false, type);
            Message error = new Message(question);
            error.getHeader().setFlag(Flags.QR);
            if (type == Type.TXT) error.getHeader().setFlag(Flags.TC);
            else error.getHeader().setRcode(Rcode.NXDOMAIN);
            byte[] answer = make(DNS, true, false, error.toWire());
            assertEquals(DELIVER, r.inspect(make(V4, false, false, question), 20, false, 0, null));
            assertEquals(DELIVER, r.inspect(answer, 20, true, 1, null));
            checkPeer(answer, V4, true);
            assertArrayEquals(error.toWire(), Arrays.copyOfRange(answer, 28, answer.length));
        }
        assertEquals(DROP, r.inspect(make(V4, false, false, new byte[3]), 20, false, 2, null));
    }

    @Test public void tcpFallbackAndChecksums() throws Exception {
        for (String[] path : new String[][]{{V4, DNS}, {V6, DNS6}, {FALLBACK, DNS}}) {
            DestinationRules r = virtual();
            int off = path[0].contains(":") ? 40 : 20;
            byte[] syn = make(path[0], false, true, new byte[0]);
            assertEquals(DELIVER, r.inspect(syn, off, false, 1, null));
            checkPeer(syn, path[1], false);
            byte[] reply = make(path[1], true, true, new byte[0]);
            assertEquals(DELIVER, r.inspect(reply, off, true, 2, null));
            checkPeer(reply, path[0], true);
        }
    }

    @Test public void ipv6OnlyUpstreamAndPrivateRoute() throws Exception {
        LibOpenConnect.IPInfo ip = gateway();
        ip.DNS.clear();
        ip.DNS.add(DNS6);
        ip.splitIncludes.add("fc00::/7");
        DestinationRules r = new DestinationRules("", "", ip, false, false, true);
        byte[] body = dns("host.example.org", false, Type.AAAA);
        byte[] query = make("2001:2::2", false, false, body);
        assertEquals(DELIVER, r.inspect(query, 40, false, 1, null));
        checkPeer(query, DNS6, false);
        assertEquals(DROP, r.inspect(make(FALLBACK, false, false, body), 20, false, 2, null));
        assertEquals(DROP, r.inspect(make(FALLBACK, false, true, new byte[0]), 20, false, 3, null));
    }

    @Test public void refreshAndAddressConflicts() throws Exception {
        LibOpenConnect.IPInfo ip = gateway();
        ip.addr = V4;
        DestinationRules r = new DestinationRules("", "198.18.0.3", ip, false, true, true);
        assertTrue(r.covers(InetAddress.getByName("198.18.0.4")));
        byte[] body = dns("host.example.org", false, Type.A);
        assertEquals(DROP, r.inspect(make(FALLBACK, false, false, body), 20, false, 0, null));
        assertEquals(DROP, r.inspect(make(FALLBACK, false, true, new byte[0]), 20, false, 0, null));
        ip.DNS.clear();
        ip.DNS.add(FALLBACK);
        r = r.refreshed(ip, 1);
        byte[] q = make("198.18.0.6", false, false, body);
        assertEquals(DELIVER, r.inspect(q, 20, false, 2, null));
        checkPeer(q, FALLBACK, false);
        assertEquals(DELIVER, r.inspect(make(FALLBACK, false, false, body), 20, false, 30003, null));
    }

    @Test public void skipUnusableResolvers() throws Exception {
        LibOpenConnect.IPInfo ip = gateway();
        ip.DNS.clear();
        ip.DNS.addAll(Arrays.asList("0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1"));
        try {
            new DestinationRules("", "", ip, false, false, true);
            fail("No usable DNS server");
        } catch (IllegalArgumentException expected) {}
        ip.DNS.add(DNS);
        DestinationRules r = new DestinationRules("", "", ip, false, false, true);
        byte[] q = make(FALLBACK, false, false, dns("test.example.org", false, Type.A));
        assertEquals(DELIVER, r.inspect(q, 20, false, 1, null));
        checkPeer(q, DNS, false);
    }
}
