package net.openconnect_vpn.android.core;

import android.net.IpPrefix;
import android.net.InetAddresses;
import androidx.test.platform.app.InstrumentationRegistry;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;
import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import static net.openconnect_vpn.android.core.DestinationRulesTest.*;
import static org.junit.Assert.*;

public class WifiMdnsTest {
    private static final Name NAME = Name.fromConstantString("Printer.local.");
    private static final List<IpPrefix> WIFI = Arrays.asList(
            new IpPrefix(InetAddresses.parseNumericAddress("192.168.1.0"), 24),
            new IpPrefix(InetAddresses.parseNumericAddress("2001:db8:1234::"), 64));

    private static Message request(int type) {
        Message query = new Message(4455);
        query.addRecord(Record.newRecord(NAME, type, DClass.IN), Section.QUESTION);
        return query;
    }

    @Test public void localSuffixAndOverrides() throws Exception {
        assertTrue(WifiMdns.local(Name.fromString("a.B.LoCal.")));
        for (String name : new String[]{"local.", "alocal.", "printer.local.example.", "example.com."})
            assertFalse(WifiMdns.local(Name.fromString(name)));
        assertTrue(DestinationRules.validLocalHosts("printer.local=192.168.1.5\nNas.local = 172.16.0.2"));
        for (String entry : new String[]{"printer=192.168.1.1", "*.local=192.168.1.1",
                "x.local=127.0.0.1", "name.example=10.1.2.3", "x.local=8.8.8.8", "x.local=host",
                "a.local=192.168.1.4,A.local=192.168.1.5", "a.local=0.0.0.0", "x.local=::1"})
            assertFalse(entry, DestinationRules.validLocalHosts(entry));
        InetAddress fixed = WifiMdns.parseHosts("printer.local=192.168.1.5").get(NAME);
        Message response = WifiMdns.fixedAnswer(request(Type.A).getQuestion(), fixed, WIFI);
        assertEquals("192.168.1.5", response.getSection(Section.ANSWER).get(0).rdataToString());
        assertNull(WifiMdns.fixedAnswer(request(Type.A).getQuestion(), fixed,
                Arrays.asList(new IpPrefix(InetAddresses.parseNumericAddress("192.168.2.0"), 24))));
        Message empty = WifiMdns.fixedAnswer(request(Type.AAAA).getQuestion(), fixed, WIFI);
        assertEquals(0, empty.getHeader().getCount(Section.ANSWER));
    }

    @Test public void onlyMatchingOnLinkAddressesAreReturned() throws Exception {
        assertFalse(WifiMdns.canAnswer(Arrays.asList(WIFI.get(0),
                new IpPrefix(InetAddresses.parseNumericAddress("fe80::"), 64)), Type.AAAA));
        for (int type : new int[]{Type.A, Type.AAAA}) {
            assertTrue(WifiMdns.canAnswer(WIFI, type));
            Message q = request(type);
            Message reply = new Message(q.toWire());
            reply.getHeader().setFlag(Flags.QR);
            InetAddress address = InetAddress.getByName(type == Type.A ? "192.168.1.2" : "2001:db8:1234::2");
            InetAddress offLink = InetAddress.getByName(type == Type.A ? "203.0.113.2" : "2001:db8:5678::2");
            reply.addRecord(type == Type.A ? new ARecord(NAME, DClass.IN, 60, offLink) :
                    new AAAARecord(NAME, DClass.IN, 60, offLink), Section.ANSWER);
            reply.addRecord(new ARecord(Name.fromString("other.local."), DClass.IN, 60,
                    InetAddress.getByName("192.168.1.7")), Section.ANSWER);
            assertNull(WifiMdns.validate(q, reply.toWire(), WIFI));
            reply.addRecord(type == Type.A ? new ARecord(NAME, DClass.IN, 60, address) :
                    new AAAARecord(NAME, DClass.IN, 60, address), Section.ANSWER);
            Message result = WifiMdns.validate(q, reply.toWire(), WIFI);
            assertEquals(1, result.getHeader().getCount(Section.ANSWER));
            assertEquals(10, result.getSection(Section.ANSWER).get(0).getTTL());
            reply.getHeader().setID(4456);
            assertNull(WifiMdns.validate(q, reply.toWire(), WIFI));
            reply.getHeader().setID(4455);
            reply.getHeader().setFlag(Flags.TC);
            assertNull(WifiMdns.validate(q, reply.toWire(), WIFI));
            assertNull(WifiMdns.validate(q, new byte[]{1,2}, WIFI));
        }
    }

    @Test public void negativeAndCoalescedAnswers() throws Exception {
        Message q = request(Type.AAAA);
        for (int type : new int[]{Type.A, Type.AAAA, Type.NSEC}) {
            Message reply = new Message(q.toWire());
            reply.getHeader().setFlag(Flags.QR);
            // RFC 6762: the next-domain field is irrelevant to mDNS.
            reply.addRecord(new NSECRecord(NAME, DClass.IN, 10, Name.fromString("next.local."),
                    new int[]{type}), Section.ANSWER);
            Message result = WifiMdns.validate(q, reply.toWire(), WIFI);
            if (type == Type.A) {
                assertNotNull(result);
                assertEquals(0, result.getHeader().getCount(Section.ANSWER));
            } else assertNull(result);
        }
        Message fixed = WifiMdns.fixedAnswer(request(Type.A).getQuestion(),
                InetAddresses.parseNumericAddress("192.168.1.5"), WIFI);
        for (String client : new String[]{"printer.local", "PRInter.local"}) {
            Message query = new Message(dns(client, false, Type.A));
            if (client.startsWith("p")) query.getHeader().unsetFlag(Flags.RD);
            Message result = new Message(WifiMdns.forClient(query, fixed));
            assertEquals(query.getHeader().getID(), result.getHeader().getID());
            assertEquals(query.getHeader().getFlag(Flags.RD), result.getHeader().getFlag(Flags.RD));
            assertEquals(client + ".", result.getQuestion().getName().toString());
        }
    }

    @Test public void configuredPrivateDomainAndCnameStayOnVpn() throws Exception {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.DNS.add(DNS);
        DestinationRules r = new DestinationRules("*.office.local", "", ip, false, false, true);
        try (SplitDns split = new SplitDns(InstrumentationRegistry.getInstrumentation().getTargetContext(),
                WifiMdns.parseHosts("printer.local=192.168.1.1"))) {
            String host = "host.office.local";
            assertEquals(DestinationRules.DELIVER, r.inspect(packet(host, false, Type.A), 20, false, 1, split));
            Message msg = new Message(dns(host, false, Type.A));
            msg.getHeader().setFlag(Flags.QR);
            msg.addRecord(new CNAMERecord(msg.getQuestion().getName(), DClass.IN, 60, NAME), Section.ANSWER);
            byte[] reply = Arrays.copyOf(packet(host, true, Type.A), 28 + msg.toWire().length);
            System.arraycopy(msg.toWire(), 0, reply, 28, msg.toWire().length);
            assertEquals(DestinationRules.DELIVER, r.inspect(reply, 20, true, 2, split));
            assertEquals(DestinationRules.DELIVER, r.inspect(packet("printer.local", false, Type.A), 20, false, 3, split));
            assertFalse(r.history.snapshot(4).contains("mDNS"));
        }
    }
}
