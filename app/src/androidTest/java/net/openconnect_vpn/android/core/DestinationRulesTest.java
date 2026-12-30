package net.openconnect_vpn.android.core;

import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;
import org.xbill.DNS.*;
import org.xbill.DNS.Record;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import static org.junit.Assert.*;

public class DestinationRulesTest {
    static final String DNS = "192.0.2.53", CLIENT = "192.0.2.5", HOST = "203.0.113.25";
    static DestinationRules rules() {
        return rules(false);
    }

    static DestinationRules rules(boolean blockFallback) {
        return rules(blockFallback, false);
    }

    static DestinationRules rules(boolean blockFallback, boolean virtualDns) {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.DNS.add(DNS);
        ip.addr = CLIENT;
        ip.addr6 = "2001:db8::5";
        ip.splitIncludes.add("0.0.0.0/0");
        ip.splitIncludes.add("172.22.0.0/16");
        ip.splitIncludes.add("192.168.20.0/255.255.255.0");
        ip.splitIncludes.add("203.0.113.0/24");
        return new DestinationRules("*.example.org, exact.example.net", "198.51.100.2, 2001:db8:1::/48", ip,
                false, blockFallback, virtualDns);
    }

    @Test public void networksAndValidation() throws Exception {
        DestinationRules rules = rules();
        for (String addr : new String[]{DNS, "10.10.0.1", "172.22.8.3", "192.168.20.5", "198.51.100.2", "2001:db8:1::1"})
            assertTrue(addr, rules.covers(InetAddress.getByName(addr)));
        for (String addr : new String[]{HOST, "172.23.1.1", "192.168.21.3", "198.51.100.3"})
            assertFalse(addr, rules.covers(InetAddress.getByName(addr)));
        assertFalse(DestinationRules.valid("https://example.org", ""));
        assertFalse(DestinationRules.valid("foo.*.example.org", ""));
        assertFalse(DestinationRules.valid("", "0.0.0.0/0"));
        assertFalse(DestinationRules.valid("", "192.0.2.3/24"));
        assertTrue(DestinationRules.valid("*.example.org, example.org", "10.0.0.0/8"));
    }

    static byte[] dns(String host, boolean response, int type) throws Exception {
        Message msg = new Message(1234);
        msg.getHeader().setFlag(Flags.RD);
        Name query = Name.fromString(host + ".");
        msg.addRecord(Record.newRecord(query, type, DClass.IN), Section.QUESTION);
        if (response) {
            msg.getHeader().setFlag(Flags.QR);
            Name alias = Name.fromString("other.invalid.");
            msg.addRecord(new CNAMERecord(query, DClass.IN, 30, alias), Section.ANSWER);
            msg.addRecord(type == Type.A ? new ARecord(alias, DClass.IN, 60, InetAddress.getByName(HOST)) :
                    new AAAARecord(alias, DClass.IN, 60, InetAddress.getByName("2001:db8::10")), Section.ANSWER);
            msg.addRecord(new ARecord(Name.fromString("unrelated.invalid."), DClass.IN, 99,
                    InetAddress.getByName("203.0.113.33")), Section.ANSWER);
        }
        return msg.toWire();
    }

    static byte[] packet(String host, boolean response, int type) throws Exception {
        byte[] body = dns(host, response, type);
        return envelope(body, response);
    }

    private static byte[] envelope(byte[] body, boolean response) throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(body.length + 28);
        buf.put((byte)0x45).put((byte)0).putShort((short)buf.capacity());
        buf.position(9);
        buf.put((byte)17).position(12);
        buf.put(InetAddress.getByName(response ? DNS : CLIENT).getAddress());
        buf.put(InetAddress.getByName(response ? CLIENT : DNS).getAddress());
        buf.putShort((short)(response ? 53 : 4321)).putShort((short)(response ? 4321 : 53));
        buf.putShort((short)(body.length+8)).putShort((short)0);
        buf.put(body);
        return buf.array();
    }

    @Test public void wildcardAndExact() throws Exception {
        for (String name : new String[]{"a.b.Example.org", "exact.example.net", "example.org",
                "wrongexample.org", "a.exact.example.net", "example.org.invalid"}) {
            DestinationRules rules = rules();
            boolean match = name.equals("a.b.Example.org") || name.equals("exact.example.net");
            byte[] response = packet(name, true, Type.A);
            assertFalse(rules.observe(response, 20, true, 1));
            assertFalse(rules.observe(packet(name, false, Type.A), 20, false, 2));
            byte[] wrong = response.clone();
            wrong[15]++;
            assertFalse(rules.observe(wrong, 20, true, 3));
            assertEquals(name, match, rules.observe(response, 20, true, 4));
            assertEquals(match, rules.covers(InetAddress.getByName(HOST)));
            assertFalse(rules.covers(InetAddress.getByName("203.0.113.33")));
            assertFalse(rules.observe(null, 0, false, 30003));
            assertEquals(match, rules.observe(null, 0, false, 30004));
            assertFalse(rules.covers(InetAddress.getByName(HOST)));
        }
    }

    @Test public void ipv6AndRefresh() throws Exception {
        DestinationRules rules = rules();
        String host = "vpn.example.org";
        for (int i = 0; i < 2; i++) {
            rules.observe(packet(host, false, Type.AAAA), 20, false, 10000*i);
            assertEquals(i == 0, rules.observe(packet(host, true, Type.AAAA), 20, true, 10000*i+1));
        }
        assertFalse(rules.observe(null, 0, false, 35000));
        assertTrue(rules.covers(InetAddress.getByName("2001:db8::10")));
        assertTrue(rules.observe(null, 0, false, 40001));
    }

    @Test public void refreshedGateway() throws Exception {
        DestinationRules rules = rules();
        rules.observe(packet("ok.example.org", false, Type.A), 20, false, 1);
        assertTrue(rules.observe(packet("ok.example.org", true, Type.A), 20, true, 2));
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.addr6 = "2001:db8::5";
        ip.DNS.add("192.0.2.99");
        ip.splitIncludes.add("172.27.0.0/16");
        DestinationRules updated = rules.refreshed(ip, 4);
        assertFalse(updated.covers(InetAddress.getByName(DNS)));
        assertFalse(updated.covers(InetAddress.getByName("172.22.8.3")));
        assertTrue(updated.covers(InetAddress.getByName("172.27.8.3")));
        assertTrue(updated.covers(InetAddress.getByName("192.0.2.99")));
        assertTrue(updated.covers(InetAddress.getByName(HOST)));
        assertFalse(rules.refreshed(ip, 30003).covers(InetAddress.getByName(HOST)));
    }

    @Test public void capacityRecoversAfterExpiry() throws Exception {
        DestinationRules rules = rules();
        Name name = Name.fromString("limits.example.org.");
        byte[] query = packet("limits.example.org", false, Type.A);
        for (int i = 0; i <= 513; i++) {
            long now = i == 513 ? 40000 : i;
            rules.observe(query, 20, false, now);
            Message response = new Message(1234);
            response.getHeader().setFlag(Flags.QR);
            response.addRecord(Record.newRecord(name, Type.A, DClass.IN), Section.QUESTION);
            InetAddress addr = InetAddress.getByAddress(new byte[]{(byte)198, 18, (byte)(i / 256), (byte)i});
            response.addRecord(new ARecord(name, DClass.IN, 30, addr), Section.ANSWER);
            try {
                assertTrue(rules.observe(envelope(response.toWire(), true), 20, true, now));
                assertNotEquals(512, i);
                assertTrue(rules.covers(addr));
            } catch (DestinationRules.CapacityExceeded full) {
                assertEquals(512, i);
                assertFalse(rules.covers(addr));
                assertTrue(rules.covers(InetAddress.getByName("198.18.0.1")));
                // Only the first entry has expired. Two new answers still exceed the cap.
                rules.observe(query, 20, false, 30000);
                response.addRecord(new ARecord(name, DClass.IN, 30,
                        InetAddress.getByName("198.18.2.1")), Section.ANSWER);
                try {
                    rules.observe(envelope(response.toWire(), true), 20, true, 30000);
                    fail("Expected a two-address overflow");
                } catch (DestinationRules.CapacityExceeded expected) {
                    assertTrue(rules.observe(null, 0, false, 30000));
                    assertFalse(rules.covers(InetAddress.getByName("198.18.0.0")));
                    assertTrue(rules.covers(InetAddress.getByName("198.18.0.1")));
                }
            }
        }
    }

    @Test public void gatewayExclusions() throws Exception {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.DNS.add(DNS);
        ip.addr = CLIENT;
        ip.splitIncludes.add("172.22.0.0/16");
        ip.CSTPOptions.put(DestinationRules.POLICY,
                "*.skip.example.org\nexact.example.org:*\nport.example.org:443\n*\n");
        String host = "a.b.skip.example.org";
        DestinationRules rules = new DestinationRules("*.example.org", "198.51.100.2", ip, true);
        assertEquals(2, rules.skippedExclusions);
        for (String addr : new String[]{DNS, "10.1.2.3", "172.22.2.1", "198.51.100.2"})
            assertTrue(rules.covers(InetAddress.getByName(addr)));
        for (String name : new String[]{host, "Exact.example.org", "port.example.org", host}) {
            rules.observe(packet(name, false, Type.A), 20, false, 1);
            assertEquals(name.startsWith("port"), rules.observe(packet(name, true, Type.A), 20, true, 2));
        }
        assertTrue(rules.covers(InetAddress.getByName(HOST)));
        DestinationRules off = new DestinationRules("*.example.org", "", ip);
        off.observe(packet(host, false, Type.A), 20, false, 1);
        assertTrue(off.observe(packet(host, true, Type.A), 20, true, 2));
        LibOpenConnect.IPInfo changed = new LibOpenConnect.IPInfo();
        changed.addr = CLIENT;
        changed.DNS.add(DNS);
        changed.CSTPOptions.put(DestinationRules.POLICY, "other.invalid");
        assertTrue(rules.policyChanged(ip, changed));
        assertFalse(off.policyChanged(ip, changed));
        rules = rules.refreshed(changed, 3);
        assertTrue(rules.covers(InetAddress.getByName(HOST)));
        rules.observe(packet(host, false, Type.A), 20, false, 4);
        assertFalse(rules.observe(packet(host, true, Type.A), 20, true, 5));
    }

    @Test public void redactOldLogs() {
        for (String msg : new String[]{"Unknown GlobalProtect config tag <user>", "ESP encryption type",
                "ESP authentication type", "Challenge form abc", "GlobalProtect login returned user"})
            assertTrue(VPNLog.sensitive(msg));
        assertFalse(VPNLog.sensitive("ESP detected dead peer"));
    }

    @Test public void aliasPrivacyAndSearchSuffixes() throws Exception {
        DestinationRules rules = rules();
        assertTrue(rules.allowsSearchSuffix("example.org"));
        assertTrue(rules.allowsSearchSuffix("team.example.org"));
        assertFalse(rules.allowsSearchSuffix("exact.example.net"));
        assertFalse(rules.allowsSearchSuffix("private.example.net"));
        Name first = Name.fromString("internal.invalid.");
        Name last = Name.fromString("other.invalid.");
        for (int ttl : new int[]{300, 1}) {
            String host = "a" + ttl + ".example.org";
            Message reply = new Message(dns(host, false, Type.A));
            reply.getHeader().setFlag(Flags.QR);
            reply.addRecord(new CNAMERecord(reply.getQuestion().getName(), DClass.IN, ttl, first), Section.ANSWER);
            reply.addRecord(new CNAMERecord(first, DClass.IN, ttl, last), Section.ANSWER);
            rules.observe(packet(host, false, Type.A), 20, false, 1);
            rules.observe(envelope(reply.toWire(), true), 20, true, 2);
        }
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.addr6 = "2001:db8::5";
        ip.DNS.add(DNS);
        rules = rules.refreshed(ip, 2000);
        assertTrue(rules.usesVpnDns(first, 3000));
        assertTrue(rules.usesVpnDns(last, 3000));
        assertFalse(rules.usesVpnDns(first, 300002));
    }

    @Test public void rejectStaleOrUntrackedAnswers() throws Exception {
        DestinationRules rules = rules();
        byte[] answer = packet("a0.example.org", true, Type.A);
        assertEquals(DestinationRules.DROP, rules.inspect(answer, 20, true, 1, null));
        for (int i = 0; i <= 512; i++)
            assertEquals(i == 512 ? DestinationRules.DROP : DestinationRules.DELIVER,
                    rules.inspect(packet("a" + i + ".example.org", false, Type.A), 20, false, 2, null));
        assertEquals(DestinationRules.REBUILD, rules.inspect(answer, 20, true, 3, null));
        assertEquals(DestinationRules.DROP, rules.inspect(answer, 20, true, 4, null));
        assertEquals(DestinationRules.DROP, rules.inspect(packet("a1.example.org", true, Type.A), 20, true, 30002, null));
    }

    @Test public void aliasExpiresDuringLookup() throws Exception {
        for (int at : new int[]{999, 1001, 32000}) {
            DestinationRules rules = rules();
            Message cname = new Message(dns("team.example.org", false, Type.A));
            cname.getHeader().setFlag(Flags.QR);
            Name alias = Name.fromString("internal.invalid.");
            cname.addRecord(new CNAMERecord(cname.getQuestion().getName(), DClass.IN, 1, alias), Section.ANSWER);
            rules.observe(packet("team.example.org", false, Type.A), 20, false, 0);
            rules.observe(envelope(cname.toWire(), true), 20, true, 0);
            assertEquals(DestinationRules.DELIVER, rules.inspect(
                    packet("internal.invalid", false, Type.A), 20, false, 998, null));
            rules.observe(null, 0, false, at);
            byte[] answer = packet("internal.invalid", true, Type.A);
            assertEquals(at < 1000 ? DestinationRules.REBUILD : DestinationRules.DROP,
                    rules.inspect(answer, 20, true, at, null));
            assertEquals(at < 1000, rules.covers(InetAddress.getByName(HOST)));
            assertEquals(DestinationRules.DROP, rules.inspect(answer, 20, true, at, null));
        }
        DestinationRules rules = rules();
        assertEquals(DestinationRules.DELIVER, rules.inspect(packet("ordinary.test", false, Type.A), 20, false, 1, null));
        assertEquals(DestinationRules.DELIVER, rules.inspect(packet("ordinary.test", true, Type.A), 20, true, 2, null));
        assertFalse(rules.covers(InetAddress.getByName(HOST)));
    }

    @Test public void dnsActivityObservesResponsesWithoutNames() throws Exception {
        DestinationRules rules = rules();
        String name = "private.example.org";
        for (int code : new int[]{Rcode.NXDOMAIN, Rcode.SERVFAIL, Rcode.NOERROR}) {
            Message reply = new Message(dns(name, false, Type.A));
            reply.getHeader().setFlag(Flags.QR);
            reply.getHeader().setRcode(code);
            assertEquals(DestinationRules.DELIVER, rules.inspect(packet(name, false, Type.A), 20, false, 1, null));
            assertEquals(DestinationRules.DELIVER, rules.inspect(envelope(reply.toWire(), true), 20, true, 44, null));
        }
        String text = rules.history.snapshot(1001);
        assertTrue(text.contains("VPN 1 · A · NXDOMAIN · 43ms"));
        assertTrue(text.contains("SERVFAIL"));
        assertTrue(text.contains("NOERROR (0 answers)"));
        assertFalse(text.contains(name));
        assertFalse(text.contains(DNS));
        assertFalse(text.contains(CLIENT));
    }

    @Test public void dnsActivityRejectsOldCallbacks() {
        DnsHistory history = new DnsHistory();
        long old = history.begin(0, 1, Type.A);
        for (int i = 0; i < DnsHistory.LIMIT; i++) history.begin(1, 0, Type.AAAA);
        history.finish(old, 2, Rcode.NXDOMAIN);
        String snapshot = history.snapshot(3);
        assertEquals(DnsHistory.LIMIT, snapshot.split("\n").length);
        assertFalse(snapshot.contains("NXDOMAIN"));
        assertTrue(snapshot.contains("Phone · AAAA · NO REPLY OBSERVED"));
        long last = history.begin(4, 2, Type.A);
        history.clear();
        history.finish(last, 5, Rcode.SERVFAIL);
        assertEquals("", history.snapshot(6));
    }

    @Test public void resolverOrderDefinesHistory() {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.DNS.add(DNS);
        ip.DNS.add("192.0.2.54");
        DestinationRules rules = new DestinationRules("*.example.org", "", ip);
        assertSame(rules.history, rules.refreshed(ip, 1).history);
        java.util.Collections.reverse(ip.DNS);
        assertNotSame(rules.history, rules.refreshed(ip, 2).history);
    }

    @Test public void fallbackCannotRaceVpnAnswer() throws Exception {
        String name = "private.example.org";
        byte[] query = packet(name, false, Type.A);
        byte[] fallback = query.clone();
        InetAddress publicDns = InetAddress.getByName("8.8.8.8");
        System.arraycopy(publicDns.getAddress(), 0, fallback, 16, 4);
        DestinationRules off = rules();
        assertFalse(off.covers(publicDns));
        assertEquals(DestinationRules.DELIVER, off.inspect(fallback, 20, false, 0, null));

        DestinationRules on = rules(true);
        assertTrue(on.covers(publicDns));
        assertEquals(DestinationRules.DELIVER, on.inspect(query, 20, false, 0, null));
        assertEquals(DestinationRules.DROP, on.inspect(fallback, 20, false, 1000, null));
        assertEquals(DestinationRules.REBUILD, on.inspect(packet(name, true, Type.A), 20, true, 1400, null));
        assertTrue(on.covers(InetAddress.getByName(HOST)));
        assertTrue(on.history.snapshot(1500).contains("DROPPED × 1"));
        on.history.clear();
        assertEquals("", on.history.snapshot(1500));
        fallback[19] = 9;
        assertEquals(DestinationRules.DELIVER, on.inspect(fallback, 20, false, 1600, null));
    }

    @Test public void configuredResolverTakesPrecedenceAcrossRefresh() throws Exception {
        LibOpenConnect.IPInfo ip = new LibOpenConnect.IPInfo();
        ip.addr = CLIENT;
        ip.DNS.add(DNS);
        byte[] query = packet("a.example.org", false, Type.AAAA);
        System.arraycopy(InetAddress.getByName("8.8.8.8").getAddress(), 0, query, 16, 4);
        DestinationRules rules = new DestinationRules("", "", ip, false, true);
        assertTrue(rules.needsDns(false));
        assertEquals(DestinationRules.DROP, rules.inspect(query, 20, false, 1, null));
        ip.DNS.add("8.8.8.8");
        rules = rules.refreshed(ip, 2);
        assertTrue(rules.needsDns(false));
        assertEquals(DestinationRules.DELIVER, rules.inspect(query, 20, false, 3, null));
        ip.DNS.remove("8.8.8.8");
        rules = rules.refreshed(ip, 4);
        assertEquals(DestinationRules.DROP, rules.inspect(query, 20, false, 5, null));
    }
}
