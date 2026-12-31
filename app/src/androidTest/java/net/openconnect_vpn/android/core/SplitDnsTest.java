package net.openconnect_vpn.android.core;

import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import androidx.test.platform.app.InstrumentationRegistry;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.Arrays;
import org.junit.Test;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Type;
import static org.junit.Assert.*;
import static net.openconnect_vpn.android.core.DestinationRulesTest.dns;

public class SplitDnsTest {
    private static byte[] request(boolean v6, Message question) throws Exception {
        byte[] wire = question.toWire();
        int ip = v6 ? 40 : 20;
        ByteBuffer packet = ByteBuffer.allocate(ip + 8 + wire.length);
        packet.put((byte)(v6 ? 0x60 : 0x45)).position(v6 ? 8 : 12);
        packet.put(InetAddress.getByName(v6 ? "2001:db8::2" : "192.0.2.2").getAddress());
        packet.put(InetAddress.getByName(v6 ? "2001:db8::53" : "192.0.2.53").getAddress());
        packet.putShort((short)4321).putShort((short)53).putShort((short)(8 + wire.length));
        packet.putShort((short)0).put(wire);
        return packet.array();
    }

    private static void verifySum(byte[] data, int start, int end, int seed) {
        int sum = seed;
        for (int i = start; i < end; i++) {
            sum += (data[i] & 255) << ((i & 1) == 0 ? 8 : 0);
            sum = (sum & 65535) + (sum >> 16);
        }
        assertEquals(65535, sum);
    }

    @Test public void discardOnlyRepliesFromAnOldClientAddress() throws Exception {
        Message question = new Message(dns("printer.local", false, Type.A));
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        try (ParcelFileDescriptor reader = pipe[0]; ParcelFileDescriptor writer = pipe[1];
             SplitDns split = new SplitDns(InstrumentationRegistry.getInstrumentation().getTargetContext(),
                     WifiMdns.parseHosts("printer.local=10.0.2.51"))) {
            split.attach(writer, 1400);
            for (boolean changed : new boolean[]{true, false}) {
                DnsHistory history = new DnsHistory();
                long now = SystemClock.elapsedRealtime();
                synchronized (split) {
                    // Hold delivery until after the descriptor swap. Reuse the
                    // same fd to exercise the address check independently.
                    assertTrue(split.resolve(request(false, question), 20, question,
                            question.toWire(), history, now));
                    if (changed) split.addressChanged();
                    split.attach(writer, 1400);
                }
                String events;
                while ((events = history.snapshot(SystemClock.elapsedRealtime())).contains("NO REPLY OBSERVED")
                        && SystemClock.elapsedRealtime() - now < 2000) Thread.sleep(10);
                assertFalse(events, events.contains("NO REPLY OBSERVED"));
                assertEquals(events, changed, events.contains("DROPPED"));
            }
        }
    }

    @Test public void replyHeadersAndChecksums() throws Exception {
        for (boolean v6 : new boolean[]{false, true}) {
            int type = v6 ? Type.AAAA : Type.A;
            int ip = v6 ? 40 : 20;
            Message question = new Message(dns("outside.test", false, type));
            byte[] packet = request(v6, question);
            byte[] answer = dns("outside.test", true, type);
            answer[0] = 0;
            byte[] result = SplitDns.response(packet, ip, question, answer, 1400);
            ByteBuffer buf = ByteBuffer.wrap(result);
            assertEquals(53, buf.getShort(ip));
            assertEquals(4321, buf.getShort(ip + 2));
            assertEquals(answer.length + 8, buf.getShort(ip + 4));
            assertEquals(1234, buf.getShort(ip + 8));
            assertEquals(0, new Message(Arrays.copyOfRange(result, ip + 8, result.length)).getRcode());
            int size = v6 ? 16 : 4;
            assertArrayEquals(Arrays.copyOfRange(packet, ip - size, ip),
                    Arrays.copyOfRange(result, ip - 2 * size, ip - size));
            if (!v6) verifySum(result, 0, 20, 0);
            verifySum(result, ip - 2 * size, result.length, 17 + result.length - ip);
        }
    }

    @Test public void failedMismatchedOrOversizeReply() throws Exception {
        Message q = new Message(dns("outside.test", false, Type.A));
        byte[] request = request(false, q);
        Message truncated = new Message(dns("outside.test", true, Type.A));
        truncated.getHeader().setFlag(Flags.TC);
        for (byte[] answer : new byte[][]{null, new byte[2], new byte[1500], truncated.toWire(),
                dns("wrong.test", true, Type.A)}) {
            byte[] result = SplitDns.response(request, 20, q, answer, 1400);
            Message msg = new Message(Arrays.copyOfRange(result, 28, result.length));
            assertEquals(Rcode.SERVFAIL, msg.getRcode());
            assertEquals(q.getQuestion(), msg.getQuestion());
            assertEquals(q.getHeader().getID(), msg.getHeader().getID());
        }
    }
}
