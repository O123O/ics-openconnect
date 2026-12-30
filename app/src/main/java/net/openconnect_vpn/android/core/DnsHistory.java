package net.openconnect_vpn.android.core;

import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Section;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Type;

/** Per-connection snapshot of observed UDP DNS traffic. No names, addresses or packet data. */
final class DnsHistory {
    static final int LIMIT = 128;
    static final int MDNS = -1;
    private static final int WAITING = -1;
    static final int EMPTY = -2, TRUNCATED = -3, DROPPED = -4, LOCAL_FAILURE = -5;
    private final long[] start = new long[LIMIT], duration = new long[LIMIT];
    private final int[] server = new int[LIMIT], type = new int[LIMIT], result = new int[LIMIT];
    private long next, blocked, redirected;
    private int count;

    synchronized long begin(long now, int resolver, int queryType) {
        long id = next++;
        int slot = (int)(id % LIMIT);
        start[slot] = now;
        server[slot] = resolver;
        type[slot] = queryType;
        result[slot] = WAITING;
        if (count < LIMIT) count++;
        return id;
    }

    synchronized void finish(long id, long now, int outcome) {
        // A delayed callback must not overwrite another lookup or undo Clear log.
        if (id < next - count || id >= next) return;
        int slot = (int)(id % LIMIT);
        result[slot] = outcome;
        duration[slot] = now - start[slot];
    }

    synchronized void redirectedFallback() { redirected++; }
    synchronized void blockedFallback() { blocked++; }

    synchronized void clear() {
        count = 0;
        blocked = redirected = 0;
    }

    static int outcome(Message message) {
        if (message.getHeader().getFlag(Flags.TC)) return TRUNCATED;
        int code = message.getRcode();
        return code == 0 && message.getHeader().getCount(Section.ANSWER) == 0 ? EMPTY : code;
    }

    private static String describe(int code) {
        switch (code) {
            case WAITING: return "NO REPLY OBSERVED";
            case EMPTY: return "NOERROR (0 answers)";
            case TRUNCATED: return "TC";
            case DROPPED: return "DROPPED";
            case LOCAL_FAILURE: return "LOCAL SERVFAIL";
            default: return Rcode.string(code);
        }
    }

    synchronized String snapshot(long now) {
        StringBuilder out = new StringBuilder();
        if (blocked > 0) out.append("8.8.8.8 · DNS · DROPPED × ").append(blocked).append('\n');
        if (redirected > 0) out.append("8.8.8.8 · DNS · REDIRECTED × ").append(redirected).append('\n');
        for (long id = next; id > next - count; id--) {
            int i = (int)((id - 1) % LIMIT);
            out.append(Math.max(0, now - start[i]) / 1000).append("s · ");
            if (server[i] == MDNS) out.append("Wi-Fi mDNS");
            else if (server[i] == 0) out.append("Phone");
            else out.append("VPN ").append(server[i]);
            out.append(" · ").append(Type.string(type[i])).append(" · ").append(describe(result[i]));
            if (result[i] != WAITING) out.append(" · ").append(duration[i]).append("ms");
            out.append('\n');
        }
        return out.toString();
    }
}
