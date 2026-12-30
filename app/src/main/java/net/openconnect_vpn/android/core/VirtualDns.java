package net.openconnect_vpn.android.core;

import android.net.InetAddresses;
import android.net.VpnService;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/** VPN-thread DNS address translation. No sockets, scheduler or second DNS cache. */
final class VirtualDns {
    // One endpoint per upstream keeps Android's resolver selection and failover.
    private final Map<InetAddress, InetAddress> endpoints = new LinkedHashMap<>();
    private final Map<String, TcpFlow> streams = new HashMap<>();
    private final InetAddress local4, local6;
    private InetAddress primaryV4;

    static VirtualDns configure(Set<InetAddress> resolvers, InetAddress local4, InetAddress local6,
            Predicate<InetAddress> occupied, VirtualDns previous) {
        boolean sameServers = previous != null &&
                Arrays.equals(resolvers.toArray(), previous.endpoints.values().toArray());
        // Preserve active TCP connections on MTU and routing-only changes.
        if (sameServers && local4.equals(previous.local4) && Objects.equals(local6, previous.local6)
                && previous.endpoints.keySet().stream().noneMatch(occupied)) return previous;
        // Give Android a changed DNS list when the real resolvers change.
        return new VirtualDns(resolvers, local4, local6, occupied, sameServers ? null : previous);
    }

    private VirtualDns(Set<InetAddress> resolvers, InetAddress local4, InetAddress local6,
            Predicate<InetAddress> occupied, VirtualDns previous) {
        this.local4 = local4;
        this.local6 = local6;
        for (InetAddress resolver : resolvers) {
            boolean v4 = resolver.getAddress().length == 4;
            if (v4 && primaryV4 == null) primaryV4 = resolver;
            endpoints.put(allocate(v4, occupied, previous), resolver);
        }
    }

    private InetAddress allocate(boolean v4, Predicate<InetAddress> occupied, VirtualDns previous) {
        // The VPN may already cover all ULAs. Keep a benchmarking prefix
        // available as a second choice for IPv6 in that case.
        InetAddress spare = null;
        for (int i = 0; i < 32; i++) {
            String address = v4 ? "198." + (18 + i / 16) + ".0." + (2 + i % 16)
                    : (i < 16 ? "fd34:4f43:444e:5300::" : "2001:2::") + Integer.toHexString(2 + i % 16);
            InetAddress candidate = InetAddresses.parseNumericAddress(address);
            if (candidate.equals(local4) || candidate.equals(local6) ||
                    endpoints.containsKey(candidate) || occupied.test(candidate)) continue;
            if (previous == null || !previous.contains(candidate)) return candidate;
            if (spare == null) spare = candidate;
        }
        if (spare != null) return spare;
        throw new IllegalArgumentException("No free virtual DNS address");
    }

    void apply(VpnService.Builder builder) {
        for (InetAddress endpoint : endpoints.keySet()) {
            builder.addRoute(endpoint, endpoint.getAddress().length * 8);
            builder.addDnsServer(endpoint);
        }
    }

    boolean contains(InetAddress address) { return endpoints.containsKey(address); }
    InetAddress upstream(InetAddress address) { return endpoints.getOrDefault(address, address); }
    InetAddress primaryV4() { return primaryV4; }

    // Preserve DNS-over-TCP retry after a truncated VPN answer. This forwards
    // the stream to VPN DNS, without trying to parse DNS across TCP segments.
    private static final class TcpFlow {
        final InetAddress endpoint;
        long until;
        boolean established, closing;
        TcpFlow(InetAddress endpoint) { this.endpoint = endpoint; }
    }

    private boolean reserveStream(long now) {
        if (streams.size() < 128) return true;
        streams.values().removeIf(entry -> entry.until <= now);
        if (streams.size() < 128) return true;
        // Keep FIN mappings briefly for retransmissions, but let new DNS
        // retries reclaim them before refusing a connection.
        TcpFlow oldest = null;
        for (TcpFlow entry : streams.values())
            if (entry.closing && (oldest == null || entry.until < oldest.until)) oldest = entry;
        return oldest != null && streams.values().remove(oldest);
    }

    int tcp(byte[] packet, int tcp, boolean incoming, long now, InetAddress local,
            InetAddress endpoint, InetAddress upstream) {
        int port = tcp + (incoming ? 2 : 0);
        String key = upstream.getHostAddress() + "/" + local.getHostAddress() + "/"
                + packet[port] + "/" + packet[port + 1];
        int flags = packet[tcp + 13] & 255;
        TcpFlow flow = streams.get(key);
        if (flow != null && flow.until <= now) {
            streams.remove(key);
            flow = null;
        }
        if (flow == null) {
            if (incoming || (flags & 0x12) != 0x02)
                return endpoint.equals(upstream) ? DestinationRules.DELIVER : DestinationRules.DROP;
            if (!reserveStream(now)) return DestinationRules.DROP;
            flow = new TcpFlow(endpoint);
            streams.put(key, flow);
        } else if (!incoming && !flow.endpoint.equals(endpoint)) {
            return DestinationRules.DROP;
        }
        if ((flags & 4) != 0) streams.remove(key); // RST
        if (incoming && (flags & 0x12) == 0x12) flow.established = true; // SYN-ACK
        if ((flags & 1) != 0) flow.closing = true; // FIN
        flow.until = now + (flow.established && !flow.closing ? 300000 : 30000);
        if (!flow.endpoint.equals(upstream))
            translate(packet, tcp, incoming, true, incoming ? flow.endpoint : upstream);
        return DestinationRules.DELIVER;
    }

    // Incrementally adjust the IP and pseudo-header checksums. Preserve an
    // absent IPv4 UDP checksum and never turn corrupt payloads into valid ones.
    static void translate(byte[] packet, int transport, boolean incoming, boolean tcp, InetAddress peer) {
        boolean v4 = (packet[0] & 0xf0) == 0x40;
        int offset = v4 ? (incoming ? 12 : 16) : (incoming ? 8 : 24);
        byte[] next = peer.getAddress();
        if (next.length != (v4 ? 4 : 16)) throw new IllegalArgumentException();
        int delta = 0;
        for (int i = 0; i < next.length; i += 2)
            delta += (word(packet, offset + i) ^ 65535) + word(next, i);
        if (v4) adjust(packet, 10, delta, false);
        int checksum = transport + (tcp ? 16 : 6);
        if (tcp || !v4 || word(packet, checksum) != 0) adjust(packet, checksum, delta, !tcp);
        System.arraycopy(next, 0, packet, offset, next.length);
    }

    private static int word(byte[] data, int at) {
        return ((data[at] & 255) << 8) | (data[at + 1] & 255);
    }

    private static void adjust(byte[] data, int at, int delta, boolean udp) {
        int sum = (word(data, at) ^ 65535) + delta;
        while ((sum >>> 16) != 0) sum = (sum & 65535) + (sum >>> 16);
        int value = sum ^ 65535;
        if (udp && value == 0) value = 65535;
        data[at] = (byte)(value >>> 8);
        data[at + 1] = (byte)value;
    }
}
