package net.openconnect_vpn.android.core;

import android.net.InetAddresses;
import android.net.IpPrefix;
import android.net.VpnService;

import org.infradead.libopenconnect.LibOpenConnect;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.IDN;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** VPN-thread state. Never persist DNS questions or learned addresses. Android 13+. */
public final class DestinationRules {
    public static final String ACTIVE = "destination_enabled";
    public static final String DOMAINS = "destination_domains", NETWORKS = "destination_networks";
    private final Set<Name> exact = new HashSet<>(), suffixes = new HashSet<>();
    private final Set<IpPrefix> networks = new HashSet<>();
    private final Set<InetAddress> resolvers = new HashSet<>();
    private final Map<String,Long> pending = new LinkedHashMap<>();
    private final Map<InetAddress,Long> learned = new HashMap<>();
    private final Map<Name,Long> targets = new LinkedHashMap<>();
    private final boolean ipv6;
    private final String domains, ranges;

    static final int STOP = 0, DELIVER = 1, DROP = 2;
    static final class CapacityExceeded extends RuntimeException {}

    static native void watchDns(LibOpenConnect client);

    private static IpPrefix prefix(String value) {
        String[] parts = value.split("/", -1);
        InetAddress addr = InetAddresses.parseNumericAddress(parts[0]);
        int bits = addr.getAddress().length * 8;
        if (parts.length > 2 || value.contains("%")) throw new IllegalArgumentException();
        int length = parts.length == 1 ? bits : Integer.parseInt(parts[1]);
        if (length <= 0 || length > bits) throw new IllegalArgumentException();
        IpPrefix result = new IpPrefix(addr, length);
        if (!result.getAddress().equals(addr)) throw new IllegalArgumentException();
        return result;
    }

    private void parse(String domains, String ranges) {
        for (String entry : domains.split("[,\\s]+")) {
            if (entry.isEmpty()) continue;
            boolean wildcard = entry.startsWith("*.");
            String host = IDN.toASCII(wildcard ? entry.substring(2) : entry, IDN.USE_STD3_ASCII_RULES);
            if (host.equals(".") || host.isEmpty() || InetAddresses.isNumericAddress(host))
                throw new IllegalArgumentException();
            try {
                (wildcard ? suffixes : exact).add(Name.fromString(host, Name.root));
            } catch (IOException e) { throw new IllegalArgumentException(e); }
        }
        for (String entry : ranges.split("[,\\s]+")) {
            if (!entry.isEmpty()) networks.add(prefix(entry));
        }
    }

    public static boolean valid(String domains, String ranges) {
        try {
            new DestinationRules(domains, ranges, true);
            return true;
        } catch (IllegalArgumentException e) { return false; }
    }

    private DestinationRules(String domains, String ranges, boolean ipv6) {
        this.domains = domains;
        this.ranges = ranges;
        this.ipv6 = ipv6;
        parse(domains, ranges);
    }

    DestinationRules(String domains, String ranges, LibOpenConnect.IPInfo ip) {
        this(domains, ranges, ip.addr6 != null || ip.netmask6 != null);
        if (ip.addr == null || ip.DNS.isEmpty()) throw new IllegalArgumentException();
        networks.add(prefix("10.0.0.0/8"));
        List<IpPrefix> local = Arrays.asList(prefix("172.16.0.0/12"), prefix("192.168.0.0/16"),
                prefix("fc00::/7"));
        for (String route : ip.splitIncludes) {
            String value = route.trim();
            if (value.contains("/") && value.substring(value.indexOf('/') + 1).contains("."))
                value = new CIDRIP(value).toString();
            if (value.endsWith("/0") || (!ipv6 && value.contains(":"))) continue;
            IpPrefix subnet = prefix(value);
            for (IpPrefix block : local) {
                if (block.contains(subnet.getAddress()) && block.getPrefixLength() <= subnet.getPrefixLength())
                    networks.add(subnet);
            }
        }
        for (String server : ip.DNS) {
            InetAddress dns = InetAddresses.parseNumericAddress(server.trim());
            if (ipv6 || dns.getAddress().length == 4) resolvers.add(dns);
        }
        if (resolvers.isEmpty()) throw new IllegalArgumentException();
        for (IpPrefix subnet : networks)
            if (!ipv6 && subnet.getRawAddress().length == 16) throw new IllegalArgumentException();
    }

    DestinationRules refreshed(LibOpenConnect.IPInfo ip, long now) {
        DestinationRules updated = new DestinationRules(domains, ranges, ip);
        for (Map.Entry<InetAddress,Long> entry : learned.entrySet()) {
            InetAddress addr = entry.getKey();
            if (entry.getValue() > now && (updated.ipv6 || addr.getAddress().length == 4)
                    && !updated.covers(addr))
                updated.learned.put(addr, entry.getValue());
        }
        return updated;
    }

    void apply(VpnService.Builder builder) {
        for (IpPrefix subnet : networks) builder.addRoute(subnet);
        for (InetAddress dns : resolvers) {
            builder.addDnsServer(dns);
            builder.addRoute(dns, dns.getAddress().length * 8);
        }
        for (InetAddress addr : learned.keySet()) builder.addRoute(addr, addr.getAddress().length * 8);
    }

    boolean covers(InetAddress address) {
        for (IpPrefix range : networks) if (range.contains(address)) return true;
        return resolvers.contains(address) || learned.containsKey(address);
    }

    private boolean matches(Name name) {
        if (exact.contains(name)) return true;
        for (Name base : suffixes)
            if (!name.equals(base) && name.subdomain(base)) return true;
        return false;
    }

    // Native code bounds-checks IP and UDP headers and skips fragmented packets.
    boolean observe(byte[] packet, int udp, boolean incoming, long now) {
        if (packet == null) {
            targets.values().removeIf(until -> until <= now);
            pending.values().removeIf(until -> until <= now);
            return learned.values().removeIf(until -> until <= now);
        }
        if (exact.isEmpty() && suffixes.isEmpty()) return false;
        try {
            boolean v4 = (packet[0] & 0xf0) == 0x40;
            int size = v4 ? 4 : 16;
            int source = v4 ? 12 : 8;
            int server = incoming ? source : source + size;
            int client = incoming ? source + size : source;
            InetAddress dns = InetAddress.getByAddress(Arrays.copyOfRange(packet, server, server + size));
            if (!resolvers.contains(dns)) return false;
            InetAddress local = InetAddress.getByAddress(Arrays.copyOfRange(packet, client, client + size));
            int port = udp + (incoming ? 2 : 0);
            Message msg = new Message(Arrays.copyOfRange(packet, udp + 8, packet.length));
            if (msg.getHeader().getFlag(Flags.QR) != incoming || msg.getHeader().getFlag(Flags.TC)
                    || msg.getRcode() != 0 || msg.getHeader().getCount(Section.QUESTION) != 1
                    || msg.getHeader().getOpcode() != 0) return false;
            Record q = msg.getQuestion();
            Long aliasExpiry = targets.get(q.getName());
            boolean direct = matches(q.getName());
            if (q.getDClass() != DClass.IN || (!direct && (aliasExpiry == null || aliasExpiry <= now)) ||
                    (q.getType() != Type.A && q.getType() != Type.AAAA)) return false;
            String key = dns.getHostAddress() + "/" + local.getHostAddress() + "/" + packet[port] + "/"
                    + packet[port + 1] + "/" + msg.getHeader().getID() + "/" + q.getType()
                    + "/" + q.getName().canonicalize();
            if (!incoming) {
                if (pending.size() >= 512) pending.remove(pending.keySet().iterator().next());
                pending.put(key, now + 30000);
                return false;
            }
            Long until = pending.remove(key);
            if (until == null || until <= now) return false;
            return learn(msg.getSection(Section.ANSWER), q, now, direct ? now + 86400000L : aliasExpiry);
        } catch (IOException | IllegalArgumentException ignored) {
            return false;
        }
    }

    private boolean learn(List<Record> answers, Record question, long now, long deadline) {
        Name owner = question.getName();

        Map<Name,CNAMERecord> aliases = new HashMap<>();
        for (Record r : answers)
            if (r instanceof CNAMERecord && r.getDClass() == DClass.IN)
                aliases.put(r.getName(), (CNAMERecord)r);
        for (int depth = 0; aliases.containsKey(owner); depth++) {
            if (depth == 16) return false;
            CNAMERecord alias = aliases.get(owner);
            owner = alias.getTarget();
            deadline = Math.min(deadline, now + 1000L * Math.max(1, alias.getTTL()));
        }
        // A CNAME-only response may be followed by a separate query for its target.
        if (!owner.equals(question.getName())) {
            if (targets.size() >= 512) targets.remove(targets.keySet().iterator().next());
            targets.put(owner, deadline);
        }
        Map<InetAddress,Long> additions = new HashMap<>();
        for (Record r : answers) {
            if (r.getDClass() != DClass.IN || !r.getName().equals(owner) ||
                    r.getType() != question.getType()) continue;
            InetAddress addr;
            if (r instanceof ARecord) addr = ((ARecord)r).getAddress();
            else if (r instanceof AAAARecord && ipv6) addr = ((AAAARecord)r).getAddress();
            else continue;
            if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isMulticastAddress()
                    || addr.isLinkLocalAddress()) continue;
            Long old = learned.get(addr);
            if (old == null && covers(addr)) continue;
            long expires = Math.min(deadline, now + 1000L * Math.max(1, r.getTTL()));
            if (old == null) additions.put(addr, expires);
            else learned.put(addr, Math.max(old, expires));
        }
        // Keep expired entries visible to the next timer sweep if this reply is dropped.
        int active = 0;
        for (long expiry : learned.values()) if (expiry > now) active++;
        if (active + additions.size() > 512) throw new CapacityExceeded();
        boolean expired = learned.values().removeIf(expiry -> expiry <= now);
        learned.putAll(additions);
        return expired || !additions.isEmpty();
    }
}
