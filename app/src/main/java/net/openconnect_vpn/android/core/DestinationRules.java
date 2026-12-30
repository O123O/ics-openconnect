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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** VPN-thread state. Never persist DNS questions or learned addresses. Android 13+. */
public final class DestinationRules {
    public static final String SPLIT_DNS = "destination_split_dns";
    public static final String BLOCK_FALLBACK = "destination_block_fallback";
    public static final String EXCLUSIONS = "destination_gateway_exclusions";
    static final String POLICY = "gp-exclude-domains";
    private final Set<Name> excluded = new HashSet<>(), excludedSuffixes = new HashSet<>();
    private boolean respectGateway, blockFallback;
    private InetAddress blockedResolver;
    int skippedExclusions;
    public static final String ACTIVE = "destination_enabled";
    public static final String DOMAINS = "destination_domains", NETWORKS = "destination_networks";
    private final Set<Name> exact = new HashSet<>(), suffixes = new HashSet<>();
    private final Set<IpPrefix> networks = new HashSet<>();
    private final Set<InetAddress> resolvers = new LinkedHashSet<>();
    DnsHistory history = new DnsHistory();

    private int resolverNumber(InetAddress dns) {
        int index = 0;
        for (InetAddress server : resolvers) {
            index++;
            if (server.equals(dns)) return index;
        }
        throw new IllegalArgumentException();
    }

    private static final class Query {
        final long until;
        final Alias alias;
        final long event;
        Query(long now, Alias alias, long event) {
            this.event = event;
            this.until = now + 30000;
            this.alias = alias;
        }
    }
    private final Map<String,Query> pending = new LinkedHashMap<>();
    private final Map<InetAddress,Long> learned = new HashMap<>();
    private static final class Alias {
        final long expiry;
        final long routeExpiry;
        Alias(long expiry, long routeExpiry) {
            this.expiry = expiry;
            this.routeExpiry = routeExpiry;
        }
    }
    private final Map<Name,Alias> targets = new LinkedHashMap<>();
    private final boolean ipv6;
    private final String domains, ranges;

    static final int STOP = 0, DELIVER = 1, DROP = 2, REBUILD = 3;
    static final class CapacityExceeded extends RuntimeException {}

    static native void watchDns(LibOpenConnect client);
    static native void scheduleExpiry(LibOpenConnect client, long elapsedMs);

    boolean needsDns(boolean split) {
        // DNS servers can change on reconnect after the native hook is registered.
        return blockFallback || split || hasDomainRules();
    }

    private boolean hasDomainRules() {
        return !exact.isEmpty() || !suffixes.isEmpty();
    }

    String keepaliveResolver(boolean split) {
        return split && !matchesKeepalive() ? null : resolvers.iterator().next().getHostAddress();
    }

    boolean matchesKeepalive() {
        try {
            return matches(Name.fromString(KeepAlive.DNS_HOST, Name.root), exact, suffixes);
        } catch (IOException invalid) {
            return false;
        }
    }

    // Coalesce route removals in the same 15-second window. Only installed
    // addresses need a timer. Alias and pending query TTLs are checked on use.
    long nextExpiry() {
        long first = Long.MAX_VALUE;
        for (long expiry : learned.values()) first = Math.min(first, expiry);
        return first == Long.MAX_VALUE ? 0 : ((first + 14999) / 15000) * 15000;
    }

    void armExpiry(LibOpenConnect client) {
        scheduleExpiry(client, nextExpiry());
    }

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

    private static void addDomain(String entry, Set<Name> exact, Set<Name> suffixes) {
        boolean wildcard = entry.startsWith("*.");
        String host = IDN.toASCII(wildcard ? entry.substring(2) : entry, IDN.USE_STD3_ASCII_RULES);
        if (host.equals(".") || host.isEmpty() || InetAddresses.isNumericAddress(host))
            throw new IllegalArgumentException();
        try {
            (wildcard ? suffixes : exact).add(Name.fromString(host, Name.root));
        } catch (IOException e) { throw new IllegalArgumentException(e); }
    }

    private void parse(String domains, String ranges) {
        for (String entry : domains.split("[,\\s]+")) {
            if (entry.isEmpty()) continue;
            addDomain(entry, exact, suffixes);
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
        this(domains, ranges, ip, false);
    }

    DestinationRules(String domains, String ranges, LibOpenConnect.IPInfo ip, boolean respectGateway) {
        this(domains, ranges, ip, respectGateway, false);
    }

    DestinationRules(String domains, String ranges, LibOpenConnect.IPInfo ip, boolean respectGateway,
                     boolean blockFallback) {
        this(domains, ranges, ip.addr6 != null || ip.netmask6 != null);
        this.blockFallback = blockFallback;
        if (ip.addr == null || ip.DNS.isEmpty()) throw new IllegalArgumentException();
        this.respectGateway = respectGateway;
        String policy = ip.CSTPOptions.get(POLICY);
        if (respectGateway && policy != null) {
            for (String entry : policy.split("\n")) {
                // Android routes all ports for an IP. Never widen a port-specific exclusion.
                if (entry.endsWith(":*")) entry = entry.substring(0, entry.length() - 2);
                try {
                    addDomain(entry, excluded, excludedSuffixes);
                } catch (IllegalArgumentException invalid) {
                    skippedExclusions++;
                }
            }
        }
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
        // Some devices race an unconfigured public resolver against the VPN.
        // Capture its traffic without advertising it as an additional DNS server.
        if (blockFallback) {
            IpPrefix fallback = prefix("8.8.8.8");
            if (!resolvers.contains(fallback.getAddress())) {
                blockedResolver = fallback.getAddress();
                networks.add(fallback);
            }
        }
        for (IpPrefix subnet : networks)
            if (!ipv6 && subnet.getRawAddress().length == 16) throw new IllegalArgumentException();
    }

    boolean policyChanged(LibOpenConnect.IPInfo old, LibOpenConnect.IPInfo ip) {
        return respectGateway && !java.util.Objects.equals(old.CSTPOptions.get(POLICY), ip.CSTPOptions.get(POLICY));
    }

    DestinationRules refreshed(LibOpenConnect.IPInfo ip, long now) {
        DestinationRules updated = new DestinationRules(domains, ranges, ip, respectGateway, blockFallback);
        // Server numbers identify positions in the ordered tunnel DNS list.
        if (Arrays.equals(resolvers.toArray(), updated.resolvers.toArray())) updated.history = history;
        // Keep cached addresses routed to expiry. A policy change stops old
        // aliases from extending those routes, but their DNS stays private.
        boolean changed = !excluded.equals(updated.excluded) || !excludedSuffixes.equals(updated.excludedSuffixes);
        for (Map.Entry<Name,Alias> entry : targets.entrySet()) {
            Alias alias = entry.getValue();
            if (alias.expiry > now)
                updated.targets.put(entry.getKey(), changed ? new Alias(alias.expiry, 0) : alias);
        }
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

    boolean allowsSearchSuffix(String suffix) {
        try {
            Name name = Name.fromString(IDN.toASCII(suffix, IDN.USE_STD3_ASCII_RULES), Name.root);
            for (Name base : suffixes)
                if (name.subdomain(base)) return true;
        } catch (IOException | IllegalArgumentException ignored) {}
        return false;
    }

    boolean usesVpnDns(Name name, long now) {
        return matches(name, exact, suffixes) || liveAlias(name, now) != null;
    }

    private Alias liveAlias(Name name, long now) {
        Alias alias = targets.get(name);
        return alias != null && alias.expiry > now ? alias : null;
    }

    private static boolean matches(Name name, Set<Name> exact, Set<Name> suffixes) {
        if (exact.contains(name)) return true;
        for (Name base : suffixes)
            if (!name.equals(base) && name.subdomain(base)) return true;
        return false;
    }

    // Native code bounds-checks IP and UDP headers and skips fragmented packets.
    boolean observe(byte[] packet, int udp, boolean incoming, long now) {
        return inspect(packet, udp, incoming, now, null) == REBUILD;
    }

    int inspect(byte[] packet, int udp, boolean incoming, long now, SplitDns phone) {
        if (packet == null) {
            targets.values().removeIf(alias -> alias.expiry <= now);
            pending.values().removeIf(query -> query.until <= now);
            return learned.values().removeIf(until -> until <= now) ? REBUILD : DELIVER;
        }
        boolean splitQuery = !incoming && phone != null;
        boolean inspectQuestions = splitQuery || hasDomainRules();
        if (!inspectQuestions && (incoming || blockedResolver == null)) return DELIVER;
        try {
            boolean v4 = (packet[0] & 0xf0) == 0x40;
            int size = v4 ? 4 : 16;
            int source = v4 ? 12 : 8;
            int server = incoming ? source : source + size;
            int client = incoming ? source + size : source;
            InetAddress dns = InetAddress.getByAddress(Arrays.copyOfRange(packet, server, server + size));
            // Native code selects outbound UDP/53. Never return a synthetic
            // error here, as that too could beat the outstanding VPN reply.
            if (!incoming && dns.equals(blockedResolver)) {
                history.blockedFallback();
                return DROP;
            }
            if (!inspectQuestions || !resolvers.contains(dns)) return DELIVER;
            InetAddress local = InetAddress.getByAddress(Arrays.copyOfRange(packet, client, client + size));
            int port = udp + (incoming ? 2 : 0);
            byte[] wire = Arrays.copyOfRange(packet, udp + 8, packet.length);
            Message msg = new Message(wire);
            if (msg.getHeader().getFlag(Flags.QR) != incoming
                    || msg.getHeader().getCount(Section.QUESTION) != 1
                    || msg.getHeader().getOpcode() != 0) return splitQuery ? DROP : DELIVER;
            Record q = msg.getQuestion();
            boolean failed = msg.getHeader().getFlag(Flags.TC) || msg.getRcode() != 0;
            if (!incoming && failed) return splitQuery ? DROP : DELIVER;
            Alias alias = incoming ? null : liveAlias(q.getName(), now);
            boolean direct = matches(q.getName(), exact, suffixes);
            if (q.getDClass() != DClass.IN) return splitQuery ? DROP : DELIVER;
            if (splitQuery && !direct && alias == null) {
                phone.resolve(packet, udp, msg, wire, history, now);
                return DROP;
            }
            if (q.getType() != Type.A && q.getType() != Type.AAAA) return DELIVER;
            String key = dns.getHostAddress() + "/" + local.getHostAddress() + "/" + packet[port] + "/"
                    + packet[port + 1] + "/" + msg.getHeader().getID() + "/" + q.getType()
                    + "/" + q.getName().canonicalize();
            if (!incoming) {
                long event = history.begin(now, resolverNumber(dns), q.getType());
                if (pending.size() >= 512 && !pending.containsKey(key)) {
                    pending.values().removeIf(query -> query.until <= now);
                    if (pending.size() >= 512) {
                        history.finish(event, now, DnsHistory.DROPPED);
                        return DROP;
                    }
                }
                // Remember how every VPN A/AAAA request was classified, including
                // ordinary lookups when split DNS is off. An expired alias must
                // never turn a pending VPN lookup into an ordinary one.
                pending.put(key, new Query(now, alias, event));
                return DELIVER;
            }
            Query request = pending.remove(key);
            if (request != null) history.finish(request.event, now, DnsHistory.outcome(msg));
            if (failed) return DELIVER;
            if (request == null || request.until <= now) return DROP;
            alias = request.alias;
            if (!direct) {
                if (alias == null) return DELIVER;
                if (alias.expiry <= now || (alias.routeExpiry != 0 && alias.routeExpiry <= now))
                    return DROP;
            }
            return learn(msg.getSection(Section.ANSWER), q, now, direct ? now + 86400000L : alias.expiry,
                    direct ? now + 86400000L : alias.routeExpiry)
                    ? REBUILD : DELIVER;
        } catch (IOException | IllegalArgumentException ignored) {
            return splitQuery ? DROP : DELIVER;
        }
    }

    private boolean learn(List<Record> answers, Record question, long now, long deadline, long routeDeadline) {
        // DNS selection remains independent of gateway traffic exclusions.
        Name owner = question.getName();
        if (matches(owner, excluded, excludedSuffixes)) routeDeadline = 0;

        Map<Name,CNAMERecord> aliases = new HashMap<>();
        for (Record r : answers)
            if (r instanceof CNAMERecord && r.getDClass() == DClass.IN)
                aliases.put(r.getName(), (CNAMERecord)r);
        // A follow-up may query any hop. DNS affinity can outlive permission
        // to add routes when excluded and included names use the same alias.
        Map<Name,Alias> hops = new HashMap<>();
        while (aliases.containsKey(owner)) {
            if (hops.size() >= 16) return false;
            CNAMERecord alias = aliases.get(owner);
            Name next = alias.getTarget();
            if (next.equals(question.getName()) || hops.containsKey(next)) return false;
            if (matches(next, excluded, excludedSuffixes)) routeDeadline = 0;
            deadline = Math.min(deadline, now + 1000L * Math.max(1, alias.getTTL()));
            routeDeadline = Math.min(routeDeadline, deadline);
            Alias previous = targets.get(next);
            hops.put(next, previous == null ? new Alias(deadline, routeDeadline)
                    : new Alias(Math.max(deadline, previous.expiry), Math.max(routeDeadline, previous.routeExpiry)));
            owner = next;
        }
        if (!hops.isEmpty()) {
            if (targets.size() + hops.size() > 512) {
                targets.values().removeIf(alias -> alias.expiry <= now);
                int count = targets.size();
                for (Name name : hops.keySet()) if (!targets.containsKey(name)) count++;
                if (count > 512) throw new CapacityExceeded();
            }
            targets.putAll(hops);
        }
        if (routeDeadline <= now) return false;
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
            long expires = Math.min(routeDeadline, now + 1000L * Math.max(1, r.getTTL()));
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
