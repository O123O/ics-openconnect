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
    public static final String WIFI_MDNS = "destination_wifi_mdns";
    public static final String LOCAL_HOSTS = "destination_local_hosts";

    public static final String VIRTUAL_DNS = "destination_virtual_dns";
    public static final String BLOCK_FALLBACK = "destination_block_fallback";
    public static final String EXCLUSIONS = "destination_gateway_exclusions";
    static final String POLICY = "gp-exclude-domains";
    private final Set<Name> excluded = new HashSet<>(), excludedSuffixes = new HashSet<>();
    private boolean respectGateway, blockFallback;
    private InetAddress fallbackResolver;
    private VirtualDns virtual;
    int skippedExclusions;
    public static final String ACTIVE = "destination_enabled";
    public static final String DOMAINS = "destination_domains", NETWORKS = "destination_networks";
    private final Set<Name> exact = new HashSet<>(), suffixes = new HashSet<>();
    private final Set<IpPrefix> networks = new HashSet<>();
    private final Set<InetAddress> resolvers = new LinkedHashSet<>();
    DnsHistory history = new DnsHistory();

    public static boolean validLocalHosts(String entries) {
        if (android.os.Build.VERSION.SDK_INT < 33) return false;
        try {
            WifiMdns.parseHosts(entries);
            return true;
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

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
        final InetAddress endpoint;
        Query(long now, Alias alias, long event, InetAddress endpoint) {
            this.endpoint = endpoint;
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
        // A reply can be rejected after its packet mapping is consumed. Keep
        // retry privacy independent of reply order and route installation.
        long retryUntil;
        Alias(long expiry, long routeExpiry, long retryUntil) {
            this.expiry = expiry;
            this.routeExpiry = routeExpiry;
            this.retryUntil = retryUntil;
        }
        boolean expired(long now) { return expiry <= now && retryUntil <= now; }
    }
    private final Map<Name,Alias> targets = new LinkedHashMap<>();
    private final boolean ipv6;
    private final String domains, ranges;

    static final int STOP = 0, DELIVER = 1, DROP = 2, REBUILD = 3;
    static final class CapacityExceeded extends RuntimeException {}

    static native void watchDns(LibOpenConnect client);
    private static native void watchVirtualDns(LibOpenConnect client);

    void startWatching(LibOpenConnect client, boolean split) {
        if (virtual != null) watchVirtualDns(client);
        else if (needsDns(split)) watchDns(client);
    }

    static native void scheduleExpiry(LibOpenConnect client, long elapsedMs);

    boolean needsDns(boolean split) {
        // DNS servers can change on reconnect after the native hook is registered.
        return virtual != null || blockFallback || split || hasDomainRules();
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
        this(domains, ranges, ip, respectGateway, blockFallback, false);
    }

    DestinationRules(String domains, String ranges, LibOpenConnect.IPInfo ip, boolean respectGateway,
                     boolean blockFallback, boolean virtualDns) {
        this(domains, ranges, ip, respectGateway, blockFallback, virtualDns, null);
    }

    private DestinationRules(String domains, String ranges, LibOpenConnect.IPInfo ip, boolean respectGateway,
                     boolean blockFallback, boolean virtualDns, VirtualDns previous) {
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
            if (dns.isAnyLocalAddress() || dns.isLoopbackAddress() || dns.isMulticastAddress()) continue;
            if (ipv6 || dns.getAddress().length == 4) resolvers.add(dns);
        }
        if (resolvers.isEmpty()) throw new IllegalArgumentException();
        // Some devices race an unconfigured public resolver against the VPN.
        // Capture its traffic without advertising it as an additional DNS server.
        if (blockFallback || virtualDns) {
            IpPrefix fallback = prefix("8.8.8.8");
            if (!resolvers.contains(fallback.getAddress())) {
                fallbackResolver = fallback.getAddress();
                networks.add(fallback);
            }
        }
        if (virtualDns) {
            InetAddress local4 = InetAddresses.parseNumericAddress(ip.addr);
            String v6 = ip.netmask6 != null && ip.netmask6.contains("/") ? ip.netmask6 : ip.addr6;
            InetAddress local6 = v6 == null ? null : InetAddresses.parseNumericAddress(v6.split("/")[0]);
            virtual = VirtualDns.configure(resolvers, local4, local6, this::covers, previous);
        }
        for (IpPrefix subnet : networks)
            if (!ipv6 && subnet.getRawAddress().length == 16) throw new IllegalArgumentException();
    }

    boolean policyChanged(LibOpenConnect.IPInfo old, LibOpenConnect.IPInfo ip) {
        return respectGateway && !java.util.Objects.equals(old.CSTPOptions.get(POLICY), ip.CSTPOptions.get(POLICY));
    }

    DestinationRules refreshed(LibOpenConnect.IPInfo ip, long now) {
        DestinationRules updated = new DestinationRules(domains, ranges, ip, respectGateway,
                blockFallback, virtual != null, virtual);
        // Server numbers identify positions in the ordered tunnel DNS list.
        if (Arrays.equals(resolvers.toArray(), updated.resolvers.toArray())) updated.history = history;
        // Keep cached addresses routed to expiry. A policy change stops old
        // aliases from extending those routes, but their DNS stays private.
        boolean changed = !excluded.equals(updated.excluded) || !excludedSuffixes.equals(updated.excludedSuffixes);
        if (!changed && virtual != null && virtual == updated.virtual) {
            pending.forEach((key, query) -> {
                if (query.until > now) updated.pending.put(key, query);
            });
        }
        for (Map.Entry<Name,Alias> entry : targets.entrySet()) {
            Alias alias = entry.getValue();
            if (!alias.expired(now))
                updated.targets.put(entry.getKey(), changed ? new Alias(alias.expiry, 0, alias.retryUntil) : alias);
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
            if (virtual == null) builder.addDnsServer(dns);
            builder.addRoute(dns, dns.getAddress().length * 8);
        }
        if (virtual != null) virtual.apply(builder);
        for (InetAddress addr : learned.keySet()) builder.addRoute(addr, addr.getAddress().length * 8);
    }

    boolean covers(InetAddress address) {
        for (IpPrefix range : networks) if (range.contains(address)) return true;
        return resolvers.contains(address) || learned.containsKey(address)
                || (virtual != null && virtual.contains(address));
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

    // Native code checks IP and transport lengths and skips fragmented packets.
    boolean observe(byte[] packet, int udp, boolean incoming, long now) {
        return inspect(packet, udp, incoming, now, null) == REBUILD;
    }

    int inspect(byte[] packet, int transport, boolean incoming, long now, SplitDns phone) {
        if (packet == null) {
            targets.values().removeIf(alias -> alias.expired(now));
            pending.values().removeIf(query -> query.until <= now);
            return learned.values().removeIf(until -> until <= now) ? REBUILD : DELIVER;
        }
        boolean splitQuery = !incoming && phone != null;
        boolean inspectQuestions = virtual != null || splitQuery || hasDomainRules();
        if (!inspectQuestions && (incoming || fallbackResolver == null)) return DELIVER;
        boolean dropInvalid = splitQuery || virtual != null;
        boolean fallback = false, redirected = false;
        try {
            boolean v4 = (packet[0] & 0xf0) == 0x40;
            int size = v4 ? 4 : 16;
            int source = v4 ? 12 : 8;
            int server = incoming ? source : source + size;
            int client = incoming ? source + size : source;
            InetAddress endpoint = InetAddress.getByAddress(Arrays.copyOfRange(packet, server, server + size));
            InetAddress dns = endpoint;
            boolean tcp = packet[v4 ? 9 : 6] == 6;
            // A virtual peer is only valid as the restored source of a reply
            // from an actual configured resolver.
            if (incoming && virtual != null && (virtual.contains(endpoint) || endpoint.equals(fallbackResolver)))
                return DROP;
            fallback = !incoming && endpoint.equals(fallbackResolver);
            if (fallback) {
                if (blockFallback || virtual == null || virtual.primaryV4() == null) return DROP;
                dns = virtual.primaryV4();
            } else if (!incoming && virtual != null) {
                dns = virtual.upstream(endpoint);
            }
            if (!inspectQuestions || !resolvers.contains(dns)) return DELIVER;
            InetAddress local = InetAddress.getByAddress(Arrays.copyOfRange(packet, client, client + size));
            if (tcp) {
                if (virtual == null) return DELIVER;
                int action = virtual.tcp(packet, transport, incoming, now, local, endpoint, dns);
                redirected = action == DELIVER;
                return action;
            }
            int udp = transport;
            int port = udp + (incoming ? 2 : 0);
            byte[] wire = Arrays.copyOfRange(packet, udp + 8, packet.length);
            Message msg = new Message(wire);
            if (msg.getHeader().getFlag(Flags.QR) != incoming
                    || msg.getHeader().getCount(Section.QUESTION) != 1
                    || msg.getHeader().getOpcode() != 0) return dropInvalid ? DROP : DELIVER;
            Record q = msg.getQuestion();
            if (q == null) return dropInvalid ? DROP : DELIVER;
            boolean failed = msg.getHeader().getFlag(Flags.TC) || msg.getRcode() != 0;
            if (!incoming && failed) return dropInvalid ? DROP : DELIVER;
            Alias alias = incoming ? null : liveAlias(q.getName(), now);
            boolean direct = matches(q.getName(), exact, suffixes);
            if (q.getDClass() != DClass.IN) return dropInvalid ? DROP : DELIVER;
            if (splitQuery && !direct && alias == null) {
                if (android.os.Build.VERSION.SDK_INT < 33) return DROP;
                Alias expired = targets.get(q.getName());
                if (expired != null && expired.retryUntil > now) return DROP;
                redirected = phone.resolve(packet, udp, msg, wire, history, now);
                return DROP;
            }
            boolean address = q.getType() == Type.A || q.getType() == Type.AAAA;
            if (virtual == null && !address) return DELIVER;
            String key = dns.getHostAddress() + "/" + local.getHostAddress() + "/" + packet[port] + "/"
                    + packet[port + 1] + "/" + msg.getHeader().getID() + "/" + q.getType()
                    + "/" + q.getName().canonicalize();
            if (!incoming) {
                // A direct query and a translated one can share a UDP socket.
                // Do not steal the first request's reply on a wire-key collision.
                Query previous = pending.get(key);
                if (previous != null && previous.until > now && !endpoint.equals(previous.endpoint))
                    return DROP;
                long event = history.begin(now, resolverNumber(dns), q.getType());
                if (pending.size() >= 512 && !pending.containsKey(key)) {
                    pending.values().removeIf(query -> query.until <= now);
                    if (pending.size() >= 512) {
                        history.finish(event, now, DnsHistory.DROPPED);
                        return DROP;
                    }
                }
                // Preserve the original endpoint and alias policy until the reply.
                // An expired alias must not reclassify a pending VPN lookup.
                Query query = new Query(now, alias, event, endpoint);
                pending.put(key, query);
                if (splitQuery && !direct && alias != null && alias.expiry < query.until)
                    alias.retryUntil = query.until;
                if (!endpoint.equals(dns)) VirtualDns.translate(packet, udp, false, false, dns);
                redirected = true;
                return DELIVER;
            }
            Query request = pending.remove(key);
            if (request != null) history.finish(request.event, now, DnsHistory.outcome(msg));
            if (failed && virtual == null) return DELIVER;
            if (request == null || request.until <= now) return DROP;
            if (!request.endpoint.equals(dns))
                VirtualDns.translate(packet, udp, true, false, request.endpoint);
            if (failed || !address) return DELIVER;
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
            return dropInvalid ? DROP : DELIVER;
        } finally {
            if (fallback) {
                if (redirected) history.redirectedFallback();
                else history.blockedFallback();
            }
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
            hops.put(next, previous == null ? new Alias(deadline, routeDeadline, 0)
                    : new Alias(Math.max(deadline, previous.expiry), Math.max(routeDeadline, previous.routeExpiry),
                            previous.retryUntil));
            owner = next;
        }
        if (!hops.isEmpty()) {
            if (targets.size() + hops.size() > 512) {
                targets.values().removeIf(alias -> alias.expired(now));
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
