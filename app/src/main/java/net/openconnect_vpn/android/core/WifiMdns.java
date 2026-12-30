package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.InetAddresses;
import android.net.IpPrefix;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.SystemClock;

import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.NSECRecord;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

import java.io.IOException;
import java.net.IDN;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** One-shot mDNS (RFC 6762 section 5.1). State lives on the SplitDns handler. */
@androidx.annotation.RequiresApi(33) // Only used by Android 13+ destination rules.
final class WifiMdns implements AutoCloseable {
    private static final Name LOCAL = Name.fromConstantString("local.");
    private static final int PORT = 5353;
    private final Context context;
    private final Handler handler;
    private final Map<Name, InetAddress> hosts;
    private boolean wifi;
    private String interfaceName;
    private List<IpPrefix> prefixes = Collections.emptyList();
    private final Map<Record, Lookup> pending = new HashMap<>();
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(0, 4, 10, TimeUnit.SECONDS,
            new SynchronousQueue<>(), task -> new Thread(task, "Wi-Fi mDNS"));

    WifiMdns(Context context, Handler handler, Map<Name, InetAddress> hosts) {
        this.context = context;
        this.handler = handler;
        this.hosts = hosts;
    }

    static Map<Name, InetAddress> parseHosts(String entries) {
        if (entries.length() > 20_000) throw new IllegalArgumentException();
        Map<Name, InetAddress> hosts = new HashMap<>();
        for (String line : entries.split("[,\\n]")) {
            if (line.trim().isEmpty()) continue;
            String[] pair = line.split("=", -1);
            if (pair.length != 2 || hosts.size() >= 64) throw new IllegalArgumentException();
            try {
                String host = IDN.toASCII(pair[0].trim(), IDN.USE_STD3_ASCII_RULES);
                Name name = Name.fromString(host, Name.root);
                InetAddress addr = InetAddresses.parseNumericAddress(pair[1].trim());
                if (!local(name) || !(addr instanceof Inet4Address) || !addr.isSiteLocalAddress()
                        || hosts.put(name, addr) != null) throw new IllegalArgumentException();
            } catch (IOException invalid) {
                throw new IllegalArgumentException();
            }
        }
        return hosts;
    }

    static boolean local(Name name) {
        return name.subdomain(LOCAL) && !name.equals(LOCAL);
    }

    void resolve(Network network, Message request, Consumer<byte[]> done) {
        if (!wifi || interfaceName == null || prefixes.isEmpty() ||
                (Build.VERSION.SDK_INT >= 37 && context.checkSelfPermission(
                android.Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED)) {
            done.accept(null);
            return;
        }
        Record question = request.getQuestion();
        // Each waiter needs its own original case and recursion flag.
        Consumer<Message> respond = answer -> done.accept(forClient(request, answer));
        InetAddress fixed = hosts.get(question.getName());
        if (fixed != null) {
            // Even when multicast workers are saturated this needs no network I/O.
            respond.accept(fixedAnswer(question, fixed, prefixes));
            return;
        }
        if (!canAnswer(prefixes, question.getType())) {
            // No AAAA on IPv4-only links, and no service discovery over DNS.
            respond.accept(new Message(0));
            return;
        }
        Lookup existing = pending.get(question);
        if (existing != null) {
            existing.waiters.add(respond);
            return;
        }
        Lookup lookup = new Lookup(network, question);
        lookup.waiters.add(respond);
        pending.put(question, lookup);
        try {
            executor.execute(lookup);
        } catch (RejectedExecutionException full) {
            lookup.finish(null);
        }
    }

    void networkChanged() {
        wifi = false;
        interfaceName = null;
        prefixes = Collections.emptyList();
        cancelPending();
    }

    void capabilitiesChanged(NetworkCapabilities caps) {
        wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        if (!wifi) cancelPending();
    }

    void linksChanged(LinkProperties links) {
        List<IpPrefix> current = new ArrayList<>();
        for (LinkAddress address : links.getLinkAddresses()) {
            if (address.getPrefixLength() > 0)
                current.add(new IpPrefix(address.getAddress(), address.getPrefixLength()));
        }
        if (Objects.equals(interfaceName, links.getInterfaceName()) && prefixes.equals(current)) return;
        interfaceName = links.getInterfaceName();
        prefixes = current;
        cancelPending();
    }

    private void cancelPending() {
        for (Lookup lookup : new ArrayList<>(pending.values())) {
            lookup.cancelled = true;
            MulticastSocket socket = lookup.socket;
            if (socket != null) socket.close();
            lookup.finish(null);
        }
    }

    @Override public void close() {
        networkChanged();
        executor.shutdownNow();
    }

    private final class Lookup implements Runnable {
        final Network network;
        final Record question;
        final String nic = interfaceName;
        final List<IpPrefix> subnets = prefixes;
        final List<Consumer<Message>> waiters = new ArrayList<>();
        volatile MulticastSocket socket;
        volatile boolean cancelled;

        Lookup(Network network, Record question) {
            this.network = network;
            this.question = question;
        }

        void finish(Message answer) {
            if (!pending.remove(question, this)) return;
            for (Consumer<Message> waiter : waiters) waiter.accept(answer);
        }

        @Override public void run() {
            Message result = null;
            try (MulticastSocket current = new MulticastSocket(0)) {
                socket = current;
                if (!cancelled) result = exchange(current, network,
                        NetworkInterface.getByName(nic), subnets, question);
            } catch (IOException | RuntimeException ignored) {
                // Network loss and permission revocation fail locally.
            }
            Message answer = result;
            handler.post(() -> finish(answer));
        }
    }

    static boolean canAnswer(List<IpPrefix> prefixes, int type) {
        for (IpPrefix prefix : prefixes) {
            InetAddress address = prefix.getAddress();
            if (type == Type.A && address instanceof Inet4Address) return true;
            if (type == Type.AAAA && address instanceof Inet6Address && !address.isLinkLocalAddress())
                return true;
        }
        return false;
    }

    static Message fixedAnswer(Record question, InetAddress address, List<IpPrefix> prefixes) {
        if (!onLink(prefixes, address)) return null;
        Message answer = new Message(0);
        if (question.getType() == Type.A)
            answer.addRecord(new ARecord(question.getName(), DClass.IN, 10, address), Section.ANSWER);
        return answer;
    }

    static Message exchange(MulticastSocket socket, Network network, NetworkInterface wifi,
                           List<IpPrefix> prefixes, Record question) throws IOException {
        if (wifi == null || !local(question.getName()) || question.getDClass() != DClass.IN) return null;
        network.bindSocket(socket);
        socket.setNetworkInterface(wifi);
        socket.setTimeToLive(255);
        // Send only the question. An ephemeral port requests a unicast response
        // with this ID, so no multicast listener or Wi-Fi lock is needed.
        Message query = new Message();
        query.addRecord(question, Section.QUESTION);
        byte[] wire = query.toWire();
        List<InetAddress> groups = new ArrayList<>();
        if (prefixes.stream().anyMatch(p -> p.getAddress() instanceof Inet4Address))
            groups.add(InetAddress.getByName("224.0.0.251"));
        if (prefixes.stream().anyMatch(p -> p.getAddress() instanceof Inet6Address))
            groups.add(Inet6Address.getByAddress(null, InetAddress.getByName("ff02::fb").getAddress(), wifi));
        DatagramPacket reply = new DatagramPacket(new byte[4096], 4096);
        for (int wait : new int[]{400, 700, 1100}) {
            boolean sent = false;
            for (InetAddress group : groups) {
                try {
                    socket.send(new DatagramPacket(wire, wire.length, group, PORT));
                    sent = true;
                } catch (IOException unsupportedFamily) {
                    if (socket.isClosed()) return null;
                }
            }
            if (!sent) return null;
            long until = SystemClock.elapsedRealtime() + wait;
            for (int count = 0; count < 16; count++) {
                long left = until - SystemClock.elapsedRealtime();
                if (left <= 0) break;
                socket.setSoTimeout((int)left);
                reply.setLength(reply.getData().length);
                try {
                    socket.receive(reply);
                } catch (SocketTimeoutException timeout) {
                    break;
                }
                if (reply.getPort() != PORT || !onLink(prefixes, reply.getAddress())) continue;
                Message answer = validate(query, Arrays.copyOf(reply.getData(), reply.getLength()), prefixes);
                if (answer != null) return answer;
            }
        }
        return null;
    }

    private static boolean onLink(List<IpPrefix> prefixes, InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isMulticastAddress())
            return false;
        for (IpPrefix prefix : prefixes) if (prefix.contains(address)) return true;
        return false;
    }

    static byte[] forClient(Message request, Message answer) {
        if (answer == null) return null;
        Message result = new Message(request.getHeader().getID());
        result.getHeader().setFlag(Flags.QR);
        result.getHeader().setFlag(Flags.RA);
        if (request.getHeader().getFlag(Flags.RD)) result.getHeader().setFlag(Flags.RD);
        Record question = request.getQuestion();
        result.addRecord(question, Section.QUESTION);
        for (Record rr : answer.getSection(Section.ANSWER))
            result.addRecord(rr.withName(question.getName()), Section.ANSWER);
        return result.toWire();
    }

    static Message validate(Message query, byte[] wire, List<IpPrefix> prefixes) {
        try {
            Message incoming = new Message(wire);
            Record question = query.getQuestion();
            if (!incoming.getHeader().getFlag(Flags.QR) || incoming.getHeader().getFlag(Flags.TC)
                    || incoming.getHeader().getID() != query.getHeader().getID()
                    || incoming.getHeader().getOpcode() != 0 || incoming.getRcode() != 0
                    || incoming.getHeader().getCount(Section.QUESTION) != 1
                    || !question.equals(incoming.getQuestion())) return null;
            Message result = new Message(0);
            boolean negative = false;
            for (Record rr : incoming.getSection(Section.ANSWER)) {
                if (rr.getDClass() != DClass.IN || !rr.getName().equals(question.getName())
                        || rr.getTTL() == 0) continue;
                // RFC 6762 section 6.1. An IPv4-only responder can explicitly
                // signal the absence of AAAA, avoiding pointless retries.
                if (rr instanceof NSECRecord) {
                    NSECRecord nsec = (NSECRecord)rr;
                    if (!nsec.hasType(Type.NSEC) && !nsec.hasType(question.getType()))
                        negative = true;
                    continue;
                }
                if (rr.getType() != question.getType()) continue;
                InetAddress addr;
                if (rr instanceof ARecord) addr = ((ARecord)rr).getAddress();
                else if (rr instanceof AAAARecord) addr = ((AAAARecord)rr).getAddress();
                else continue;
                if (!onLink(prefixes, addr) || (addr instanceof Inet6Address && addr.isLinkLocalAddress()))
                    continue;
                long ttl = Math.min(rr.getTTL(), 10);
                result.addRecord(rr instanceof ARecord ? new ARecord(rr.getName(), DClass.IN, ttl, addr)
                        : new AAAARecord(rr.getName(), DClass.IN, ttl, addr), Section.ANSWER);
                if (result.getHeader().getCount(Section.ANSWER) == 8) break;
            }
            return negative || result.getHeader().getCount(Section.ANSWER) > 0 ? result : null;
        } catch (IOException | IllegalArgumentException malformed) {
            return null;
        }
    }
}
