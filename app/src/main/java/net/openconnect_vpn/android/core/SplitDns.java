package net.openconnect_vpn.android.core;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.SystemClock;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;

import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Section;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;

/** Resolve unmatched UDP questions on an explicit non-VPN network, off the TUN loop. */
@androidx.annotation.RequiresApi(33)
final class SplitDns implements AutoCloseable {
    private final ConnectivityManager manager;
    private final HandlerThread worker = new HandlerThread("Phone DNS");
    private final Handler handler;
    private final WifiMdns mdns;
    private final Semaphore slots = new Semaphore(128);
    private final Set<Runnable> active = new HashSet<>();
    private Network uplink;
    private long generation;
    private volatile long addressGeneration;
    private ParcelFileDescriptor tunnel;
    private int mtu;

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) {
            uplink = network;
            generation++;
            if (mdns != null) mdns.networkChanged();
        }
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
            if (mdns != null && network.equals(uplink)) mdns.capabilitiesChanged(caps);
        }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties links) {
            if (mdns != null && network.equals(uplink)) mdns.linksChanged(links);
        }
        @Override public void onLost(Network network) {
            if (network.equals(uplink)) {
                uplink = null;
                generation++;
                if (mdns != null) mdns.networkChanged();
            }
        }
    };

    SplitDns(Context context) {
        this(context, null);
    }

    SplitDns(Context context, Map<Name, InetAddress> localHosts) {
        manager = context.getSystemService(ConnectivityManager.class);
        worker.start();
        try {
            handler = new Handler(worker.getLooper());
            mdns = localHosts == null ? null : new WifiMdns(context, handler, localHosts);
            manager.registerBestMatchingNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(), callback, handler);
        } catch (RuntimeException e) {
            worker.quit();
            throw e;
        }
    }

    // Route-only TUN replacements can still deliver outstanding replies.
    // A new client IP must never receive a reply addressed to its predecessor.
    synchronized void addressChanged() {
        addressGeneration++;
        tunnel = null;
        // Called on the sole TUN reader, so this runs before lookups from
        // the replacement descriptor. Keep the current Wi-Fi link metadata.
        handler.post(() -> {
            if (mdns != null) mdns.cancelPending();
            cancelActive();
        });
    }

    private void cancelActive() {
        for (Runnable cancel : new ArrayList<>(active)) cancel.run();
    }

    // Switch descriptors before closing the old one. A late answer must never use a recycled fd.
    synchronized void attach(ParcelFileDescriptor current, int mtu) {
        tunnel = current;
        this.mtu = mtu;
    }

    @Override public synchronized void close() {
        tunnel = null;
        manager.unregisterNetworkCallback(callback);
        handler.post(() -> {
            if (mdns != null) mdns.close();
            cancelActive();
            worker.quit();
        });
    }

    boolean resolve(byte[] packet, int udp, Message question, byte[] wire, DnsHistory history, long now) {
        boolean local = mdns != null && WifiMdns.local(question.getQuestion().getName());
        long event = history.begin(now, local ? DnsHistory.MDNS : 0, question.getQuestion().getType());
        // Backpressure drops the datagram. Never fall back to the corporate resolver.
        if (!slots.tryAcquire()) {
            history.finish(event, now, DnsHistory.DROPPED);
            return false;
        }
        long address = addressGeneration;
        if (!handler.post(() -> {
            // The initial network callback may still be in flight at tunnel startup.
            if (uplink == null) handler.postDelayed(() -> start(packet, udp, question, wire, history, event, local, address), 250);
            else start(packet, udp, question, wire, history, event, local, address);
        })) {
            slots.release();
            history.finish(event, now, DnsHistory.DROPPED);
            return false;
        }
        return true;
    }

    private void start(byte[] packet, int udp, Message question, byte[] wire, DnsHistory history,
                       long event, boolean local, long address) {
        long started = generation;
        CancellationSignal signal = new CancellationSignal();
        class Lookup implements DnsResolver.Callback<byte[]>, Runnable {
            @Override public void run() {
                signal.cancel();
                finish(null);
            }
            @Override public void onError(DnsResolver.DnsException e) { finish(null); }
            @Override public void onAnswer(byte[] answer, int code) { finish(answer); }

            void finish(byte[] answer) {
                if (!active.remove(this)) return;
                handler.removeCallbacks(this);
                slots.release();
                int outcome = deliver(packet, udp, question, started == generation ? answer : null, address);
                history.finish(event, SystemClock.elapsedRealtime(), outcome);
            }
        }
        Lookup lookup = new Lookup();
        active.add(lookup);
        if (address != addressGeneration || uplink == null) {
            lookup.finish(null);
            return;
        }
        handler.postDelayed(lookup, 5000);
        try {
            if (local) mdns.resolve(uplink, question, lookup::finish);
            else DnsResolver.getInstance().rawQuery(uplink, wire, DnsResolver.FLAG_EMPTY,
                    handler::post, signal, lookup);
        } catch (RuntimeException unavailable) {
            lookup.finish(null);
        }
    }

    private synchronized int deliver(byte[] original, int udp, Message question, byte[] answer, long address) {
        if (tunnel == null || address != addressGeneration) return DnsHistory.DROPPED;
        Response response = buildResponse(original, udp, question, answer, mtu);
        byte[] reply = response.packet;
        try {
            if (Os.write(tunnel.getFileDescriptor(), reply, 0, reply.length) != reply.length)
                return DnsHistory.DROPPED;
        } catch (ErrnoException | IOException ignored) {
            // Nonblocking TUN write failed. Let the requesting resolver retry.
            return DnsHistory.DROPPED;
        }
        return response.outcome;
    }

    private static final class Response {
        final byte[] packet;
        final int outcome;
        Response(byte[] packet, int outcome) {
            this.packet = packet;
            this.outcome = outcome;
        }
    }

    static byte[] response(byte[] original, int udp, Message question, byte[] answer, int mtu) {
        return buildResponse(original, udp, question, answer, mtu).packet;
    }

    private static Response buildResponse(byte[] original, int udp, Message question, byte[] answer, int mtu) {
        int outcome = DnsHistory.LOCAL_FAILURE;
        boolean v4 = (original[0] & 0xf0) == 0x40;
        int ip = v4 ? 20 : 40;
        boolean valid = false;
        if (answer != null && answer.length + ip + 8 <= mtu) {
            try {
                Message result = new Message(answer);
                valid = result.getHeader().getFlag(Flags.QR) && !result.getHeader().getFlag(Flags.TC)
                        && result.getHeader().getCount(Section.QUESTION) == 1
                        && question.getQuestion().equals(result.getQuestion());
                if (valid) outcome = DnsHistory.outcome(result);
            } catch (IOException | IllegalArgumentException ignored) {}
        }
        if (!valid) {
            Message failure = new Message(question.getHeader().getID());
            failure.getHeader().setFlag(Flags.QR);
            failure.getHeader().setFlag(Flags.RA);
            if (question.getHeader().getFlag(Flags.RD)) failure.getHeader().setFlag(Flags.RD);
            failure.getHeader().setRcode(Rcode.SERVFAIL);
            failure.addRecord(question.getQuestion(), Section.QUESTION);
            answer = failure.toWire();
        }

        int length = 8 + answer.length;
        ByteBuffer buf = ByteBuffer.allocate(ip + length);
        if (v4) {
            buf.putInt(0x45000000 | (ip + length)).putInt(0).putShort((short)0x4011).putShort((short)0);
            buf.put(original, 16, 4).put(original, 12, 4);
            buf.putShort(10, checksum(buf, 0, ip, 0));
        } else {
            buf.putInt(0x60000000).putShort((short)length).putShort((short)0x1140);
            buf.put(original, 24, 16).put(original, 8, 16);
        }
        buf.put(original, udp + 2, 2).put(original, udp, 2).putShort((short)length).putShort((short)0);
        buf.put(answer);
        // Android may randomize the ID during lookup. Restore the original ID before checksumming.
        buf.putShort(ip + 8, (short)question.getHeader().getID());
        short sum = checksum(buf, v4 ? 12 : 8, buf.capacity(), length + 17);
        buf.putShort(ip + 6, sum == 0 ? (short)0xffff : sum);
        return new Response(buf.array(), outcome);
    }

    private static short checksum(ByteBuffer buf, int start, int end, int sum) {
        for (int i = start; i < end; i += 2) {
            sum += (buf.get(i) & 255) << 8;
            if (i + 1 < end) sum += buf.get(i + 1) & 255;
        }
        while (sum >>> 16 != 0) sum = (sum & 65535) + (sum >>> 16);
        return (short)~sum;
    }
}
