package net.openconnect_vpn.android.core;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;

import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Section;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Semaphore;

/** Resolve unmatched UDP questions on an explicit non-VPN network, off the TUN loop. */
final class SplitDns implements AutoCloseable {
    private final ConnectivityManager manager;
    private final HandlerThread worker = new HandlerThread("Phone DNS");
    private final Handler handler;
    private final Semaphore slots = new Semaphore(128);
    private final Set<CancellationSignal> active = new HashSet<>();
    private Network uplink;
    private long generation;
    private ParcelFileDescriptor tunnel;
    private int mtu;

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) { uplink = network; generation++; }
        @Override public void onLost(Network network) {
            if (network.equals(uplink)) {
                uplink = null;
                generation++;
            }
        }
    };

    SplitDns(Context context) {
        manager = context.getSystemService(ConnectivityManager.class);
        worker.start();
        handler = new Handler(worker.getLooper());
        try {
            manager.registerBestMatchingNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(), callback, handler);
        } catch (RuntimeException e) {
            worker.quit();
            throw e;
        }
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
            for (CancellationSignal signal : active) signal.cancel();
            active.clear();
            worker.quit();
        });
    }

    void resolve(byte[] packet, int udp, Message question, byte[] wire) {
        // Backpressure drops the datagram. Never fall back to the corporate resolver.
        if (!slots.tryAcquire()) return;
        if (!handler.post(() -> {
            // The initial network callback may still be in flight at tunnel startup.
            if (uplink == null) handler.postDelayed(() -> start(packet, udp, question, wire), 250);
            else start(packet, udp, question, wire);
        })) slots.release();
    }

    private void start(byte[] packet, int udp, Message question, byte[] wire) {
        long started = generation;
        CancellationSignal signal = new CancellationSignal();
        active.add(signal);
        class Lookup implements DnsResolver.Callback<byte[]>, Runnable {
            @Override public void run() {
                signal.cancel();
                finish(null);
            }
            @Override public void onError(DnsResolver.DnsException e) { finish(null); }
            @Override public void onAnswer(byte[] answer, int code) { finish(answer); }

            void finish(byte[] answer) {
                if (!active.remove(signal)) return;
                handler.removeCallbacks(this);
                slots.release();
                deliver(packet, udp, question, started == generation ? answer : null);
            }
        }
        Lookup lookup = new Lookup();
        if (uplink == null) {
            lookup.finish(null);
            return;
        }
        handler.postDelayed(lookup, 5000);
        try {
            DnsResolver.getInstance().rawQuery(uplink, wire, DnsResolver.FLAG_EMPTY,
                    handler::post, signal, lookup);
        } catch (RuntimeException unavailable) {
            lookup.finish(null);
        }
    }

    private synchronized void deliver(byte[] original, int udp, Message question, byte[] answer) {
        if (tunnel == null) return;
        byte[] reply = response(original, udp, question, answer, mtu);
        try {
            Os.write(tunnel.getFileDescriptor(), reply, 0, reply.length);
        } catch (ErrnoException | IOException ignored) {
            // Nonblocking TUN write failed. Let the requesting resolver retry.
        }
    }

    static byte[] response(byte[] original, int udp, Message question, byte[] answer, int mtu) {
        boolean v4 = (original[0] & 0xf0) == 0x40;
        int ip = v4 ? 20 : 40;
        boolean valid = false;
        if (answer != null && answer.length + ip + 8 <= mtu) {
            try {
                Message result = new Message(answer);
                valid = result.getHeader().getFlag(Flags.QR) && !result.getHeader().getFlag(Flags.TC)
                        && result.getHeader().getCount(Section.QUESTION) == 1
                        && question.getQuestion().equals(result.getQuestion());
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
        return buf.array();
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
