package net.openconnect_vpn.android.core;

import android.net.DnsResolver;
import android.net.InetAddresses;
import android.net.Network;
import android.os.CancellationSignal;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Refresh an established gateway using the new physical network's DNS view. */
final class GpHandoff {
    final Network network;
    private final ArrayDeque<InetAddress> remaining = new ArrayDeque<>();
    private long refreshAfter;
    private int lookups;
    private boolean retriedInitialLookup;

    GpHandoff(Network network) { this.network = network; }

    // Only called after a transport failure and OpenConnect's normal retry sleep.
    boolean retryDue(long now) {
        return !remaining.isEmpty() || now >= refreshAfter;
    }

    InetAddress next() { return remaining.poll(); }

    private static boolean usable(InetAddress address) {
        return !address.isAnyLocalAddress() && !address.isLoopbackAddress()
                && !address.isMulticastAddress() && !address.isLinkLocalAddress();
    }

    @androidx.annotation.RequiresApi(31)
    private static boolean needsDns(String hostname) {
        return hostname != null && !hostname.isEmpty() && !InetAddresses.isNumericAddress(hostname);
    }

    // Android may announce a network before its DNS is ready. Try once more
    // before resuming the old peer, since ESP probes can end recovery early.
    @androidx.annotation.RequiresApi(31)
    boolean retryInitialLookup(String hostname, List<InetAddress> answers) {
        if (lookups != 0 || retriedInitialLookup || !needsDns(hostname)) return false;
        for (InetAddress address : answers) if (usable(address)) return false;
        retriedInitialLookup = true;
        return true;
    }

    @androidx.annotation.RequiresApi(31)
    InetAddress accept(List<InetAddress> answers, String previous, long now) {
        if (previous != null && previous.startsWith("[") && previous.endsWith("]"))
            previous = previous.substring(1, previous.length() - 1);
        InetAddress old = previous == null || !InetAddresses.isNumericAddress(previous)
                ? null : InetAddresses.parseNumericAddress(previous);
        remaining.clear();
        for (InetAddress candidate : answers) {
            if (!usable(candidate)) continue;
            if (!remaining.contains(candidate)) remaining.add(candidate);
        }
        // Follow the new network's preferred address family, as on a fresh
        // connection. A stale family can pass ESP probes but stall real traffic.
        if (old != null && !remaining.isEmpty()) {
            if (lookups > 0) {
                // After exhausting the answers, retry the failed peer last.
                if (remaining.remove(old)) remaining.addLast(old);
            } else if (remaining.peek().getClass() == old.getClass() && remaining.remove(old)) {
                remaining.addFirst(old);
            }
        }
        refreshAfter = now + Math.min(60000L, 8000L << Math.min(lookups++, 3));
        return next();
    }

    @androidx.annotation.RequiresApi(31)
    static List<InetAddress> resolve(Network network, String hostname) {
        if (!needsDns(hostname)) return Collections.emptyList();
        CancellationSignal cancel = new CancellationSignal();
        CompletableFuture<List<InetAddress>> result = new CompletableFuture<>();
        try {
            DnsResolver.getInstance().query(network, hostname, DnsResolver.FLAG_NO_CACHE_LOOKUP,
                    Runnable::run, cancel, new DnsResolver.Callback<List<InetAddress>>() {
                        public void onAnswer(List<InetAddress> addresses, int rcode) {
                            result.complete(rcode == 0 ? addresses : Collections.emptyList());
                        }
                        public void onError(DnsResolver.DnsException e) { result.complete(Collections.emptyList()); }
                    });
            return result.get(3, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException | TimeoutException | RuntimeException unavailable) {
            // A transient resolver failure must not end an authenticated session.
        } finally {
            if (!result.isDone()) cancel.cancel();
        }
        return Collections.emptyList();
    }
}
