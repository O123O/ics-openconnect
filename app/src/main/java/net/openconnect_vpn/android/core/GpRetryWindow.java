package net.openconnect_vpn.android.core;

/** Elapsed time across network pauses and native attempts, including device sleep. */
final class GpRetryWindow {
    static final int SECONDS = 300;
    private long deadline;

    long remaining(long now) {
        if (deadline == 0) deadline = now + SECONDS * 1000L;
        return Math.max(0, deadline - now);
    }

    boolean expired(long now) {
        return deadline != 0 && now >= deadline;
    }

    void reset() {
        deadline = 0;
    }
}
