package net.openconnect_vpn.android.core;

import android.os.SystemClock;

/** One deadline across native attempts and offline pauses, on Handler's uptime clock. */
final class GpRetryWindow {
    static final int SECONDS = 300;
    interface Clock { long uptimeMillis(); }
    private final Clock clock;
    private long deadline;

    GpRetryWindow() { this(SystemClock::uptimeMillis); }
    GpRetryWindow(Clock clock) { this.clock = clock; }

    long remaining() {
        long now = clock.uptimeMillis();
        if (deadline == 0) deadline = now + SECONDS * 1000L;
        return Math.max(0, deadline - now);
    }

    boolean expired() {
        return deadline != 0 && clock.uptimeMillis() >= deadline;
    }

    void reset() {
        deadline = 0;
    }
}
