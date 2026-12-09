/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * CAMARA Number Verification v2 device side. Java 8 / Android minSdk 24.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

/**
 * The two clocks the SDK can read, behind one seam so a test can step one
 * without the other.
 *
 * <p>Budgets and deadlines use {@link #monotonicNanos()} only. The wall clock
 * can step when the radio attaches and the time is set from the network
 * (NITZ), or when the user changes it; a deadline taken from it would then
 * end a call at once or let it run for hours. The wall clock stays for what
 * is a point in time, such as a tuple's timestamp.</p>
 */
abstract class SdkClock {

    /** The platform clocks: {@link System#nanoTime()} and {@link System#currentTimeMillis()}. */
    static final SdkClock SYSTEM = new SdkClock() {
        @Override
        long monotonicNanos() {
            return System.nanoTime();
        }

        @Override
        long wallMillis() {
            return System.currentTimeMillis();
        }
    };

    /** Elapsed-time source; only differences between two readings mean anything. */
    abstract long monotonicNanos();

    /** Time of day, in milliseconds since the epoch; may step in either direction. */
    abstract long wallMillis();

    /** Milliseconds on the monotonic clock, for deadlines. */
    final long monotonicMillis() {
        return monotonicNanos() / 1000000L;
    }
}
