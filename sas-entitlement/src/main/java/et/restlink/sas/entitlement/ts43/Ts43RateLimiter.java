/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * The limits in front of the vector source. A request that carries an {@code EAP_ID}
 * makes the entitlement server fetch an authentication vector, and each vector advances
 * the subscriber's sequence number in the AuC; a requester needs no credential to cause
 * that. So the number of fetches is bounded twice before any fetch happens — per
 * subscriber identity and per source address — over a fixed window.
 *
 * <p>The limit counts what was asked for, never whether the subscriber exists: the same
 * identity string is limited the same way for a real and for an invented subscriber, so
 * the limiter is not a way to tell them apart.</p>
 *
 * <p>No timer and no thread (gate H24): a window is closed when it is next looked at,
 * and closed windows are dropped when the table has grown.</p>
 */
public final class Ts43RateLimiter {

    /** Table size above which closed windows are dropped on the next call. */
    private static final int SWEEP_ABOVE = 1024;

    /** Requests whose source address could not be read share this one budget. */
    private static final String UNKNOWN_SOURCE = "?";

    private static final class Window {
        private long startMs;
        private int used;
    }

    private final int perIdentity;
    private final int perSource;
    private final long windowMs;
    private final LongSupplier clockMs;
    private final Map<String, Window> windows = new HashMap<>();

    /**
     * @param perIdentity   vector fetches one subscriber identity may cause per window; 0 = not limited
     * @param perSource     vector fetches one source address may cause per window; 0 = not limited
     * @param windowSeconds length of the window
     */
    public Ts43RateLimiter(int perIdentity, int perSource, long windowSeconds, LongSupplier clockMs) {
        if (perIdentity < 0 || perSource < 0 || windowSeconds <= 0) {
            throw new IllegalArgumentException("limits must be 0 or more and the window positive");
        }
        this.perIdentity = perIdentity;
        this.perSource = perSource;
        this.windowMs = windowSeconds * 1000L;
        this.clockMs = clockMs;
    }

    /**
     * Ask for one vector fetch.
     *
     * @param identity the subscriber identity of the request (its IMSI digits)
     * @param source   the address the request came from; null when it could not be read
     * @return 0 when the fetch may go ahead — it is then counted against both budgets —
     *         or the whole seconds to wait until the exhausted window ends; a refusal
     *         counts against neither
     */
    public synchronized long acquire(String identity, String source) {
        long now = clockMs.getAsLong();
        if (windows.size() > SWEEP_ABOVE) {
            windows.values().removeIf(w -> now - w.startMs >= windowMs);
        }
        String sourceKey = "s|" + (source == null || source.isBlank() ? UNKNOWN_SOURCE : source);
        String identityKey = "i|" + identity;
        long wait = Math.max(perSource > 0 ? waitFor(sourceKey, perSource, now) : 0,
                perIdentity > 0 ? waitFor(identityKey, perIdentity, now) : 0);
        if (wait > 0) {
            return wait;
        }
        if (perSource > 0) {
            windows.get(sourceKey).used++;
        }
        if (perIdentity > 0) {
            windows.get(identityKey).used++;
        }
        return 0;
    }

    /** Budgets currently tracked. */
    public synchronized int tracked() {
        return windows.size();
    }

    /** Seconds until the window of {@code key} ends when it is exhausted, else 0. */
    private long waitFor(String key, int limit, long now) {
        Window window = windows.computeIfAbsent(key, k -> {
            Window fresh = new Window();
            fresh.startMs = now;
            return fresh;
        });
        if (now - window.startMs >= windowMs) {
            window.startMs = now;
            window.used = 0;
        }
        if (window.used < limit) {
            return 0;
        }
        return Math.max(1, (window.startMs + windowMs - now + 999L) / 1000L);
    }
}
