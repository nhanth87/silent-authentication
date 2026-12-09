/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The limits in front of the vector source: every authentication vector moves the
 * subscriber's sequence number in the AuC, so the number of fetches one subscriber
 * identity and one source address can cause is bounded before the fetch.
 */
class Ts43RateLimiterTest {

    private final AtomicLong now = new AtomicLong(1_000_000L);
    private final Ts43RateLimiter limiter = new Ts43RateLimiter(3, 5, 60, now::get);

    @Test
    void oneSubscriberIdentityGetsItsShareAndNoMore() {
        for (int i = 0; i < 3; i++) {
            assertEquals(0, limiter.acquire("636010000000001", "10.0.0." + i), "fetch " + i);
        }
        long wait = limiter.acquire("636010000000001", "10.0.0.9");
        assertEquals(60, wait, "refused until the window ends");
        assertEquals(0, limiter.acquire("636010000000002", "10.0.0.9"), "another subscriber is not affected");
    }

    @Test
    void oneSourceAddressGetsItsShareAndNoMore() {
        for (int i = 0; i < 5; i++) {
            assertEquals(0, limiter.acquire("63601000000000" + i, "192.0.2.1"));
        }
        assertTrue(limiter.acquire("636010000000009", "192.0.2.1") > 0);
        assertEquals(0, limiter.acquire("636010000000009", "192.0.2.2"),
                "a refusal for the address did not use up the subscriber's share");
    }

    @Test
    void theWindowEndsAndTheWaitShrinksWithIt() {
        for (int i = 0; i < 3; i++) {
            limiter.acquire("636010000000001", "a");
        }
        now.addAndGet(45_000L);
        assertEquals(15, limiter.acquire("636010000000001", "a"));
        now.addAndGet(15_000L);
        assertEquals(0, limiter.acquire("636010000000001", "a"), "a new window");
    }

    @Test
    void anUnknownSourceIsOneSource() {
        for (int i = 0; i < 5; i++) {
            assertEquals(0, limiter.acquire("63601000000001" + i, null));
        }
        assertTrue(limiter.acquire("636010000000019", null) > 0,
                "requests without a readable address share one budget, they do not escape it");
    }

    @Test
    void oldWindowsAreForgottenWithoutATimer() {
        for (int i = 0; i < 2000; i++) {
            limiter.acquire("6360100" + String.format("%08d", i), "198.51.100." + (i % 250));
        }
        now.addAndGet(61_000L);
        limiter.acquire("636010000000001", "a");
        assertTrue(limiter.tracked() < 100, "tracked " + limiter.tracked());
    }

    @Test
    void aLimitOfZeroTurnsOneDimensionOff() {
        Ts43RateLimiter perSourceOnly = new Ts43RateLimiter(0, 2, 60, now::get);
        assertEquals(0, perSourceOnly.acquire("636010000000001", "a"));
        assertEquals(0, perSourceOnly.acquire("636010000000001", "a"));
        assertTrue(perSourceOnly.acquire("636010000000001", "a") > 0);
    }
}
