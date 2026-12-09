/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simchange;

import et.restlink.sas.sbbs.SubscriberSbb;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.function.DoubleSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The test-deployment SIM-change source: one draw per lookup, dates from the injected clock. */
class RandomTestSimChangeSourceTest {

    private static final Instant NOW = Instant.parse("2026-12-07T09:00:00Z");
    private static final Duration RECENT = Duration.ofHours(1);
    private static final Duration OLD = Duration.ofDays(30);
    private static final Instant RECENT_DATE = Instant.parse("2026-12-07T08:00:00Z");
    private static final Instant OLD_DATE = Instant.parse("2026-11-07T09:00:00Z");

    /** Hands out the given draws in order; a draw past the end fails the test. */
    private static DoubleSupplier draws(double... values) {
        Deque<Double> queue = new ArrayDeque<>();
        for (double v : values) {
            queue.add(v);
        }
        return queue::remove;
    }

    private static RandomTestSimChangeSource source(double ratio, DoubleSupplier random) {
        return new RandomTestSimChangeSource(ratio, RECENT, OLD, random, () -> NOW);
    }

    private static Instant dateOf(RandomTestSimChangeSource source, String msisdn) {
        Optional<SubscriberSbb.SimChange> found = source.latest(msisdn);
        assertTrue(found.isPresent(), "always evidence, for any number");
        return found.get().at();
    }

    @Test
    void ratioZeroIsAlwaysTheOldDate() {
        RandomTestSimChangeSource source = source(0.0, draws(0.0, 0.25, 0.5, 0.999999));
        for (int i = 0; i < 4; i++) {
            assertEquals(OLD_DATE, dateOf(source, "+251911111111"));
        }
    }

    @Test
    void ratioOneIsAlwaysTheRecentDate() {
        RandomTestSimChangeSource source = source(1.0, draws(0.0, 0.25, 0.5, 0.999999));
        for (int i = 0; i < 4; i++) {
            assertEquals(RECENT_DATE, dateOf(source, "+251911111111"));
        }
    }

    @Test
    void aDrawBelowTheRatioIsRecentAndTheRatioItselfIsOld() {
        RandomTestSimChangeSource source = source(0.5, draws(0.49, 0.50, 0.51));
        assertEquals(List.of(RECENT_DATE, OLD_DATE, OLD_DATE), List.of(
                dateOf(source, "+251911111111"), dateOf(source, "+251911111111"),
                dateOf(source, "+251911111111")));
    }

    @Test
    void oneDrawPerLookupAndNoMemoryPerNumber() {
        int[] drawn = {0};
        double[] sequence = {0.1, 0.9, 0.1};
        RandomTestSimChangeSource source = source(0.5, () -> sequence[drawn[0]++]);
        assertEquals(RECENT_DATE, dateOf(source, "+251911111111"));
        assertEquals(OLD_DATE, dateOf(source, "+251911111111"), "same number, independent answer");
        assertEquals(RECENT_DATE, dateOf(source, "+251900000000"), "a number nobody seeded");
        assertEquals(3, drawn[0], "exactly one draw per lookup");
    }

    @Test
    void datesFollowTheInjectedClock() {
        Instant[] clock = {NOW};
        RandomTestSimChangeSource source = new RandomTestSimChangeSource(0.5, Duration.ofHours(3),
                Duration.ofDays(2), () -> 0.0, () -> clock[0]);
        assertEquals(Instant.parse("2026-12-07T06:00:00Z"), dateOf(source, "+251911111111"));
        clock[0] = Instant.parse("2027-01-01T00:00:00Z");
        assertEquals(Instant.parse("2026-12-31T21:00:00Z"), dateOf(source, "+251911111111"));
    }

    @Test
    void evidenceSourceIsTestRandom() {
        assertEquals("TEST_RANDOM", RandomTestSimChangeSource.EVIDENCE_SOURCE);
        RandomTestSimChangeSource source = source(0.5, draws(0.1, 0.9));
        assertEquals("TEST_RANDOM", source.latest("+251911111111").orElseThrow().evidenceSource());
        assertEquals("TEST_RANDOM", source.latest("+251911111111").orElseThrow().evidenceSource());
    }

    @Test
    void theDefaultRandomAndClockAnswerOneOfTheTwoDates() {
        Instant before = Instant.now();
        Instant at = dateOf(new RandomTestSimChangeSource(0.5, RECENT, OLD), "+251911111111");
        Instant after = Instant.now();
        boolean recent = !at.isBefore(before.minus(RECENT)) && !at.isAfter(after.minus(RECENT));
        boolean old = !at.isBefore(before.minus(OLD)) && !at.isAfter(after.minus(OLD));
        assertTrue(recent || old, "neither now-recent nor now-old: " + at);
    }

    @Test
    void anInvalidRatioIsRejected() {
        for (double ratio : new double[] {-0.01, 1.01, Double.NaN, Double.POSITIVE_INFINITY}) {
            assertThrows(IllegalArgumentException.class, () -> source(ratio, () -> 0.0), "ratio " + ratio);
        }
    }

    @Test
    void invalidDurationsAreRejected() {
        for (Duration bad : new Duration[] {Duration.ZERO, Duration.ofHours(-1)}) {
            assertThrows(IllegalArgumentException.class, () -> new RandomTestSimChangeSource(
                    0.5, bad, OLD, () -> 0.0, () -> NOW), "recent " + bad);
            assertThrows(IllegalArgumentException.class, () -> new RandomTestSimChangeSource(
                    0.5, RECENT, bad, () -> 0.0, () -> NOW), "old " + bad);
        }
        assertThrows(NullPointerException.class, () -> new RandomTestSimChangeSource(
                0.5, null, OLD, () -> 0.0, () -> NOW));
        assertThrows(NullPointerException.class, () -> new RandomTestSimChangeSource(
                0.5, RECENT, null, () -> 0.0, () -> NOW));
    }
}
