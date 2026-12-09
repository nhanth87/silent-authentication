/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.bootstrap;

import et.restlink.sas.bootstrap.EcsBootstrap.LabSubscriber;
import et.restlink.sas.exposure.ExposureConfig;
import et.restlink.sas.ras.mapverifier.InMemoryMapVerifierBackend;
import et.restlink.sas.ras.s6averifier.InMemoryS6aVerifierBackend;
import et.restlink.sas.sbbs.SubscriberSbb;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The lab subscriber table ({@code sas.ecs.lab.subscribers-json}): what a row means, that a
 * table outside the format refuses the boot, and that it only ever feeds the in-memory lab
 * backends — a live transport never borrows it.
 */
class EcsBootstrapLabSubscribersTest {

    private static final String SWAPPED = "+251900000012";
    private static final String NEVER_SWAPPED = "+251900000300";
    private static final String NO_SIM = "+251900000999";

    private static final String TABLE = "["
            + "{\"msisdn\":\"" + SWAPPED + "\",\"imsi\":\"636010000000012\",\"hasSim\":true,"
            + "\"simChange\":{\"hoursAgo\":12},\"activation\":{\"hoursAgo\":5000}},"
            + "{\"msisdn\":\"" + NEVER_SWAPPED + "\",\"imsi\":\"636010000000300\",\"hasSim\":true,"
            + "\"simChange\":null,\"activation\":{\"hoursAgo\":300}},"
            + "{\"msisdn\":\"" + NO_SIM + "\",\"hasSim\":false}"
            + "]";

    // ---- the table -----------------------------------------------------------

    @Test
    void aRowSaysWhenTheServingSimWasBound() {
        List<LabSubscriber> rows = EcsBootstrap.parseLabSubscribers(TABLE);
        assertEquals(3, rows.size());
        long now = 1_800_000_000_000L;

        LabSubscriber swapped = rows.get(0);
        assertEquals(SWAPPED, swapped.msisdn());
        assertEquals("636010000000012", swapped.imsi());
        assertTrue(swapped.hasSim());
        assertEquals(now - Duration.ofHours(12).toMillis(), swapped.simBoundAtEpochMs(now), "the last swap");

        LabSubscriber neverSwapped = rows.get(1);
        assertEquals(now - Duration.ofHours(300).toMillis(), neverSwapped.simBoundAtEpochMs(now),
                "never swapped: the activation");

        assertFalse(rows.get(2).hasSim());
        assertEquals(NO_SIM, rows.get(2).msisdn());
    }

    @Test
    void noTableIsAnEmptyTable() {
        assertEquals(List.of(), EcsBootstrap.parseLabSubscribers(null));
        assertEquals(List.of(), EcsBootstrap.parseLabSubscribers("  "));
        assertEquals(List.of(), EcsBootstrap.parseLabSubscribers("[]"));
    }

    @Test
    void aTableOutsideTheFormatRefusesTheBoot() {
        String sim = "\"imsi\":\"636010000000012\",\"hasSim\":true,\"activation\":{\"hoursAgo\":300}";
        for (String bad : new String[] {
                "not json",
                "{\"msisdn\":\"" + SWAPPED + "\"}",                                              // not an array
                "[{\"msisdn\":\"0911\"," + sim + "}]",                                            // not E.164
                "[{" + sim + "}]",                                                               // no msisdn
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + ",\"note\":\"x\"}]",                  // unknown field
                "[{\"msisdn\":\"" + SWAPPED + "\",\"imsi\":\"636010000000012\",\"hasSim\":true}]", // no activation
                "[{\"msisdn\":\"" + SWAPPED + "\",\"hasSim\":true,\"activation\":{\"hoursAgo\":300}}]", // no imsi
                "[{\"msisdn\":\"" + SWAPPED + "\",\"imsi\":\"abc\",\"hasSim\":true,\"activation\":{\"hoursAgo\":300}}]",
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + ",\"simChange\":{\"hoursAgo\":301}}]", // swap before activation
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + ",\"simChange\":{\"hoursAgo\":-1}}]",
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + ",\"simChange\":{\"hoursAgo\":\"12\"}}]",
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + ",\"simChange\":{\"daysAgo\":1}}]",
                "[{\"msisdn\":\"" + NO_SIM + "\",\"hasSim\":false,\"imsi\":\"636010000000999\"}]", // a SIM-less row with a SIM
                "[{\"msisdn\":\"" + NO_SIM + "\",\"hasSim\":false,\"activation\":{\"hoursAgo\":1}}]",
                "[{\"msisdn\":\"" + NO_SIM + "\",\"hasSim\":\"no\"}]",
                "[{\"msisdn\":\"" + NO_SIM + "\"}]",                                             // hasSim is not optional
                "[{\"msisdn\":\"" + SWAPPED + "\"," + sim + "},{\"msisdn\":\"" + SWAPPED + "\",\"hasSim\":false}]",
        }) {
            IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> EcsBootstrap.parseLabSubscribers(bad), bad);
            assertTrue(e.getMessage().contains(EcsBootstrap.LAB_SUBSCRIBERS), e.getMessage());
            assertFalse(e.getMessage().contains("2519000000"), "no number in the message: " + e.getMessage());
            assertFalse(e.getMessage().contains("63601"), "no IMSI in the message: " + e.getMessage());
        }
    }

    // ---- what the SIM-change source answers ----------------------------------

    @Test
    void theLabBackendAnswersFromTheTable_overMap() throws Exception {
        EcsBootstrap bootstrap = bootstrap(false);
        InMemoryMapVerifierBackend map = new InMemoryMapVerifierBackend();
        set(bootstrap, "inMemoryMapBackend", map);
        bootstrap.seedLabSubscribers(map::seed);

        assertBoundAbout(Duration.ofHours(12), "LAB_HLR", labSimChange(bootstrap, SWAPPED));
        assertBoundAbout(Duration.ofHours(300), "LAB_HLR", labSimChange(bootstrap, NEVER_SWAPPED));
        SubscriberSbb.SimChange noSim = labSimChange(bootstrap, NO_SIM).orElseThrow();
        assertFalse(noSim.simBound(), "an explicit 'no SIM was ever bound'");
        assertEquals("LAB_HLR", noSim.evidenceSource());
        assertEquals(Optional.empty(), labSimChange(bootstrap, "+251900000001"), "a number outside the table");
    }

    @Test
    void theLabBackendAnswersFromTheTable_overS6a() throws Exception {
        EcsBootstrap bootstrap = bootstrap(true);
        InMemoryS6aVerifierBackend s6a = new InMemoryS6aVerifierBackend();
        set(bootstrap, "inMemoryS6aBackend", s6a);
        bootstrap.seedLabSubscribers(s6a::seed);

        assertBoundAbout(Duration.ofHours(12), "LAB_HSS", labSimChange(bootstrap, SWAPPED));
        assertFalse(labSimChange(bootstrap, NO_SIM).orElseThrow().simBound());
        assertEquals("LAB_HSS", labSimChange(bootstrap, NO_SIM).orElseThrow().evidenceSource());
    }

    /** A live transport holds no in-memory backend: the table is never borrowed, not even its SIM-less rows. */
    @Test
    void aLiveTransportNeverBorrowsTheTable() throws Exception {
        for (boolean viaS6a : new boolean[] {false, true}) {
            EcsBootstrap bootstrap = bootstrap(viaS6a);
            for (String msisdn : new String[] {SWAPPED, NEVER_SWAPPED, NO_SIM}) {
                assertEquals(Optional.empty(), labSimChange(bootstrap, msisdn), "viaS6a=" + viaS6a);
            }
        }
    }

    // ---- helpers -------------------------------------------------------------

    private static EcsBootstrap bootstrap(boolean viaS6a) throws Exception {
        EcsBootstrap bootstrap = new EcsBootstrap();
        ExposureConfig exposure = new ExposureConfig();
        Field via = ExposureConfig.class.getDeclaredField("monitoringVia");
        via.setAccessible(true);
        via.set(exposure, viaS6a ? "s6a" : "map");
        bootstrap.exposureConfig = exposure;
        bootstrap.useLabSubscribers(EcsBootstrap.parseLabSubscribers(TABLE));
        return bootstrap;
    }

    private static void set(Object target, String field, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    @SuppressWarnings("unchecked")
    private static Optional<SubscriberSbb.SimChange> labSimChange(EcsBootstrap bootstrap, String msisdn)
            throws Exception {
        Method lab = EcsBootstrap.class.getDeclaredMethod("labSimChange", String.class);
        lab.setAccessible(true);
        return (Optional<SubscriberSbb.SimChange>) lab.invoke(bootstrap, msisdn);
    }

    private static void assertBoundAbout(Duration ago, String source, Optional<SubscriberSbb.SimChange> answer) {
        SubscriberSbb.SimChange change = answer.orElseThrow();
        assertTrue(change.simBound());
        assertEquals(source, change.evidenceSource());
        Duration drift = Duration.between(change.at(), Instant.now().minus(ago)).abs();
        assertTrue(drift.compareTo(Duration.ofSeconds(30)) < 0, "bound " + ago + " ago, drift " + drift);
    }
}
