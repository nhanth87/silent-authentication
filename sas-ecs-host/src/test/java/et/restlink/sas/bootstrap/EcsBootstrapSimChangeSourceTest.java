/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.bootstrap;

import et.restlink.sas.exposure.ExposureConfig;
import et.restlink.sas.sbbs.SubscriberSbb;
import et.restlink.sas.simchange.RandomTestSimChangeSource;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which SIM-change evidence source the bootstrap wires for a configured value. */
class EcsBootstrapSimChangeSourceTest {

    private static final SubscriberSbb.SimChangeSource LAB = msisdn -> Optional.empty();

    @Test
    void labIsTheLabFunctionItself() {
        assertSame(LAB, EcsBootstrap.simChangeSource("lab", LAB, 0.5, 1, 30));
        assertSame(LAB, EcsBootstrap.simChangeSource(" LAB ", LAB, 0.5, 1, 30));
    }

    @Test
    void imsiHistoryLeavesTheLabRecordsFirstAndIsNotASynchronousSource() {
        assertSame(LAB, EcsBootstrap.simChangeSource("lab,imsi-history", LAB, 0.5, 1, 30));
        SubscriberSbb.SimChangeSource none = EcsBootstrap.simChangeSource("imsi-history", LAB, 0.5, 1, 30);
        assertTrue(none != LAB, "without lab in the order the lab records are not read");
        assertEquals(Optional.empty(), none.latest("+251911111111"));
        assertTrue(EcsBootstrap.usesImsiHistory("lab,imsi-history"));
        assertTrue(!EcsBootstrap.usesImsiHistory("lab"));
    }

    @Test
    void testRandomIsTheRandomSourceWithTheConfiguredAges() {
        SubscriberSbb.SimChangeSource old = EcsBootstrap.simChangeSource("test-random", LAB, 0.0, 2, 7);
        assertInstanceOf(RandomTestSimChangeSource.class, old);
        Instant before = Instant.now();
        SubscriberSbb.SimChange change = old.latest("+251900000000").orElseThrow();
        Instant after = Instant.now();
        assertEquals(RandomTestSimChangeSource.EVIDENCE_SOURCE, change.evidenceSource());
        assertTrue(!change.at().isBefore(before.minus(Duration.ofDays(7)))
                && !change.at().isAfter(after.minus(Duration.ofDays(7))), "ratio 0 -> now - old-days");

        SubscriberSbb.SimChangeSource recent = EcsBootstrap.simChangeSource("test-random", LAB, 1.0, 2, 7);
        before = Instant.now();
        change = recent.latest("+251900000000").orElseThrow();
        after = Instant.now();
        assertTrue(!change.at().isBefore(before.minus(Duration.ofHours(2)))
                && !change.at().isAfter(after.minus(Duration.ofHours(2))), "ratio 1 -> now - recent-hours");
    }

    @Test
    void anyOtherValueThrowsInsteadOfFallingBack() {
        for (String source : new String[] {"random", "live", "test-random2", "", null}) {
            IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> EcsBootstrap.simChangeSource(source, LAB, 0.5, 1, 30), "source " + source);
            assertTrue(e.getMessage().contains("sas.ecs.sim-change.source"), e.getMessage());
        }
    }

    @Test
    void testRandomWithSettingsOutOfRangeThrows() {
        assertThrows(IllegalStateException.class,
                () -> EcsBootstrap.simChangeSource("test-random", LAB, 1.5, 1, 30));
        assertThrows(IllegalStateException.class,
                () -> EcsBootstrap.simChangeSource("test-random", LAB, 0.5, 0, 30));
        assertThrows(IllegalStateException.class,
                () -> EcsBootstrap.simChangeSource("test-random", LAB, 0.5, 1, 0));
    }

    /** Unchanged lab behaviour: no in-memory backend (a live transport) means no evidence. */
    @Test
    @SuppressWarnings("unchecked")
    void theLabFunctionWithoutABackendStillHasNoEvidence() throws Exception {
        EcsBootstrap bootstrap = new EcsBootstrap();
        bootstrap.exposureConfig = new ExposureConfig();
        Method lab = EcsBootstrap.class.getDeclaredMethod("labSimChange", String.class);
        lab.setAccessible(true);
        assertEquals(Optional.empty(), (Optional<SubscriberSbb.SimChange>) lab.invoke(bootstrap, "+251911111111"));
    }
}
