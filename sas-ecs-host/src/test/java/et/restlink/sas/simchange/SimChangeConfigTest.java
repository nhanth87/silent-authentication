/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simchange;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A SIM-change setting outside the contract fails the boot; it never falls back to a mode. */
class SimChangeConfigTest {

    private static String refused(String source, double ratio, int recentHours, int oldDays) {
        return assertThrows(IllegalStateException.class,
                () -> SimChangeConfig.check(source, ratio, recentHours, oldDays)).getMessage();
    }

    @Test
    void theDefaultsAndBothSourcesAreAccepted() {
        assertDoesNotThrow(() -> SimChangeConfig.check("lab", 0.5, 1, 30));
        assertDoesNotThrow(() -> SimChangeConfig.check("test-random", 0.0, 1, 1));
        assertDoesNotThrow(() -> SimChangeConfig.check("test-random", 1.0, 240, 3650));
    }

    @Test
    void sourceIsTrimmedAndCaseInsensitive() {
        assertEquals("lab", SimChangeConfig.normalize(" LAB "));
        assertEquals("test-random", SimChangeConfig.normalize("Test-Random"));
        assertEquals("", SimChangeConfig.normalize(null));
    }

    @Test
    void anUnknownSourceFailsTheBootAndNamesTheProperty() {
        for (String source : new String[] {"random", "test_random", "live", "", null}) {
            String why = refused(source, 0.5, 1, 30);
            assertTrue(why.contains("sas.ecs.sim-change.source"), why);
        }
    }

    @Test
    void imsiHistoryJoinsTheOrderAfterTheOperatorRecords() {
        assertDoesNotThrow(() -> SimChangeConfig.check("imsi-history", 0.5, 1, 30));
        assertDoesNotThrow(() -> SimChangeConfig.check("lab, imsi-history", 0.5, 1, 30));
        assertEquals(java.util.List.of("lab", "imsi-history"), SimChangeConfig.order(" LAB ,Imsi-History"));
        assertEquals(java.util.List.of("lab"), SimChangeConfig.order("lab"));
    }

    @Test
    void anOrderThatHidesTheOperatorRecordsOrMixesTestDataFailsTheBoot() {
        for (String source : new String[] {"imsi-history,lab", "lab,lab", "test-random,imsi-history",
                "lab,test-random", "lab,", ",imsi-history", "lab,imsi"}) {
            String why = refused(source, 0.5, 1, 30);
            assertTrue(why.contains("sas.ecs.sim-change.source"), source + ": " + why);
        }
    }

    @Test
    void aRatioOutsideZeroToOneFailsTheBoot() {
        for (double ratio : new double[] {-0.1, 1.1, Double.NaN}) {
            String why = refused("lab", ratio, 1, 30);
            assertTrue(why.contains("sas.ecs.sim-change.test-random.swapped-ratio"), why);
        }
    }

    @Test
    void hoursAndDaysBelowOneFailTheBoot() {
        for (int bad : new int[] {0, -1}) {
            assertTrue(refused("test-random", 0.5, bad, 30)
                    .contains("sas.ecs.sim-change.test-random.recent-hours"));
            assertTrue(refused("test-random", 0.5, 1, bad)
                    .contains("sas.ecs.sim-change.test-random.old-days"));
        }
    }
}
