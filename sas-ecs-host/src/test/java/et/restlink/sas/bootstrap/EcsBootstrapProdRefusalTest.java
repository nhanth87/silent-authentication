/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.bootstrap;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the JVM itself refuses under the {@code prod} profile. The static preflight
 * (PRO-38, PRO-39, PRO-40) reads the profile files and the environment; a {@code -D}
 * flag on the command line is seen by neither, so the process checks what it actually
 * resolved before it starts anything.
 */
class EcsBootstrapProdRefusalTest {

    private static final String TABLE = "[{\"msisdn\":\"+251900000900\",\"hasSim\":false}]";

    private static void check(List<String> profiles, String simChangeSource, String labTable, boolean legacyShape) {
        EcsBootstrap.refuseLabFixturesUnderProd(profiles, simChangeSource, labTable, legacyShape);
    }

    @Test
    void theRandomSimChangeSourceRefusesAProdBoot() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> check(List.of("prod"), "test-random", null, false));
        assertTrue(e.getMessage().contains("sas.ecs.sim-change.source"), e.getMessage());
        assertTrue(e.getMessage().contains("prod"), e.getMessage());
        // The value is normalised the way the configuration reads it.
        assertThrows(IllegalStateException.class, () -> check(List.of("prod"), " Test-Random ", null, false));
    }

    @Test
    void aLabSubscriberTableRefusesAProdBoot() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> check(List.of("prod"), "lab", TABLE, false));
        assertTrue(e.getMessage().contains("sas.ecs.lab.subscribers-json"), e.getMessage());
        assertTrue(!e.getMessage().contains("251900000900"), "the table is not quoted");
        // Any content counts, valid or not: under prod the property must not be set.
        assertThrows(IllegalStateException.class, () -> check(List.of("prod"), "lab", "[]", false));
        assertThrows(IllegalStateException.class, () -> check(List.of("prod"), "lab", "nonsense", false));
    }

    @Test
    void theFormerTs43ShapeRefusesAProdBoot() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> check(List.of("prod"), "lab", null, true));
        assertTrue(e.getMessage().contains("sas.ecs.ts43.legacy-shape-enabled"), e.getMessage());
    }

    @Test
    void aCleanProdConfigurationBoots() {
        assertDoesNotThrow(() -> check(List.of("prod"), "lab", null, false));
        assertDoesNotThrow(() -> check(List.of("prod"), "lab", "  ", false));
        assertDoesNotThrow(() -> check(List.of("prod"), null, null, false));
    }

    @Test
    void prodAmongSeveralProfilesIsProd() {
        assertThrows(IllegalStateException.class, () -> check(List.of("extra", "prod"), "test-random", null, false));
        assertThrows(IllegalStateException.class, () -> check(List.of("PROD"), "lab", TABLE, false));
    }

    @Test
    void otherProfilesKeepTheirFixtures() {
        for (List<String> profiles : List.of(List.of("lab"), List.of("test"), List.of("dev"), List.<String>of())) {
            assertDoesNotThrow(() -> check(profiles, "test-random", TABLE, true), profiles.toString());
        }
        assertDoesNotThrow(() -> check(null, "test-random", TABLE, true));
    }
}
