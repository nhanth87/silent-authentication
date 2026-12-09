/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simchange;

import jakarta.enterprise.context.ApplicationScoped;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.Locale;

/**
 * Where sas-ecs takes SIM-change evidence from. {@code lab} (default) reads the in-memory
 * lab backends and has no evidence on a live transport; {@code test-random} answers a
 * random date and is for test deployments only (see {@link RandomTestSimChangeSource}).
 *
 * <p>A value outside the contract fails the boot: there is no silent fallback to either
 * mode, in either direction.</p>
 */
@ApplicationScoped
public class SimChangeConfig {

    public static final String SOURCE = "sas.ecs.sim-change.source";
    public static final String SWAPPED_RATIO = "sas.ecs.sim-change.test-random.swapped-ratio";
    public static final String RECENT_HOURS = "sas.ecs.sim-change.test-random.recent-hours";
    public static final String OLD_DAYS = "sas.ecs.sim-change.test-random.old-days";

    public static final String SOURCE_LAB = "lab";
    public static final String SOURCE_TEST_RANDOM = "test-random";

    @ConfigProperty(name = SOURCE, defaultValue = SOURCE_LAB)
    String source;

    /** Share of lookups answered "changed recently", 0.0–1.0. */
    @ConfigProperty(name = SWAPPED_RATIO, defaultValue = "0.5")
    double swappedRatio;

    /** Age of a "changed recently" answer. */
    @ConfigProperty(name = RECENT_HOURS, defaultValue = "1")
    int recentHours;

    /** Age of a "changed long ago" answer. */
    @ConfigProperty(name = OLD_DAYS, defaultValue = "30")
    int oldDays;

    /** {@code lab} or {@code test-random}, trimmed and lower-cased; anything else as given. */
    public String source() {
        return normalize(source);
    }

    public double swappedRatio() {
        return swappedRatio;
    }

    public int recentHours() {
        return recentHours;
    }

    public int oldDays() {
        return oldDays;
    }

    /** Refuses the boot on any value outside the contract, whichever source is selected. */
    public void validate() {
        check(source, swappedRatio, recentHours, oldDays);
    }

    public static String normalize(String source) {
        return source == null ? "" : source.trim().toLowerCase(Locale.ROOT);
    }

    /** @throws IllegalStateException naming the offending property */
    public static void check(String source, double swappedRatio, int recentHours, int oldDays) {
        String normalized = normalize(source);
        if (!SOURCE_LAB.equals(normalized) && !SOURCE_TEST_RANDOM.equals(normalized)) {
            throw new IllegalStateException(SOURCE + "='" + source + "' is not a SIM-change source: "
                    + "use " + SOURCE_LAB + " or " + SOURCE_TEST_RANDOM + " (test deployments only)");
        }
        // Written so that NaN is refused as well.
        if (!(swappedRatio >= 0.0 && swappedRatio <= 1.0)) {
            throw new IllegalStateException(SWAPPED_RATIO + "=" + swappedRatio + " must be in [0.0, 1.0]");
        }
        if (recentHours < 1) {
            throw new IllegalStateException(RECENT_HOURS + "=" + recentHours + " must be >= 1");
        }
        if (oldDays < 1) {
            throw new IllegalStateException(OLD_DAYS + "=" + oldDays + " must be >= 1");
        }
    }
}
