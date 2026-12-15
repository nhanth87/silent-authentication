/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.location;

import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.Locale;

/**
 * Where sas-ecs takes the area of a cell from ({@code /location/retrieve}): {@code none} (the
 * default, and production until an operator cell database exists) answers {@code NO_EVIDENCE};
 * {@code lab} reads {@code sas.ecs.lab.location-json}, refused in production by preflight.
 * Any other value refuses the boot.
 */
@ApplicationScoped
public class LocationConfig {

    public static final String SOURCE = "sas.ecs.location.source";
    public static final String SOURCE_NONE = "none";
    public static final String SOURCE_LAB = "lab";

    @ConfigProperty(name = SOURCE, defaultValue = SOURCE_NONE)
    String source;

    public String source() {
        return normalize(source);
    }

    public void validate() {
        check(source);
    }

    public static String normalize(String source) {
        return source == null ? "" : source.trim().toLowerCase(Locale.ROOT);
    }

    /** @throws IllegalStateException naming the property */
    public static void check(String source) {
        String s = normalize(source);
        if (!SOURCE_NONE.equals(s) && !SOURCE_LAB.equals(s)) {
            throw new IllegalStateException(SOURCE + "='" + source + "' is not a location source: use "
                    + SOURCE_NONE + " or " + SOURCE_LAB);
        }
    }
}
