/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * The forwarding services the HLR reported, each active or not. A service the HLR did not
 * report is absent from the map: its state is unknown, never "inactive".
 */
public record ForwardingEvidence(Map<Forwarding, Boolean> services) {

    public ForwardingEvidence {
        EnumMap<Forwarding, Boolean> copy = new EnumMap<>(Forwarding.class);
        if (services != null) {
            services.forEach((k, v) -> {
                if (k != null && v != null) {
                    copy.put(k, v);
                }
            });
        }
        services = Collections.unmodifiableMap(copy);
    }

    public static ForwardingEvidence none() {
        return new ForwardingEvidence(Map.of());
    }

    /** True when the HLR reported nothing. */
    public boolean empty() {
        return services.isEmpty();
    }

    /** Active, inactive, or {@code null} when the HLR did not report the service. */
    public Boolean active(Forwarding service) {
        return services.get(service);
    }

    /** True when all four services were reported. */
    public boolean complete() {
        return services.size() == Forwarding.values().length;
    }
}
