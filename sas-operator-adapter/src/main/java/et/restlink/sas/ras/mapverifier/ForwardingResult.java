/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * The call-forwarding state the own HLR reported through MAP any-time subscription
 * interrogation (3GPP TS 29.002 clause 8.11.3), one entry per service it reported.
 *
 * <p>A service is reported when its answer carried CallForwardingData; it is active when
 * a forwarding feature of it has the "A bit" of its Ext-SS-Status set (clause 17.7.1:
 * octet 1 bit 1 is the A bit, bit 2 the R bit, bit 3 the P bit, bit 4 the Q bit; the
 * states themselves are those of TS 23.011). A service without an entry was not reported
 * and must never be read as inactive.</p>
 *
 * @param outcome  ANSWERED when every question was answered (some may report nothing)
 * @param reported service → active, in {@link ForwardingType} order
 * @param error    the MAP user error when REFUSED, else null
 */
public record ForwardingResult(MapOutcome outcome, Map<ForwardingType, Boolean> reported,
                               MapUserError error) {

    public ForwardingResult {
        EnumMap<ForwardingType, Boolean> copy = new EnumMap<>(ForwardingType.class);
        if (reported != null) {
            copy.putAll(reported);
        }
        reported = Collections.unmodifiableMap(copy);
    }

    public static ForwardingResult answered(Map<ForwardingType, Boolean> reported) {
        return new ForwardingResult(MapOutcome.ANSWERED, reported, null);
    }

    public static ForwardingResult refused(MapUserError error) {
        return new ForwardingResult(MapOutcome.REFUSED, Map.of(),
                error == null ? MapUserError.OTHER : error);
    }

    public static ForwardingResult timeout() {
        return new ForwardingResult(MapOutcome.TIMEOUT, Map.of(), null);
    }

    public static ForwardingResult failed() {
        return new ForwardingResult(MapOutcome.FAILED, Map.of(), null);
    }
}
