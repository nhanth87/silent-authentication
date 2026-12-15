/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.LocationEvidence;
import et.restlink.sas.model.VerificationEvidence;

/**
 * What one MAP any-time interrogation of the own HLR established (3GPP TS 29.002 clause
 * 8.11.1). The IMEI itself is not part of it: an answer that carries one is handed to the
 * {@link IdentityObserver} inside the adapter and only {@link #imeiReported} leaves it.
 *
 * @param outcome         how the dialog ended; anything but ANSWERED is no evidence
 * @param reachable       subscriberState is assumedIdle or camelBusy
 * @param locationPresent the answer carried locationInformation
 * @param location        location evidence metadata (age + serving PLMN), or null
 * @param imeiReported    the answer carried an IMEI
 * @param cell            the CGI the answer carried, for the location lookup inside sas-ecs only; null
 *                        when absent. Never leaves sas-ecs, never logged.
 * @param error           the MAP user error when REFUSED, else null
 */
public record AtiResult(MapOutcome outcome, boolean reachable, boolean locationPresent,
                        LocationEvidence location, boolean imeiReported, et.restlink.sas.model.CellIdentity cell,
                        MapUserError error) {

    /** Evidence protocol label of an answered interrogation. */
    public static final String PROTOCOL = "MAP:ATI";

    public static AtiResult answered(boolean reachable, boolean locationPresent,
                                     LocationEvidence location, boolean imeiReported) {
        return answered(reachable, locationPresent, location, imeiReported, null);
    }

    public static AtiResult answered(boolean reachable, boolean locationPresent,
                                     LocationEvidence location, boolean imeiReported,
                                     et.restlink.sas.model.CellIdentity cell) {
        return new AtiResult(MapOutcome.ANSWERED, reachable, locationPresent, location, imeiReported, cell, null);
    }

    public static AtiResult refused(MapUserError error) {
        return new AtiResult(MapOutcome.REFUSED, false, false, null, false, null,
                error == null ? MapUserError.OTHER : error);
    }

    public static AtiResult timeout() {
        return new AtiResult(MapOutcome.TIMEOUT, false, false, null, false, null, null);
    }

    public static AtiResult failed() {
        return new AtiResult(MapOutcome.FAILED, false, false, null, false, null, null);
    }

    public boolean answered() {
        return outcome == MapOutcome.ANSWERED;
    }

    /**
     * The verify-path evidence. ATI says nothing about a SIM change, so
     * {@code notSimSwapped} is always false here: that factor comes from the SIM-change
     * source of the entitlement server, never from this probe. A refusal keeps its MAP
     * user error in the protocol label ({@link MapUserError#protocol()}) so the caller can
     * tell an unknown subscriber from the HLR's gsmSCF screening.
     */
    public VerificationEvidence toEvidence() {
        return switch (outcome) {
            case ANSWERED -> VerificationEvidence.ok(reachable, false, locationPresent, PROTOCOL)
                    .withLocation(location);
            case REFUSED -> VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, error.protocol());
            case TIMEOUT -> VerificationEvidence.fail(FallbackReason.VERIFY_TIMEOUT, PROTOCOL);
            case FAILED -> VerificationEvidence.fail(FallbackReason.VERIFY_ERROR, PROTOCOL);
        };
    }
}
