/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

/**
 * How one gsmSCF interrogation of the own HLR ended. Only {@link #ANSWERED} carries
 * evidence; every other value is a fail-closed ending.
 */
public enum MapOutcome {
    /** The HLR returned a result component. */
    ANSWERED,
    /** The HLR returned an error component (a MAP user error, see {@link MapUserError}). */
    REFUSED,
    /** No answer within the MAP budget; the dialog was aborted. */
    TIMEOUT,
    /** Rejected, aborted, not sent, or the transport is not configured. */
    FAILED
}
