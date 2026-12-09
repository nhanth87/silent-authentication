/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simswap;

import java.time.Instant;
import java.util.Objects;

/**
 * What the evidence source says about the SIM behind a phone number. Three answers, kept
 * apart on purpose:
 *
 * <ul>
 *   <li>{@link State#NO_EVIDENCE} — nothing can be said (unknown number, no source wired,
 *       a refusal, a timeout). Fail closed: {@code 404 IDENTIFIER_NOT_FOUND}, never
 *       "not swapped".</li>
 *   <li>{@link State#SIM_BOUND} — the SIM now serving the number was bound to it at
 *       {@link #at()}: the latest SIM swap, or the SIM activation when it was never swapped
 *       (CAMARA sim-swap v2.2.0, API functionality: a first activation is a SIM change
 *       too).</li>
 *   <li>{@link State#NO_SIM} — the operator knows the number and no SIM was ever bound to
 *       it. An explicit answer of the evidence source, not an absence of one.</li>
 * </ul>
 */
public record SimChangeEvidence(State state, Instant at) {

    public enum State { NO_EVIDENCE, SIM_BOUND, NO_SIM }

    public SimChangeEvidence {
        Objects.requireNonNull(state, "state");
        if ((state == State.SIM_BOUND) != (at != null)) {
            throw new IllegalArgumentException("a timestamp belongs to SIM_BOUND, and only to it");
        }
    }

    public static SimChangeEvidence noEvidence() {
        return new SimChangeEvidence(State.NO_EVIDENCE, null);
    }

    public static SimChangeEvidence boundSince(Instant at) {
        return new SimChangeEvidence(State.SIM_BOUND, Objects.requireNonNull(at, "at"));
    }

    public static SimChangeEvidence neverAssociated() {
        return new SimChangeEvidence(State.NO_SIM, null);
    }
}
