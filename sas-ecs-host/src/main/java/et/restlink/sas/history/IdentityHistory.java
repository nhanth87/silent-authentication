/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.history;

import java.time.Instant;
import java.util.Optional;

/**
 * The identities the own HLR reported for a number over time — the IMSI (SIM change) or
 * the IMEI TAC+SNR (device change) — as episodes: an episode starts when a reported identity
 * differs from the latest one and lasts while the same identity keeps being reported.
 *
 * <p>The identity is kept inside the entitlement server only; it is never logged and never
 * returned on an API.</p>
 */
public interface IdentityHistory {

    /** One identity, from the first to the last time it was reported for the number. */
    record Episode(String identity, Instant firstSeen, Instant lastSeen) {
    }

    /**
     * The current episode, and whether an earlier one exists — i.e. whether a different
     * identity was reported before the current one.
     */
    record Summary(Episode current, boolean changedBefore) {
    }

    /**
     * Records one report: extends the latest episode when the identity is the same, starts a
     * new one otherwise.
     *
     * @param msisdnE164 the number, E.164 with '+'
     * @param identity   the reported identity, digits only
     * @param at         when it was reported
     * @throws IllegalStateException when the store cannot be written (callers fail closed)
     */
    void observe(String msisdnE164, String identity, Instant at);

    /**
     * @return the current episode of the number, or empty when nothing was ever reported
     * @throws IllegalStateException when the store cannot be read (callers fail closed)
     */
    Optional<Summary> summary(String msisdnE164);
}
