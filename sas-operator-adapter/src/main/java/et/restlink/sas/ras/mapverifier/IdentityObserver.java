/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

/**
 * Receives one identity the own HLR reported for a number — an IMSI from MAP SendIMSI or
 * the TAC+SNR of an IMEI from MAP any-time interrogation — so the entitlement server can
 * keep its history. Called on the signalling thread, before the waiting caller is
 * completed; an implementation must be quick and must never throw back into the stack
 * (an exception is caught and logged by the caller).
 *
 * <p>The identity never leaves the entitlement server: it is neither logged nor
 * returned on any API.</p>
 */
@FunctionalInterface
public interface IdentityObserver {

    /**
     * @param msisdnE164 the number the question was about, E.164 with '+'
     * @param identity   the reported identity, digits only
     */
    void observed(String msisdnE164, String identity);
}
