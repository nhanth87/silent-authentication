/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

/** Shared read of the subscription record for Number Recycling and KYC Tenure. */
final class SubscriptionResources {

    private SubscriptionResources() {
    }

    static SubscriptionEvidence read(NetworkSignalPort signals, String msisdn, org.apache.logging.log4j.Logger log) {
        try {
            return signals == null ? null : signals.subscription(msisdn);
        } catch (RuntimeException e) {
            log.error("[SAS] subscription evidence lookup failed — failing closed", e);
            return null;
        }
    }
}
