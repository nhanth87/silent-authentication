/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

/**
 * Port from the CAMARA fraud-signal surfaces of the gateway (Device Swap, Call Forwarding
 * Signal, Number Recycling, KYC Tenure) into the entitlement server. Each answer comes from
 * one exposure operation of sas-ecs; the gateway itself signals nothing and keeps nothing.
 *
 * <p>Fail-closed contract: an adapter answers "no evidence" for every failure on the way
 * (unknown number, no source wired, refusal, timeout), and the resources answer that as
 * {@code 404 IDENTIFIER_NOT_FOUND}. No failure is ever turned into a reassuring answer
 * ({@code swapped:false}, {@code active:false}, {@code phoneNumberRecycled:false}).</p>
 */
public interface NetworkSignalPort {

    /** Device change of the number (sas-ecs {@code /device-change/retrieve}). */
    ChangeEvidence deviceChange(String msisdnE164);

    /** Forwarding services of the number (sas-ecs {@code /call-forwarding/retrieve}). */
    ForwardingEvidence callForwarding(String msisdnE164);

    /** Subscription history of the number (sas-ecs {@code /subscription/retrieve}); null = none. */
    SubscriptionEvidence subscription(String msisdnE164);

    /** The area the network locates the number in (sas-ecs {@code /location/retrieve}); null = none. */
    default AreaEvidence location(String msisdnE164) {
        return null;
    }

    /** The contract holder's age check (sas-ecs {@code /kyc-age/verify}); null = no evidence. */
    default KycAgeEvidence kycAge(String msisdnE164, KycAgeQuery query) {
        return null;
    }

    /** A port that knows nothing: every answer is "no evidence". */
    NetworkSignalPort NONE = new NetworkSignalPort() {
        @Override
        public ChangeEvidence deviceChange(String msisdnE164) {
            return ChangeEvidence.noEvidence();
        }

        @Override
        public ForwardingEvidence callForwarding(String msisdnE164) {
            return ForwardingEvidence.none();
        }

        @Override
        public SubscriptionEvidence subscription(String msisdnE164) {
            return null;
        }
    };
}
