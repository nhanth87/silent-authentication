/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.VerificationEvidence;

import java.util.concurrent.CompletableFuture;

/**
 * Pluggable MAP/identity verifier backend.
 *
 * <p><strong>Which operation asks which node</strong> (3GPP TS 29.002): the entitlement
 * server acts as an operator-internal gsmSCF and asks the operator's OWN HLR with
 * MAP-ANY-TIME-INTERROGATION (clause 8.11.1: the gsmSCF asks the HLR; the HLR may
 * screen on the gsmSCF-Address, clause 8.11.1.3) and, for supplementary-service data,
 * MAP-ANY-TIME-SUBSCRIPTION-INTERROGATION (clause 8.11.3). MAP-PROVIDE-SUBSCRIBER-INFO is
 * not used: it asks the VLR/SGSN/MME and is sent BY the HLR (clause 8.11.2.1). SAI is not
 * used on this path either: it hands out authentication vectors and says nothing about a
 * SIM change.</p>
 *
 * <p><strong>FS.11:</strong> ATI arriving from interconnect is Category 1. This backend
 * only ever addresses the configured own-HLR global title, from the gsmSCF address the
 * operator registered on that HLR; it never answers an inbound ATI and it is never used
 * on the entitlement (auth-vector) path. See {@code docs/design/design-invariants.md}.</p>
 */
public interface MapVerifierBackend {

    /** Never-from-interconnect invariant — asserted by {@link InMemoryMapVerifierBackend}. */
    boolean NO_INTERCONNECT_ATI = true;

    /**
     * Produce verification evidence for a resolved subscriber.
     * The RA enforces the 2 s budget and aborts the dialog on timeout.
     */
    CompletableFuture<VerificationEvidence> verify(String msisdn,
                                                   String imsi,
                                                   AccessTech accessTech,
                                                   long nowMs);

    /**
     * One any-time interrogation of the own HLR for {@code msisdn} (location, subscriber
     * state, IMEI). A backend without that capability answers {@link AtiResult#failed()}.
     */
    default CompletableFuture<AtiResult> interrogate(String msisdn) {
        return CompletableFuture.completedFuture(AtiResult.failed());
    }

    /**
     * The call-forwarding state of {@code msisdn} from the own HLR. A backend without that
     * capability answers {@link ForwardingResult#failed()}.
     */
    default CompletableFuture<ForwardingResult> forwarding(String msisdn) {
        return CompletableFuture.completedFuture(ForwardingResult.failed());
    }
}
