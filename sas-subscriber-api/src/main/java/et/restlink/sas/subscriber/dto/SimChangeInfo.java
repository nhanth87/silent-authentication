/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * What the operator knows about the SIM behind a number, and where the evidence came from
 * (internal). Two shapes, and only these two:
 *
 * <ul>
 *   <li>a SIM is bound — {@code latestSimChange} says since when (the latest SIM swap, or
 *       the SIM activation when it was never swapped); {@code simAssociated} is absent or
 *       {@code true};</li>
 *   <li>the number is known and no SIM was ever bound to it — {@code simAssociated} is
 *       {@code false} and there is no {@code latestSimChange}.</li>
 * </ul>
 *
 * <p>"Nothing can be said" is not a shape of this answer: it is the {@code NO_EVIDENCE}
 * problem.</p>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SimChangeInfo(String msisdn, String latestSimChange, String eventTime, String evidenceSource,
                            Boolean simAssociated) {

    /** A bound SIM: the shape of contract v1.0.0. */
    public SimChangeInfo(String msisdn, String latestSimChange, String eventTime, String evidenceSource) {
        this(msisdn, latestSimChange, eventTime, evidenceSource, null);
    }

    /** The number is known and no SIM was ever bound to it. */
    public static SimChangeInfo noSim(String msisdn, String eventTime, String evidenceSource) {
        return new SimChangeInfo(msisdn, null, eventTime, evidenceSource, Boolean.FALSE);
    }
}
