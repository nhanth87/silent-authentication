/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * The call-forwarding state of a number (contract 1.2.0): one entry per service the
 * operator reported. A service without an entry was not reported and is never "inactive".
 * No reported service at all is the {@code NO_EVIDENCE} problem, not an empty list.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CallForwardingInfo(String msisdn, List<CallForwarding> forwardings, String eventTime,
                                 String evidenceSource) {
}
