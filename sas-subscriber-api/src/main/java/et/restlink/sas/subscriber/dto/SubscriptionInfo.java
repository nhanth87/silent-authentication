/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The subscription record behind a number (contract 1.2.0), from the operator's
 * subscription-history source: since when the current holder is a subscriber (tenure),
 * since when the number is assigned to that holder (number recycling), the contract type
 * when known, and the start of the window the operator can evaluate. Dates are RFC 3339
 * full-dates.
 *
 * @param contractType PAYG, PAYM or BUSINESS; absent when the source does not say
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SubscriptionInfo(String msisdn, String subscriberSince, String numberAssignedSince,
                               String contractType, String evaluableFrom, String eventTime,
                               String evidenceSource) {
}
