/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * One call-forwarding service the operator reported: {@code type} is one of
 * UNCONDITIONAL, BUSY, NO_REPLY, NOT_REACHABLE; {@code active} is its state. The
 * forwarded-to number is never part of the answer.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CallForwarding(String type, Boolean active) {
}
