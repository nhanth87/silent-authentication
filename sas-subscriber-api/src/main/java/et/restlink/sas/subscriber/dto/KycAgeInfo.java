/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Answer of {@code /kyc-age/verify}. {@code ageCheck} is {@code "true"}, {@code "false"} or
 * {@code "not_available"}; with {@code not_available} no {@code verifiedStatus} and no
 * {@code identityMatchScore} are sent. {@code contentLock} / {@code parentalControl} are only
 * present when asked for.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record KycAgeInfo(String ageCheck, Boolean verifiedStatus, Integer identityMatchScore,
                         String contentLock, String parentalControl, String eventTime, String evidenceSource) {
}
