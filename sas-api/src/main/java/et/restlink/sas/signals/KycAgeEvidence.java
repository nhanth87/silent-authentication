/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

/** The operator's answer: {@code ageCheck} is "true", "false" or "not_available". */
public record KycAgeEvidence(String ageCheck, Boolean verifiedStatus, Integer identityMatchScore,
                             String contentLock, String parentalControl) {
}
