/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

/** The KYC Age Verification request for one subscriber; the attributes are never logged. */
public record KycAgeQuery(int ageThreshold, String idDocument, String name, String givenName, String familyName,
                          String middleNames, String familyNameAtBirth, String birthdate, String email,
                          boolean includeContentLock, boolean includeParentalControl) {
}
