/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * {@code POST /kyc-age/verify}: the CAMARA KYC Age Verification request, for one subscriber.
 * The optional identity attributes are compared by sas-ecs with what the operator holds; none
 * of them is ever logged or echoed.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record KycAgeReq(String afId, String msisdn, Integer ageThreshold, String idDocument, String name,
                        String givenName, String familyName, String middleNames, String familyNameAtBirth,
                        String birthdate, String email, Boolean includeContentLock,
                        Boolean includeParentalControl) {
}
