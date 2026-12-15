/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * {@code POST /location/retrieve}. {@code maxAgeSeconds}: oldest acceptable location, in
 * seconds; absent = any age; 0 = a fresh interrogation (always the case here: every call
 * interrogates the own HLR).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record LocationReq(String afId, String msisdn, Integer maxAgeSeconds) {
}
