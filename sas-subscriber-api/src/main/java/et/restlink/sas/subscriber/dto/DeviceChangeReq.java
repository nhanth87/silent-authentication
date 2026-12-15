/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/** RetrieveDeviceChange request (vendor extension, contract 1.2.0). */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DeviceChangeReq(String afId, String msisdn) {
}
