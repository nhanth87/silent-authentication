/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The area the network locates a subscriber in: a circle around the serving cell site
 * (layered ADR R8, revised in exposure 1.3.0). The cell identity itself — ECGI, CGI, LAC —
 * never leaves sas-ecs; only the area it maps to does.
 *
 * @param latitude         centre, degrees, -90..90
 * @param longitude        centre, degrees, -180..180
 * @param radius           metres, at least 1
 * @param lastLocationTime when the network last located the device (RFC 3339)
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record LocationAreaInfo(String msisdn, double latitude, double longitude, double radius,
                               String lastLocationTime, String eventTime, String evidenceSource) {
}
