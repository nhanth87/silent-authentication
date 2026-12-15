/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import java.time.Instant;

/** Where the network locates a subscriber: a circle (degrees, metres) and when it last did. */
public record AreaEvidence(double latitude, double longitude, double radius, Instant lastLocationTime) {
}
