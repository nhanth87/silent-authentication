/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

/** Request and response bodies of the two Device Location APIs (CAMARA DeviceLocation r4.3). */
public final class LocationRequests {

    private LocationRequests() {
    }

    /** {@code Device}: identifiers kept raw so an unsupported one can be told from a malformed one. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Device(String phoneNumber, Object ipv4Address, Object ipv6Address, String networkAccessIdentifier) {

        boolean empty() {
            return phoneNumber == null && ipv4Address == null && ipv6Address == null
                    && networkAccessIdentifier == null;
        }

        boolean onlyUnsupported() {
            return phoneNumber == null && (ipv4Address != null || ipv6Address != null
                    || networkAccessIdentifier != null);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Point(Double latitude, Double longitude) {
    }

    /** {@code Area}/{@code Circle}; the polygon of retrieval is only ever an answer shape, never a request. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Area(String areaType, Point center, Double radius) {
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record RetrieveRequest(Device device, Object maxAge, Object maxSurface) {
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record VerifyRequest(Device device, Area area, Object maxAge) {
    }

    /** {@code Location}. {@code device} is only returned when the request named one. */
    public record Location(String lastLocationTime, Area area,
                           @JsonInclude(JsonInclude.Include.NON_NULL) Device device) {
    }

    /** {@code VerifyLocationResponse}. */
    public record Verification(String verificationResult, String lastLocationTime,
                               @JsonInclude(JsonInclude.Include.NON_NULL) Integer matchRate,
                               @JsonInclude(JsonInclude.Include.NON_NULL) Device device) {
    }
}
