/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.signals.LocationRequests.Device;

import jakarta.ws.rs.core.Response;

/** What both Device Location resources share: the device, the integer limits, the circle. */
abstract class LocationSupport extends SignalResource {

    static final String CODE_UNSUPPORTED_IDENTIFIER = "UNSUPPORTED_IDENTIFIER";
    static final long INT32_MAX = 2147483647L;

    /** A rejection for a {@code device} the gateway cannot work with, or null. */
    Response deviceProblem(Device device, String correlator) {
        if (device == null) {
            return null;
        }
        if (device.empty()) {
            return error(400, CODE_INVALID_ARGUMENT, "device needs at least one identifier", correlator);
        }
        if (device.onlyUnsupported()) {
            return error(422, CODE_UNSUPPORTED_IDENTIFIER,
                    "only phoneNumber is supported as a device identifier", correlator);
        }
        return null;
    }

    static String devicePhone(Device device) {
        return device == null ? null : device.phoneNumber();
    }

    /** Device echoed in the answer: only the identifier the call used. */
    static Device echo(Device device) {
        return device == null || device.phoneNumber() == null ? null : new Device(device.phoneNumber(), null, null, null);
    }

    /** {@code maxAge} / {@code maxSurface}: a JSON integer in [min, 2147483647], else null. */
    static Long limit(Object json, long min) {
        Long value = integral(json);
        return value == null || value < min || value > INT32_MAX ? null : value;
    }
}
