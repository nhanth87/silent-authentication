/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.time.format.DateTimeFormatter;

/** CAMARA Device Swap 1.1.0 bodies (device-swap.yaml r4.3 components/schemas). */
public final class DeviceSwapRequests {

    private DeviceSwapRequests() {
    }

    /** {@code CreateCheckDeviceSwap}: {@code maxAge} kept raw so the resource can type-check it. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Check(String phoneNumber, Object maxAge) {
    }

    /** {@code CreateDeviceSwapDate}. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record RetrieveDate(String phoneNumber) {
    }

    /** {@code CheckDeviceSwapInfo}. */
    public record CheckInfo(boolean swapped) {
    }

    /** {@code DeviceSwapInfo}: {@code latestDeviceChange} required and nullable. */
    public record Info(@JsonInclude(JsonInclude.Include.ALWAYS) String latestDeviceChange,
                       @JsonInclude(JsonInclude.Include.NON_NULL) Integer monitoredPeriod) {

        static Info of(Instant at) {
            return new Info(DateTimeFormatter.ISO_INSTANT.format(at), null);
        }

        static Info noChangeFor(int days) {
            return new Info(null, days);
        }
    }
}
