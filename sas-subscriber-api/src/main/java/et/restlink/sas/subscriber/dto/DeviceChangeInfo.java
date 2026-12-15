/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.subscriber.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * What the operator observed about the device behind a number (contract 1.2.0). Exactly
 * one of the two dates:
 *
 * <ul>
 *   <li>{@code latestDeviceChange} — the device (IMEI TAC+SNR) changed; this is when the
 *       current one was first seen;</li>
 *   <li>{@code monitoredSince} — only the current device was ever seen, since then.</li>
 * </ul>
 *
 * <p>The IMEI itself is never part of the answer. "Nothing can be said" is the
 * {@code NO_EVIDENCE} problem, not a shape of this record.</p>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DeviceChangeInfo(String msisdn, String latestDeviceChange, String monitoredSince,
                               String eventTime, String evidenceSource) {

    /** The device changed; the current one was first seen at {@code since}. */
    public static DeviceChangeInfo changed(String msisdn, String since, String eventTime, String evidenceSource) {
        return new DeviceChangeInfo(msisdn, since, null, eventTime, evidenceSource);
    }

    /** No change observed since {@code since}. */
    public static DeviceChangeInfo monitored(String msisdn, String since, String eventTime, String evidenceSource) {
        return new DeviceChangeInfo(msisdn, null, since, eventTime, evidenceSource);
    }
}
