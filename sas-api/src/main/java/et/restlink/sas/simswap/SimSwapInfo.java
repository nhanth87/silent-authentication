/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simswap;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.time.format.DateTimeFormatter;

/**
 * CAMARA SimSwap v2.2.0 {@code POST /sim-swap/v2/retrieve-date} response body
 * ({@code SimSwapInfo}, sim-swap.yaml r4.3 components/schemas).
 *
 * <p>{@code latestSimChange} is <em>required and nullable</em>: it is always on the wire,
 * as an RFC 3339 timestamp with a time zone (rendered as an ISO-8601 instant, {@code ...Z})
 * or as {@code null} when the date cannot be given — the change is older than the
 * operator's history window, or no SIM was ever bound to the number. {@code
 * monitoredPeriod} (days, 1..999) is optional and only sent with a {@code null} date that
 * the history window caused.</p>
 */
public record SimSwapInfo(
        @JsonInclude(JsonInclude.Include.ALWAYS) String latestSimChange,
        @JsonInclude(JsonInclude.Include.NON_NULL) Integer monitoredPeriod) {

    /** Render one evidence timestamp on the wire (UTC, RFC 3339 compatible). */
    public static SimSwapInfo of(Instant latestSimChange) {
        return new SimSwapInfo(DateTimeFormatter.ISO_INSTANT.format(latestSimChange), null);
    }

    /**
     * No date can be given.
     *
     * @param monitoredPeriod the operator's history window in days when that is the reason,
     *                        else {@code null}
     */
    public static SimSwapInfo withheld(Integer monitoredPeriod) {
        return new SimSwapInfo(null, monitoredPeriod);
    }
}
