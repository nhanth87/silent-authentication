/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.mapverifier;

import java.util.Optional;

/**
 * The MAP user errors an any-time interrogation of the own HLR can end with.
 *
 * <p>Error lists: anyTimeInterrogation (operation code 71) may return systemFailure,
 * ati-NotAllowed, dataMissing, unexpectedDataValue and unknownSubscriber (3GPP TS 29.002
 * clause 8.11.1.3 and the operation definition in clause 17.6.1);
 * anyTimeSubscriptionInterrogation (code 62) adds atsi-NotAllowed, ss-NotAvailable,
 * informationNotAvailable and the provisioning errors (clause 8.11.3.3, clause 17.6.1).
 * The local error codes are those of clause 17.6.6.</p>
 *
 * <p>Every value is a fail-closed ending. The two "not allowed" errors are the HLR's
 * gsmSCF screening (clauses 8.11.1.3 and 8.11.3.3: the HLR may screen on the
 * gsmSCF-Address): the cure is an operator allow-list entry for
 * {@code sas.transport.map.gsmscf-address}, never a retry.</p>
 */
public enum MapUserError {
    UNKNOWN_SUBSCRIBER(1),
    SS_NOT_AVAILABLE(18),
    SYSTEM_FAILURE(34),
    DATA_MISSING(35),
    UNEXPECTED_DATA_VALUE(36),
    ATI_NOT_ALLOWED(49),
    ATSI_NOT_ALLOWED(60),
    INFORMATION_NOT_AVAILABLE(62),
    /** Any other code: still a refusal. */
    OTHER(-1);

    /** Prefix of the evidence protocol label of a refused interrogation. */
    public static final String PROTOCOL_PREFIX = "MAP:ATI-REFUSED:";

    private final int code;

    MapUserError(int code) {
        this.code = code;
    }

    /** The MAP local error code (TS 29.002 clause 17.6.6); -1 for {@link #OTHER}. */
    public int code() {
        return code;
    }

    /** @param errorCode the local error code of the returned error component, or null */
    public static MapUserError fromCode(Long errorCode) {
        if (errorCode != null) {
            for (MapUserError e : values()) {
                if (e.code == errorCode) {
                    return e;
                }
            }
        }
        return OTHER;
    }

    /** True for the HLR's gsmSCF screening (ati-NotAllowed, atsi-NotAllowed). */
    public boolean screening() {
        return this == ATI_NOT_ALLOWED || this == ATSI_NOT_ALLOWED;
    }

    /** The evidence protocol label carrying this error, e.g. {@code MAP:ATI-REFUSED:UNKNOWN_SUBSCRIBER}. */
    public String protocol() {
        return PROTOCOL_PREFIX + name();
    }

    /** The error a {@link #protocol()} label names; empty for any other label. */
    public static Optional<MapUserError> fromProtocol(String protocol) {
        if (protocol == null || !protocol.startsWith(PROTOCOL_PREFIX)) {
            return Optional.empty();
        }
        try {
            return Optional.of(valueOf(protocol.substring(PROTOCOL_PREFIX.length())));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
