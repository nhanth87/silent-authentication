/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

/**
 * A packet or attribute the reference codec cannot accept.
 *
 * <p>Two kinds, because the protocol treats them differently: octets that are not a usable
 * EAP packet at all are silently discarded (RFC 3748 section 4), while a well-framed
 * EAP-AKA packet with a broken body is answered with an error message (RFC 4187 section
 * 6.3). {@link #answerable()} tells them apart and {@link #identifier()} is the Identifier
 * to answer with.</p>
 */
final class RefEapFormatException extends Exception {

    private static final long serialVersionUID = 1L;

    private final boolean answerable;
    private final int identifier;

    /** Not an EAP packet: discard without an answer. */
    RefEapFormatException(String message) {
        super(message);
        this.answerable = false;
        this.identifier = -1;
    }

    /** A framed EAP-AKA packet whose body is malformed. */
    RefEapFormatException(String message, int identifier) {
        super(message);
        this.answerable = true;
        this.identifier = identifier;
    }

    boolean answerable() {
        return answerable;
    }

    int identifier() {
        return identifier;
    }
}
