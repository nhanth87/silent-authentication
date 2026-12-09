/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.authvector;

/**
 * A failed vector exchange with its typed cause. Extends {@link IllegalStateException},
 * the type the RA has always failed with, so a caller that only catches that keeps
 * working. The message never carries key material, RAND/AUTN or a full IMSI.
 */
public final class AuthVectorException extends IllegalStateException {

    private final AuthVectorFailure failure;

    public AuthVectorException(AuthVectorFailure failure, String message) {
        super(message);
        this.failure = failure == null ? AuthVectorFailure.REFUSED : failure;
    }

    public AuthVectorException(AuthVectorFailure failure, String message, Throwable cause) {
        super(message, cause);
        this.failure = failure == null ? AuthVectorFailure.REFUSED : failure;
    }

    public AuthVectorFailure failure() {
        return failure;
    }
}
