/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.authvector;

/**
 * Why no authentication vector came back — the typed cause the auth-vector RA and its
 * backends attach to a failed future ({@link AuthVectorException}).
 *
 * <p>The entitlement wire needs the difference: an operator that answered and gave no
 * vector is a permanent refusal for that identity, while a source that could not be
 * reached is a temporary error (GSMA TS.43 v13.0 clause 2.8.1, Table 7 — transient
 * errors towards the AAA answer 503). Until now the caller told them apart from the
 * reason text.</p>
 */
public enum AuthVectorFailure {

    /**
     * The HLR/HSS answered and gave no usable vector: a MAP error component (unknown
     * subscriber, …), a Diameter result that is not success, an answer with no
     * authentication set, a set of the wrong kind (GSM triplets, a non-AKA scheme), or
     * a request this side refuses before asking (wrong RAND/AUTS size, resync cap).
     */
    REFUSED,

    /**
     * No answer could be had: budget expired, dialog timed out or was aborted or
     * rejected, no association / link, the stack is stopped, the RA is not active or
     * its in-flight table is full. A temporary condition.
     */
    UNREACHABLE,

    /**
     * The operator answered but the answer is malformed: an element of a size the
     * protocol does not allow (e.g. AUTN not 16 octets, TS 29.002 clause 17.7.1;
     * SIP-Authenticate not RAND||AUTN, TS 29.273 table 8.1.2.1.1/5).
     */
    INVALID;

    /**
     * The cause carried by a failed vector future. Wrappers ({@code CompletionException},
     * {@code ExecutionException}) are looked through. A failure without a typed cause is
     * read as follows: a {@code TimeoutException} means no answer came
     * ({@link #UNREACHABLE}); anything else — an argument the backend refused, an
     * unexpected exception — is {@link #REFUSED}, the fail-closed reading, since it ends
     * in a refused authentication and never in a retry loop against the AuC.
     */
    public static AuthVectorFailure of(Throwable failure) {
        Throwable t = failure;
        for (int depth = 0; t != null && depth < 8; depth++) {
            if (t instanceof AuthVectorException typed) {
                return typed.failure();
            }
            if (t instanceof java.util.concurrent.TimeoutException) {
                return UNREACHABLE;
            }
            if (!(t instanceof java.util.concurrent.CompletionException)
                    && !(t instanceof java.util.concurrent.ExecutionException)) {
                return REFUSED;
            }
            t = t.getCause();
        }
        return REFUSED;
    }
}
