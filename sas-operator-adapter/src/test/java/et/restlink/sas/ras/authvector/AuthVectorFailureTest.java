/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.authvector;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;

/** The typed cause of a failed vector exchange, read through the usual wrappers. */
class AuthVectorFailureTest {

    @Test
    void theTypedCauseIsReadThroughWrappers() {
        AuthVectorException unreachable = new AuthVectorException(AuthVectorFailure.UNREACHABLE, "x");
        assertEquals(AuthVectorFailure.UNREACHABLE, AuthVectorFailure.of(unreachable));
        assertEquals(AuthVectorFailure.UNREACHABLE,
                AuthVectorFailure.of(new CompletionException(unreachable)));
        assertEquals(AuthVectorFailure.INVALID, AuthVectorFailure.of(new ExecutionException(
                new CompletionException(new AuthVectorException(AuthVectorFailure.INVALID, "y")))));
        assertEquals(AuthVectorFailure.REFUSED,
                AuthVectorFailure.of(new AuthVectorException(AuthVectorFailure.REFUSED, "z")));
    }

    @Test
    void anUntypedTimeoutMeansNoAnswer() {
        assertEquals(AuthVectorFailure.UNREACHABLE, AuthVectorFailure.of(new TimeoutException()));
        assertEquals(AuthVectorFailure.UNREACHABLE,
                AuthVectorFailure.of(new CompletionException(new TimeoutException())));
    }

    @Test
    void anythingElseIsTheFailClosedRefusal() {
        assertEquals(AuthVectorFailure.REFUSED, AuthVectorFailure.of(null));
        assertEquals(AuthVectorFailure.REFUSED,
                AuthVectorFailure.of(new IllegalArgumentException("AUTS must be 14 octets")));
        assertEquals(AuthVectorFailure.REFUSED,
                AuthVectorFailure.of(new IllegalStateException("VERIFY_TIMEOUT")),
                "an untyped cause is never classified by its text");
    }
}
