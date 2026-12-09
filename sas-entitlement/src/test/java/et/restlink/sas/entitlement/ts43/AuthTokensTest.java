/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The AuthToken of GSMA TS.43 v13.0 clause 2.8.5 (fast authentication). */
class AuthTokensTest {

    private static final String IMSI = "636010000000001";

    private final AtomicLong now = new AtomicLong(Instant.parse("2026-12-09T10:00:00Z").toEpochMilli());
    private final Clock clock = new Clock() {
        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(now.get());
        }
    };
    private final AuthTokens tokens = new AuthTokens(3600, clock);

    private static AuthTokens.Client client(String terminalId, String appName) {
        return new AuthTokens.Client(IMSI, terminalId, "ap2014", appName);
    }

    @Test
    void aValidTokenAuthenticatesTheClientItWasIssuedTo() {
        AuthTokens.Issued issued = tokens.issue(client("356938035643809", "Google-OGI"));
        assertEquals(3600, issued.validitySeconds());
        Optional<AuthTokens.Valid> valid =
                tokens.validate(issued.token(), "356938035643809", "ap2014", "Google-OGI");
        assertEquals(IMSI, valid.orElseThrow().imsi());
        assertEquals(3600, valid.orElseThrow().remainingSeconds());
    }

    @Test
    void theTokenIsOpaqueAndUnguessable() {
        String a = tokens.issue(client("t1", "Google-OGI")).token();
        String b = tokens.issue(client("t2", "Google-OGI")).token();
        assertNotEquals(a, b);
        assertFalse(a.contains(IMSI), "no subscriber identity in the token");
        // 256 bits of randomness, base64url without padding.
        assertEquals(43, a.length());
        assertTrue(a.matches("[A-Za-z0-9_-]+"), "needs no escaping in a query string or an XML attribute");
    }

    @Test
    void itExpires() {
        String token = tokens.issue(client("t1", "Google-OGI")).token();
        now.addAndGet(3_599_000L);
        assertEquals(1, tokens.validate(token, "t1", "ap2014", "Google-OGI").orElseThrow().remainingSeconds());
        now.addAndGet(1_000L);
        assertTrue(tokens.validate(token, "t1", "ap2014", "Google-OGI").isEmpty(), "expired at its validity");
    }

    @Test
    void itIsBoundToTheTerminalTheAppAndTheAppName() {
        String token = tokens.issue(client("t1", "Google-OGI")).token();
        assertTrue(tokens.validate(token, "t2", "ap2014", "Google-OGI").isEmpty(), "another terminal");
        assertTrue(tokens.validate(token, "t1", "ap2009", "Google-OGI").isEmpty(), "another AppID");
        assertTrue(tokens.validate(token, "t1", "ap2014", "other-client").isEmpty(), "another client");
        assertTrue(tokens.validate(token, "t1", "ap2014", "Google-OGI").isPresent(),
                "a refused presentation does not revoke the token");
    }

    @Test
    void appNameIsComparedWithoutCase() {
        // The Google guide spells the same client "google-ogi" and "Google-OGI".
        String token = tokens.issue(client("t1", "Google-OGI")).token();
        assertTrue(tokens.validate(token, "t1", "ap2014", "google-ogi").isPresent());
    }

    @Test
    void clientsOnOneDeviceDoNotOverwriteEachOther() {
        // TS.43 clause 2.8.5: terminal_id, app and app_name identify the client.
        String first = tokens.issue(client("t1", "client-a")).token();
        String second = tokens.issue(client("t1", "client-b")).token();
        assertTrue(tokens.validate(first, "t1", "ap2014", "client-a").isPresent());
        assertTrue(tokens.validate(second, "t1", "ap2014", "client-b").isPresent());
    }

    @Test
    void aNewTokenForTheSameClientReplacesTheOldOne() {
        String first = tokens.issue(client("t1", "Google-OGI")).token();
        String second = tokens.issue(client("t1", "Google-OGI")).token();
        assertTrue(tokens.validate(first, "t1", "ap2014", "Google-OGI").isEmpty());
        assertTrue(tokens.validate(second, "t1", "ap2014", "Google-OGI").isPresent());
        assertEquals(1, tokens.size());
    }

    @Test
    void unknownBlankAndOversizedTokensAreInvalid() {
        assertTrue(tokens.validate(null, "t1", "ap2014", null).isEmpty());
        assertTrue(tokens.validate(" ", "t1", "ap2014", null).isEmpty());
        assertTrue(tokens.validate("A".repeat(43), "t1", "ap2014", null).isEmpty());
        assertTrue(tokens.validate("A".repeat(100_000), "t1", "ap2014", null).isEmpty());
    }

    @Test
    void expiredEntriesAreDroppedWithoutATimer() {
        tokens.issue(client("t1", "Google-OGI"));
        tokens.issue(client("t2", "Google-OGI"));
        now.addAndGet(3_600_000L);
        tokens.issue(client("t3", "Google-OGI"));
        assertEquals(1, tokens.size(), "issuing sweeps what has expired");
    }
}
