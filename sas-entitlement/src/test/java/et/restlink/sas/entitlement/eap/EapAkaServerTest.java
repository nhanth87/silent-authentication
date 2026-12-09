/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTN;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.CK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.ID;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IDENTITY;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.RAND;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challenge;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hexOf;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The state machine around the Challenge round: what a session accepts as a vector,
 * the EAP Identifier rules of RFC 3748 §4.1 and §4.2, the method it offers, and key
 * hygiene. The rounds themselves are in the sibling test classes.
 */
class EapAkaServerTest {

    // ---- vector ------------------------------------------------------------

    @Test
    @DisplayName("A vector without 16-octet CK/IK (a GSM triplet) is refused up front")
    void refusesAVectorWithoutUmtsKeys() {
        EapAkaServer server = EapAkaServer.begin(IDENTITY, new byte[8], IK, RAND, AUTN, XRES, new byte[0]);

        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertEquals(EapAkaServer.FailureCause.VECTOR_UNUSABLE, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NONE, server.failureSignal(),
                "nothing was sent to the peer, so nothing is owed");
        assertThrows(IllegalStateException.class, () -> server.buildChallenge(ID, false));
    }

    @Test
    @DisplayName("E-23: XRES outside 32–128 bits (RFC 4187 §10.8) is refused, 4 and 16 octets are not")
    void xresBounds() {
        assertEquals(EapAkaServer.State.FAILED,
                EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, new byte[3], new byte[0]).state());
        assertEquals(EapAkaServer.State.FAILED,
                EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, new byte[17], new byte[0]).state());
        assertEquals(EapAkaServer.State.CHALLENGE_SENT,
                EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, new byte[4], new byte[0]).state());
        assertEquals(EapAkaServer.State.CHALLENGE_SENT,
                EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, new byte[16], new byte[0]).state());
    }

    @Test
    @DisplayName("RAND and AUTN must be 16 octets; an empty identity cannot enter the master key")
    void otherVectorChecks() {
        assertEquals(EapAkaServer.State.FAILED,
                EapAkaServer.begin(IDENTITY, CK, IK, new byte[8], AUTN, XRES, new byte[0]).state());
        assertEquals(EapAkaServer.State.FAILED,
                EapAkaServer.begin(IDENTITY, CK, IK, RAND, new byte[14], XRES, new byte[0]).state());
        assertEquals(EapAkaServer.State.FAILED,
                EapAkaServer.begin(new byte[0], CK, IK, RAND, AUTN, XRES, new byte[0]).state());
    }

    // ---- identity (RFC 4187 §7) ----------------------------------------------

    @Test
    @DisplayName("E-17: the identity enters MK as-is — the Challenge MAC is the one of exactly the string given")
    void identityIsUsedAsIs() {
        // This guards the server half of E-17 (it never rewrote the identity); the defect
        // itself is in the caller, which passes the bare IMSI instead of the EAP identity.
        byte[] bare = "001010000000001".getBytes(StandardCharsets.UTF_8);
        byte[] kAutBare = EapAkaKeys.deriveSessionKeys(CK, IK, bare).kAut();

        byte[] withNai = server().buildChallenge(ID, false).encode();
        byte[] withBare = EapAkaServer.begin(bare, CK, IK, RAND, AUTN, XRES, new byte[0])
                .buildChallenge(ID, false).encode();

        assertEquals(hexOf(challenge(ID, RAND, AUTN, kAut())), hexOf(withNai));
        assertEquals(hexOf(challenge(ID, RAND, AUTN, kAutBare)), hexOf(withBare));
        assertNotEquals(hexOf(withNai), hexOf(withBare));
    }

    // ---- Identifier (RFC 3748 §4.1, §4.2) -------------------------------------

    @Test
    @DisplayName("RFC 3748 §4.1: a Response with another Identifier is discarded and the session goes on")
    void responseWithAnotherIdentifierIsDiscarded() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        // Correctly signed for its own Identifier, so only the Identifier rule can drop it.
        EapAkaServer.Result stray =
                server.acceptResponse(parse(challengeResponse(ID + 1, XRES, kAut())), false);

        assertEquals(EapAkaServer.Result.DISCARDED, stray);
        assertEquals(EapAkaServer.State.CHALLENGE_SENT, server.state());
        assertTrue(server.failureReason().isEmpty());
        assertEquals(EapAkaServer.Result.SUCCESS,
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false));
    }

    @Test
    @DisplayName("RFC 3748 §4.1: before any Challenge was built no Request is outstanding — a Response, however valid, is discarded")
    void responseBeforeAnyChallengeIsDiscarded() {
        EapAkaServer server = server();

        // Exactly the answer the server would accept had it sent a Challenge with this Identifier.
        EapAkaServer.Result early =
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false);

        assertEquals(EapAkaServer.Result.DISCARDED, early, "nothing was sent, so nothing can be answered");
        assertEquals(EapAkaServer.State.CHALLENGE_SENT, server.state());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
        assertThrows(IllegalStateException.class, server::buildSuccess);

        // The session is intact: once the Challenge is out, its answer is accepted.
        server.buildChallenge(ID, false);
        assertEquals(EapAkaServer.Result.SUCCESS,
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false));
    }

    @Test
    @DisplayName("RFC 3748 §4.1: a retransmitted Challenge keeps its Identifier and is the same packet")
    void retransmissionIsIdentical() {
        EapAkaServer server = server();

        byte[] first = server.buildChallenge(ID, false).encode();
        byte[] again = server.buildChallenge(ID, false).encode();

        assertArrayEquals(first, again);
        assertEquals((ID + 1) & 0xFF, server.nextIdentifier());
    }

    @Test
    @DisplayName("RFC 3748 §4.2: EAP-Success carries the Identifier of the Response it answers")
    void successIdentifier() {
        EapAkaServer server = server();
        assertThrows(IllegalStateException.class, server::buildSuccess, "not before verification");
        server.buildChallenge(ID, false);
        server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false);

        // Code 3 (Success), Identifier, Length 4.
        assertEquals("032a0004", hexOf(server.buildSuccess().encode()));
        assertThrows(IllegalStateException.class, server::buildFailure);
        assertThrows(IllegalStateException.class, () -> server.buildNotification(ID + 1));
    }

    // ---- method ------------------------------------------------------------

    @Test
    @DisplayName("E-06/E-07: EAP-AKA' is not offered — no AT_KDF/AT_KDF_INPUT Challenge can be built")
    void akaPrimeChallengeIsRefused() {
        EapAkaServer server = server();

        assertThrows(IllegalStateException.class, () -> server.buildChallenge(ID, true));

        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertEquals(EapAkaServer.FailureCause.METHOD_NOT_OFFERED, server.failureCause());
        assertThrows(IllegalStateException.class, () -> server.buildChallenge(ID, false),
                "the session does not fall back to EAP-AKA after the refusal");
    }

    @Test
    @DisplayName("E-06/E-07: a Response is never verified under EAP-AKA' rules")
    void akaPrimeResponseIsRefused() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), true));
        assertEquals(EapAkaServer.FailureCause.METHOD_NOT_OFFERED, server.failureCause());
    }

    @Test
    @DisplayName("A Response of method type 50 (EAP-AKA') or a Nak is not an EAP-AKA response")
    void otherMethodTypes() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] asAkaPrime = challengeResponse(ID, XRES, kAut());
        asAkaPrime[4] = 50;   // the Type octet
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(asAkaPrime), false));
        assertEquals(EapAkaServer.FailureCause.METHOD_NOT_OFFERED, server.failureCause());

        EapAkaServer other = server();
        other.buildChallenge(ID, false);
        // Legacy Nak: Code 2, Identifier, Length 6, Type 3, desired Type 4.
        assertEquals(EapAkaServer.Result.FAILURE, other.acceptResponse(parse(hex("02 2a 0006 03 04")), false));
        assertEquals(EapAkaServer.FailureCause.PROTOCOL_ERROR, other.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NONE, other.failureSignal());
    }

    @Test
    @DisplayName("A Request is not a response")
    void requestInsteadOfResponse() {
        EapAkaServer server = server();
        byte[] own = server.buildChallenge(ID, false).encode();

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(own), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
    }

    // ---- hygiene -----------------------------------------------------------

    @Test
    @DisplayName("wipe() ends the session; a later Response cannot revive it")
    void wipeIsTerminal() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        server.wipe();

        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false));
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
        assertThrows(IllegalStateException.class, () -> server.buildChallenge(ID, false));
    }

    @Test
    @DisplayName("A second Response after a failure does not change what the peer is owed")
    void failureIsSticky() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] bad = challengeResponse(ID, XRES, kAut());
        bad[bad.length - 1] ^= 0x01;
        server.acceptResponse(parse(bad), false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false),
                "a valid Response after a failed one is too late");
        assertEquals(EapAkaServer.FailureCause.INVALID_MAC, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
    }

    @Test
    @DisplayName("toString and the failure reason carry no key material")
    void toStringIsSafe() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false);
        EapAkaServer.DerivedKeys keys = server.takeSessionKeys();

        String all = server + " " + keys;
        for (byte[] secret : new byte[][] {CK, IK, XRES, keys.kAut(), keys.msk()}) {
            assertFalse(all.contains(hexOf(secret)), all);
        }
        assertTrue(keys.toString().contains("kAut=<16B>"), keys.toString());
        keys.wipe();
        assertArrayEquals(new byte[16], keys.kAut());
    }
}
