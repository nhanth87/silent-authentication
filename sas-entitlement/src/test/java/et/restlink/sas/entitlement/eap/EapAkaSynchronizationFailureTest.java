/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTN;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTN2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTS;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.CK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.CK2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.ID;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IDENTITY;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IK2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.RAND;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.RAND2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atAuts;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atMacZero;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challenge;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.concat;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hexOf;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.packet;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.sign;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.synchronizationFailure;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * EAP-Response/AKA-Synchronization-Failure (RFC 4187 §9.6, §10.9, §3 Figure 4): the
 * peer answers a Challenge whose sequence number it does not accept with AT_AUTS and
 * no AT_MAC; the server obtains a new vector and issues a new Challenge.
 */
class EapAkaSynchronizationFailureTest {

    /** A session whose first Challenge was answered with a Synchronization-Failure. */
    private static EapAkaServer afterSynchronizationFailure() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        assertEquals(EapAkaServer.Result.SEND_CHALLENGE,
                server.acceptResponse(parse(synchronizationFailure(ID, AUTS)), false));
        return server;
    }

    private static void assertRefused(EapAkaServer server, byte[] response, String reasonPart) {
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains(reasonPart),
                () -> "expected a reason naming '" + reasonPart + "', got: "
                        + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("E-05/E-14: a Synchronization-Failure (no AT_MAC, 14-octet AUTS) is processed and asks for a new vector")
    void synchronizationFailureIsProcessed() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        EapAkaServer.Result result =
                server.acceptResponse(parse(synchronizationFailure(ID, AUTS)), false);

        assertEquals(EapAkaServer.Result.SEND_CHALLENGE, result,
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(EapAkaServer.State.RESYNC_SENT, server.state());
        assertArrayEquals(AUTS, server.auts());
        assertEquals(14, server.auts().length);
        assertEquals(1, server.resyncCount());
    }

    @Test
    @DisplayName("The RAND of the refused Challenge stays available next to AUTS: the two are the resynchronisation info")
    void refusedRandIsKept() {
        EapAkaServer server = afterSynchronizationFailure();

        assertArrayEquals(RAND, server.challengeRand());
        assertEquals(16, server.challengeRand().length);
    }

    @Test
    @DisplayName("E-11: the Challenge after a resync is built from the new vector — new RAND, new AUTN, MAC under the new K_aut")
    void challengeAfterResyncUsesTheNewVector() {
        EapAkaServer server = afterSynchronizationFailure();

        server.beginResync(CK2, IK2, RAND2, AUTN2, XRES2);
        byte[] second = server.buildChallenge(ID + 1, false).encode();

        assertEquals(EapAkaServer.State.CHALLENGE_SENT, server.state());
        assertEquals(hexOf(challenge(ID + 1, RAND2, AUTN2, kAut2())), hexOf(second));
    }

    @Test
    @DisplayName("E-11: after a resync the Response verifies under the new keys, and the session keys are the new vector's")
    void responseAfterResyncVerifiesUnderTheNewKeys() {
        EapAkaServer server = afterSynchronizationFailure();
        server.beginResync(CK2, IK2, RAND2, AUTN2, XRES2);
        server.buildChallenge(ID + 1, false);

        assertEquals(EapAkaServer.Result.SUCCESS,
                server.acceptResponse(parse(challengeResponse(ID + 1, XRES2, kAut2())), false),
                () -> "refused: " + server.failureReason().orElse("?"));

        EapAkaKeys.SessionKeys expected = EapAkaKeys.deriveSessionKeys(CK2, IK2, IDENTITY);
        EapAkaServer.DerivedKeys keys = server.takeSessionKeys();
        assertArrayEquals(expected.kAut(), keys.kAut());
        assertArrayEquals(expected.msk(), keys.msk());
    }

    @Test
    @DisplayName("E-11: a Response made with the keys of the refused vector does not verify after a resync")
    void oldKeysAreDeadAfterResync() {
        EapAkaServer server = afterSynchronizationFailure();
        server.beginResync(CK2, IK2, RAND2, AUTN2, XRES2);
        server.buildChallenge(ID + 1, false);

        // Right RES of the new vector, MAC under the K_aut of the first vector.
        assertRefused(server, challengeResponse(ID + 1, XRES2, kAut()), "AT_MAC");
    }

    @Test
    @DisplayName("RFC 3748 §4.1: the Challenge after a resync is a new request and may not reuse the Identifier")
    void newChallengeNeedsANewIdentifier() {
        EapAkaServer server = afterSynchronizationFailure();
        server.beginResync(CK2, IK2, RAND2, AUTN2, XRES2);

        assertThrows(IllegalArgumentException.class, () -> server.buildChallenge(ID, false));
        assertEquals(ID + 1, server.nextIdentifier());
        server.buildChallenge(server.nextIdentifier(), false);
    }

    @Test
    @DisplayName("A second Synchronization-Failure in one session is refused: the AuC sequence is moved once")
    void secondSynchronizationFailureIsRefused() {
        EapAkaServer server = afterSynchronizationFailure();
        server.beginResync(CK2, IK2, RAND2, AUTN2, XRES2);
        server.buildChallenge(ID + 1, false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(synchronizationFailure(ID + 1, AUTS)), false));
        assertEquals(EapAkaServer.FailureCause.RESYNC_LIMIT, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
        assertEquals(1, server.resyncCount());
    }

    @Test
    @DisplayName("A resync that returns the refused RAND again, or an unusable vector, fails the session")
    void resyncNeedsAFreshUsableVector() {
        EapAkaServer same = afterSynchronizationFailure();
        same.beginResync(CK2, IK2, RAND, AUTN2, XRES2);
        assertEquals(EapAkaServer.State.FAILED, same.state());
        assertEquals(EapAkaServer.FailureCause.VECTOR_UNUSABLE, same.failureCause());
        assertThrows(IllegalStateException.class, () -> same.buildChallenge(ID + 1, false));

        EapAkaServer triplet = afterSynchronizationFailure();
        triplet.beginResync(new byte[8], IK2, RAND2, AUTN2, XRES2);
        assertEquals(EapAkaServer.State.FAILED, triplet.state());
    }

    @Test
    @DisplayName("beginResync is only legal after a Synchronization-Failure; a Response while the vector is awaited fails")
    void stateRules() {
        EapAkaServer fresh = EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, XRES, new byte[0]);
        assertThrows(IllegalStateException.class,
                () -> fresh.beginResync(CK2, IK2, RAND2, AUTN2, XRES2));

        EapAkaServer waiting = afterSynchronizationFailure();
        assertThrows(IllegalStateException.class, () -> waiting.buildChallenge(ID + 1, false),
                "no Challenge without the new vector");
        assertEquals(EapAkaServer.Result.FAILURE,
                waiting.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false));
        assertEquals(EapAkaServer.FailureCause.NO_OUTSTANDING_REQUEST, waiting.failureCause());
    }

    @Test
    @DisplayName("§9.6: a Synchronization-Failure that carries AT_MAC is an invalid message")
    void macIsNotAllowed() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] response = sign(packet(2, ID, 4, atAuts(AUTS), atMacZero()), 8 + 16 + 4, kAut());

        assertRefused(server, response, "AT_MAC is not allowed");
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
    }

    @Test
    @DisplayName("E-05: a 16-octet AUTS (Length 5) is malformed — AUTS is 112 bits")
    void sixteenOctetAutsIsMalformed() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        // Type 4, Length 5: 18 value octets instead of 14.
        byte[] response = packet(2, ID, 4, concat(hex("04 05"), new byte[18]));

        assertRefused(server, response, "AT_AUTS");
    }

    @Test
    @DisplayName("§9.6: a Synchronization-Failure without AT_AUTS is refused")
    void autsIsMandatory() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertRefused(server, packet(2, ID, 4), "AT_AUTS missing");
    }
}
