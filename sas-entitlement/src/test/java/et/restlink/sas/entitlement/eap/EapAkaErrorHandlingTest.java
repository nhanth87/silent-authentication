/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static et.restlink.sas.entitlement.eap.EapAkaFixtures.ID;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atMacZero;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.clientError;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hexOf;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.packet;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The error messages of RFC 4187 §6.3: what the peer may send instead of a Challenge
 * response (Authentication-Reject §9.5, Client-Error §9.9) and what the server sends
 * when it finds an error itself (AKA-Notification §9.10, then EAP-Failure §6.3.3).
 */
class EapAkaErrorHandlingTest {

    /** A session that ended on a Response with a broken MAC: the server found the error. */
    private static EapAkaServer afterBadMac() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] bad = challengeResponse(ID, XRES, kAut());
        bad[bad.length - 1] ^= 0x01;
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(bad), false));
        return server;
    }

    // ---- errors reported by the peer -------------------------------------------

    @Test
    @DisplayName("E-21: an Authentication-Reject (no AT_MAC) is recognised as such and ends the exchange")
    void authenticationReject() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(EapAkaFixtures.authenticationReject(ID)), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains("Authentication-Reject"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§6.3.3 case 2: an Authentication-Reject is answered with EAP-Failure, without a notification")
    void authenticationRejectIsAnsweredWithEapFailure() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        server.acceptResponse(parse(EapAkaFixtures.authenticationReject(ID)), false);

        assertEquals(EapAkaServer.FailureCause.PEER_AUTHENTICATION_REJECT, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.EAP_FAILURE, server.failureSignal());
        assertThrows(IllegalStateException.class, () -> server.buildNotification(ID + 1));
        // Code 4 (Failure), the Identifier of the Response (RFC 3748 §4.2), Length 4.
        assertEquals("042a0004", hexOf(server.buildFailure().encode()));
    }

    @Test
    @DisplayName("E-21: a Client-Error (no AT_MAC) is recognised as such and ends the exchange")
    void clientErrorEndsTheExchange() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(clientError(ID, 0)), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains("Client-Error"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§6.3.3 case 1, §10.20: a Client-Error is answered with EAP-Failure and its code is kept")
    void clientErrorIsAnsweredWithEapFailure() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        server.acceptResponse(parse(clientError(ID, 0)), false);

        assertEquals(EapAkaServer.FailureCause.PEER_CLIENT_ERROR, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.EAP_FAILURE, server.failureSignal());
        assertEquals(EapAkaAttributes.CLIENT_ERROR_UNABLE_TO_PROCESS, server.clientErrorCode().orElse(-1));
        assertEquals("042a0004", hexOf(server.buildFailure().encode()));

        EapAkaServer other = server();
        other.buildChallenge(ID, false);
        other.acceptResponse(parse(clientError(ID, 0x0102)), false);
        assertEquals(0x0102, other.clientErrorCode().orElse(-1), "a 2-octet code, read as one number");
    }

    @Test
    @DisplayName("§9.9: a Client-Error without AT_CLIENT_ERROR_CODE is itself an error in a response")
    void clientErrorWithoutCode() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(packet(2, ID, 14)), false));
        assertEquals(EapAkaServer.FailureCause.PROTOCOL_ERROR, server.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
        assertTrue(server.clientErrorCode().isEmpty());
    }

    @Test
    @DisplayName("§9.5: an Authentication-Reject that carries AT_MAC is an invalid message")
    void authenticationRejectWithMac() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(packet(2, ID, 2, atMacZero())), false));
        assertEquals(EapAkaServer.FailureCause.PROTOCOL_ERROR, server.failureCause());
        assertTrue(server.failureReason().orElse("").contains("AT_MAC is not allowed"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    // ---- errors found by the server ----------------------------------------------

    @Test
    @DisplayName("E-20: an error in a response is answered with AKA-Notification 16384, byte-exact, without AT_MAC")
    void notificationAfterAnErrorInAResponse() {
        EapAkaServer server = afterBadMac();

        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
        assertThrows(IllegalStateException.class, server::buildFailure,
                "§6.3.3: no EAP-Failure before the notification round");

        byte[] notification = server.buildNotification(ID + 1).encode();

        assertEquals(
                "01"            // Code 1: Request
                + "2b"          // Identifier, new for a new request
                + "000c"        // Length 12
                + "17"          // Type 23: EAP-AKA
                + "0c"          // Subtype 12: AKA-Notification
                + "0000"        // Reserved
                + "0c"          // AT_NOTIFICATION
                + "01"          // Length 1 (4 octets)
                + "4000",       // code 16384: General failure, before authentication (§10.19)
                hexOf(notification));
    }

    @Test
    @DisplayName("E-20: EAP-Failure follows the peer's acknowledgement of the notification (§6.1, §6.3.3 case 3)")
    void failureFollowsTheNotificationRound() {
        EapAkaServer server = afterBadMac();
        server.buildNotification(ID + 1);

        // EAP-Response/AKA-Notification: Subtype 12, no attribute (§9.11: no AT_MAC here).
        EapAkaServer.Result result = server.acceptNotificationResponse(parse(packet(2, ID + 1, 12)));

        assertEquals(EapAkaServer.Result.FAILURE, result, "a notification round never authenticates");
        assertEquals(EapAkaServer.FailureSignal.EAP_FAILURE, server.failureSignal());
        assertEquals("042b0004", hexOf(server.buildFailure().encode()));
        assertEquals(EapAkaServer.FailureCause.INVALID_MAC, server.failureCause(),
                "the cause stays the original one");
    }

    @Test
    @DisplayName("§6.1: one notification round — a retransmission is the same packet, a second round is refused")
    void oneNotificationRound() {
        EapAkaServer server = afterBadMac();
        byte[] first = server.buildNotification(ID + 1).encode();

        assertArrayEquals(first, server.buildNotification(ID + 1).encode());
        assertThrows(IllegalArgumentException.class, () -> server.buildNotification(ID + 2));
    }

    @Test
    @DisplayName("RFC 3748 §4.1: the notification is a new request and may not reuse the Challenge Identifier")
    void notificationNeedsANewIdentifier() {
        EapAkaServer server = afterBadMac();

        assertThrows(IllegalArgumentException.class, () -> server.buildNotification(ID));
        assertEquals(ID + 1, server.nextIdentifier());
    }

    @Test
    @DisplayName("An acknowledgement with another Identifier is discarded; anything else ends the exchange with nothing owed")
    void notificationResponseRules() {
        EapAkaServer server = afterBadMac();
        assertThrows(IllegalStateException.class,
                () -> server.acceptNotificationResponse(parse(packet(2, ID + 1, 12))),
                "no notification was sent yet");
        server.buildNotification(ID + 1);

        assertEquals(EapAkaServer.Result.DISCARDED,
                server.acceptNotificationResponse(parse(packet(2, ID + 7, 12))));
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());

        // A Challenge response where the acknowledgement was due.
        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptNotificationResponse(parse(challengeResponse(ID + 1, XRES, kAut()))));
        assertEquals(EapAkaServer.FailureSignal.NONE, server.failureSignal());
        assertThrows(IllegalStateException.class, server::buildFailure);
        assertEquals(EapAkaServer.State.FAILED, server.state());
    }

    @Test
    @DisplayName("§9.11: an acknowledgement with AT_MAC is not valid for a notification sent before authentication")
    void acknowledgementWithMac() {
        EapAkaServer server = afterBadMac();
        server.buildNotification(ID + 1);

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptNotificationResponse(parse(packet(2, ID + 1, 12, atMacZero()))));
        assertEquals(EapAkaServer.FailureSignal.NONE, server.failureSignal());
    }

    @Test
    @DisplayName("A wrong RES and a malformed response are errors the server found: notification, not EAP-Failure")
    void otherServerSideErrorsAreNotified() {
        EapAkaServer wrongRes = server();
        wrongRes.buildChallenge(ID, false);
        byte[] res = XRES.clone();
        res[0] ^= 0x01;
        wrongRes.acceptResponse(parse(challengeResponse(ID, res, kAut())), false);
        assertEquals(EapAkaServer.FailureCause.RES_MISMATCH, wrongRes.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, wrongRes.failureSignal());

        EapAkaServer malformed = server();
        malformed.buildChallenge(ID, false);
        // Code 2, Identifier, Length 6, Type 23, Subtype 1 — and the reserved octets are missing.
        malformed.acceptResponse(parse(hex("02 2a 0006 17 01")), false);
        assertEquals(EapAkaServer.FailureCause.PROTOCOL_ERROR, malformed.failureCause());
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, malformed.failureSignal());
    }
}
