/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapAkaServer.FailureCause;
import et.restlink.sas.entitlement.eap.EapAkaServer.FailureSignal;
import et.restlink.sas.entitlement.eap.EapAkaServer.Result;
import et.restlink.sas.entitlement.eap.EapAkaServer.State;
import et.restlink.sas.entitlement.eap.EapPacket;

/**
 * The independent oracle: the <strong>product</strong> {@link EapAkaServer} against the
 * reference peer of this package, which shares no code with it. The two sides meet only
 * as octets — every packet the server builds is handed to
 * {@link ReferenceEapAkaPeer#respond(byte[])} as encoded, and every answer is decoded by
 * the product codec from the octets the peer returned. The vectors come from the
 * reference {@link AkaAuthCentre} (MILENAGE), so AUTN is a real one that the reference
 * USIM verifies.
 *
 * <p>What a pass means: the product's encoding of AKA-Challenge, AKA-Notification,
 * EAP-Success and EAP-Failure, its key derivation and its AT_MAC are what a second
 * implementation of RFC 4187 accepts, and the reverse for the peer's messages.</p>
 */
class ProductServerOracleTest {

    private static final HexFormat HEX = HexFormat.of();

    /** Lab subscriber: K and OPc of 3GPP TS 35.208 clause 4.3, test set 1. */
    private static final byte[] K = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][1]);
    private static final byte[] OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][6]);
    /** Another subscriber's credentials (test set 3): "the wrong key". */
    private static final byte[] OTHER_K = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][1]);
    private static final byte[] OTHER_OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][6]);
    private static final byte[] RAND1 = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][2]);
    private static final byte[] RAND2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);
    private static final byte[] AMF = {(byte) 0x80, 0x00};

    /** RFC 4187 section 4.1.1.6: "0" | IMSI "@" realm. */
    private static final String IDENTITY = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";
    private static final byte[] IDENTITY_OCTETS = IDENTITY.getBytes(StandardCharsets.UTF_8);

    private static final byte[] NO_KDF_INPUT = new byte[0];

    private static EapAkaServer server(AkaAuthCentre.Vector v) {
        return EapAkaServer.begin(IDENTITY_OCTETS, v.ck(), v.ik(), v.rand(), v.autn(), v.xres(), NO_KDF_INPUT);
    }

    private static ReferenceEapAkaPeer peer(long sqn) {
        return new ReferenceEapAkaPeer(K, OPC, sqn, IDENTITY);
    }

    /** The server's next Challenge as it goes on the wire. */
    private static byte[] challenge(EapAkaServer server) {
        return server.buildChallenge(server.nextIdentifier(), false).encode();
    }

    /** The peer's octets, decoded by the product codec. */
    private static EapPacket decode(byte[] wire) {
        return EapPacket.parse(wire, 0);
    }

    private static int subtype(byte[] wire) {
        return wire[5] & 0xff;
    }

    private static byte[] flipBit(byte[] wire, int offset) {
        byte[] out = wire.clone();
        out[offset] ^= 0x01;
        return out;
    }

    /** Offset of the 16 MAC octets of AT_MAC (Type, Length, two reserved octets, then the MAC). */
    private static int macValueOffset(byte[] wire) throws RefEapFormatException {
        return RefEapPacket.parse(wire).all(RefEapPacket.AT_MAC).get(0).offset() + 4;
    }

    /** The failure tail of RFC 4187 section 6.3.2/6.3.3: notification, acknowledgement, EAP-Failure. */
    private static void notificationRoundEndsInFailure(EapAkaServer server, ReferenceEapAkaPeer peer)
            throws RefEapFormatException {
        assertEquals(FailureSignal.NOTIFICATION, server.failureSignal());
        byte[] notification = server.buildNotification(server.nextIdentifier()).encode();
        RefEapPacket seenByPeer = RefEapPacket.parse(notification);
        assertEquals(RefEapPacket.SUBTYPE_NOTIFICATION, seenByPeer.subtype());
        // RFC 4187 section 10.19: 16384, "General failure", used before authentication.
        assertEquals(16384, RefEapPacket.code16Of(seenByPeer.all(RefEapPacket.AT_NOTIFICATION).get(0)));

        byte[] acknowledgement = peer.respond(notification);
        assertNotNull(acknowledgement, "RFC 4187 section 6.1: the peer must answer a notification");
        assertEquals(RefEapPacket.SUBTYPE_NOTIFICATION, subtype(acknowledgement),
                "the peer acknowledges the failure notification (RFC 4187 section 9.11)");
        assertEquals(Result.FAILURE, server.acceptNotificationResponse(decode(acknowledgement)));
        assertEquals(FailureSignal.EAP_FAILURE, server.failureSignal());

        assertNull(peer.respond(server.buildFailure().encode()));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
        assertEquals(State.FAILED, server.state());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
    }

    // ---- full authentication ------------------------------------------------------------------

    @Test
    @DisplayName("full authentication: the peer accepts the server's Challenge, the server the peer's answer")
    void fullAuthentication() throws Exception {
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        AkaAuthCentre.Vector v = auc.next(RAND1);
        EapAkaServer server = server(v);
        ReferenceEapAkaPeer peer = peer(0);

        byte[] challenge = challenge(server);

        // Server -> peer, octet level (RFC 4187 section 9.3, 10.6, 10.7, 10.15).
        RefEapPacket seenByPeer = RefEapPacket.parse(challenge);
        assertEquals(RefEapPacket.CODE_REQUEST, seenByPeer.code());
        assertEquals(RefEapPacket.TYPE_AKA, seenByPeer.type());
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, seenByPeer.subtype());
        assertEquals(List.of(RefEapPacket.AT_RAND, RefEapPacket.AT_AUTN, RefEapPacket.AT_MAC),
                seenByPeer.attributes().stream().map(RefEapPacket.Attribute::type).toList());
        assertArrayEquals(v.rand(), RefEapPacket.sixteenOf(seenByPeer.all(RefEapPacket.AT_RAND).get(0)));
        assertArrayEquals(v.autn(), RefEapPacket.sixteenOf(seenByPeer.all(RefEapPacket.AT_AUTN).get(0)),
                "the AUTN of the vector reaches the peer unchanged");
        RefAkaKeys reference = RefAkaKeys.derive(IDENTITY_OCTETS, v.ik(), v.ck());
        assertTrue(RefEapPacket.macValid(reference.kAut(), challenge),
                "the server's AT_MAC verifies under the reference K_aut");

        byte[] response = peer.respond(challenge);
        assertNotNull(response);
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response),
                "the reference USIM accepted AUTN and the peer accepted AT_MAC");

        // Peer -> server.
        assertEquals(Result.SUCCESS, server.acceptResponse(decode(response), false),
                () -> "the product server refused the reference peer: " + server.failureReason());
        assertEquals(State.VERIFIED, server.state());

        byte[] success = server.buildSuccess().encode();
        assertNull(peer.respond(success));
        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());

        EapAkaServer.DerivedKeys keys = server.takeSessionKeys();
        assertArrayEquals(peer.msk(), keys.msk(), "both ends derive the same MSK (RFC 4187 section 7)");
        assertArrayEquals(peer.emsk(), keys.emsk(), "both ends derive the same EMSK");
        assertArrayEquals(reference.kAut(), keys.kAut());
        assertArrayEquals(reference.kEncr(), keys.kEncr());
    }

    // ---- a peer without the subscriber's key ---------------------------------------------------

    @Test
    @DisplayName("wrong key, honest card: AUTN does not verify, Authentication-Reject, EAP-Failure")
    void wrongKeyCardRejectsTheNetwork() {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v);
        ReferenceEapAkaPeer stranger = new ReferenceEapAkaPeer(OTHER_K, OTHER_OPC, 0, IDENTITY);

        byte[] response = stranger.respond(challenge(server));
        assertNotNull(response);
        assertEquals(RefEapPacket.SUBTYPE_AUTH_REJECT, subtype(response));

        assertEquals(Result.FAILURE, server.acceptResponse(decode(response), false));
        assertEquals(State.FAILED, server.state());
        assertEquals(FailureCause.PEER_AUTHENTICATION_REJECT, server.failureCause());
        // RFC 4187 section 6.3.3 case 2: EAP-Failure answers an Authentication-Reject.
        assertEquals(FailureSignal.EAP_FAILURE, server.failureSignal());
        assertNull(stranger.respond(server.buildFailure().encode()));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, stranger.outcome());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
    }

    @Test
    @DisplayName("wrong key, impostor that skips the AUTN check: its AT_MAC cannot verify, never a success")
    void wrongKeyImpostorIsRefused() throws Exception {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v);
        byte[] challenge = challenge(server);
        int identifier = challenge[1] & 0xff;

        // What a device holding another key can compute: RES, CK and IK of ITS key for this RAND.
        Milenage wrong = new Milenage(OTHER_K, OTHER_OPC);
        RefAkaKeys wrongKeys = RefAkaKeys.derive(IDENTITY_OCTETS, wrong.f4(v.rand()), wrong.f3(v.rand()));
        byte[] forged = RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, identifier, RefEapPacket.SUBTYPE_CHALLENGE,
                        List.of(RefEapPacket.res(wrong.f2(v.rand())),
                                RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16])))
                .encodeWithMac(wrongKeys.kAut());

        assertEquals(Result.FAILURE, server.acceptResponse(decode(forged), false));
        assertEquals(FailureCause.INVALID_MAC, server.failureCause());
        assertEquals(State.FAILED, server.state());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
        assertThrows(IllegalStateException.class, server::buildSuccess);
    }

    // ---- Authentication-Reject: the vector's AUTN is not the home network's --------------------

    @Test
    @DisplayName("bad AUTN: the right card refuses it with Authentication-Reject and accepts the EAP-Failure")
    void badAutnIsRejectedByTheCard() {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        // One bit of the MAC-A in AUTN (octets 8..15, TS 33.102 clause 6.3.2) is wrong.
        byte[] badAutn = flipBit(v.autn(), 15);
        EapAkaServer server = EapAkaServer.begin(IDENTITY_OCTETS, v.ck(), v.ik(), v.rand(), badAutn, v.xres(),
                NO_KDF_INPUT);
        ReferenceEapAkaPeer peer = peer(0);

        byte[] response = peer.respond(challenge(server));
        assertNotNull(response);
        assertEquals(RefEapPacket.SUBTYPE_AUTH_REJECT, subtype(response));
        assertEquals(6 + 2, response.length, "RFC 4187 section 9.5: no attribute");

        assertEquals(Result.FAILURE, server.acceptResponse(decode(response), false));
        assertEquals(FailureCause.PEER_AUTHENTICATION_REJECT, server.failureCause());
        assertEquals(FailureSignal.EAP_FAILURE, server.failureSignal());
        assertNull(peer.respond(server.buildFailure().encode()));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
    }

    // ---- synchronization failure and resynchronisation -----------------------------------------

    @Test
    @DisplayName("stale SQN: Synchronization-Failure, the AuC resynchronises on RAND + AUTS, the second Challenge succeeds")
    void synchronizationFailureThenResync() throws Exception {
        // The card has been in service (SEQ 1000); the AuC lost its counter and starts at 0.
        long cardSqn = 1000L << AkaAuthCentre.IND_BITS;
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        AkaAuthCentre.Vector stale = auc.next(RAND1);
        EapAkaServer server = server(stale);
        ReferenceEapAkaPeer peer = peer(cardSqn);

        byte[] first = challenge(server);
        byte[] syncFailure = peer.respond(first);
        assertNotNull(syncFailure);
        assertEquals(RefEapPacket.SUBTYPE_SYNC_FAILURE, subtype(syncFailure));
        byte[] autsOnTheWire = RefEapPacket.autsOf(
                RefEapPacket.parse(syncFailure).all(RefEapPacket.AT_AUTS).get(0));

        assertEquals(Result.SEND_CHALLENGE, server.acceptResponse(decode(syncFailure), false),
                () -> "the product server refused the Synchronization-Failure: " + server.failureReason());
        assertEquals(State.RESYNC_SENT, server.state());
        assertEquals(AkaAuthCentre.AUTS_LEN, server.auts().length);
        assertArrayEquals(autsOnTheWire, server.auts(), "AUTS as the card computed it (RFC 4187 section 10.9)");
        assertArrayEquals(stale.rand(), server.challengeRand(), "the RAND the AuC needs next to AUTS");

        // TS 33.102 clause 6.3.5: the AuC verifies AUTS with the RAND of the refused challenge.
        assertEquals(AkaAuthCentre.Resync.RESET, auc.resynchronise(server.challengeRand(), server.auts()));
        AkaAuthCentre.Vector fresh = auc.next(RAND2);
        server.beginResync(fresh.ck(), fresh.ik(), fresh.rand(), fresh.autn(), fresh.xres());
        assertEquals(State.CHALLENGE_SENT, server.state());

        byte[] second = challenge(server);
        assertNotEquals(first[1], second[1], "a new request carries a new Identifier (RFC 3748 section 4.1)");
        RefAkaKeys reference = RefAkaKeys.derive(IDENTITY_OCTETS, fresh.ik(), fresh.ck());
        assertTrue(RefEapPacket.macValid(reference.kAut(), second),
                "the second Challenge is keyed by the new vector (RFC 4187 section 3, Figure 4)");

        byte[] response = peer.respond(second);
        assertNotNull(response);
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response),
                "the card accepts the vector issued after resynchronisation");
        assertEquals(Result.SUCCESS, server.acceptResponse(decode(response), false),
                () -> "the product server refused the answer after resync: " + server.failureReason());
        assertNull(peer.respond(server.buildSuccess().encode()));
        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());
        assertArrayEquals(peer.msk(), server.takeSessionKeys().msk());
        assertEquals(1, server.resyncCount());
    }

    // ---- a tampered AT_MAC, each direction ------------------------------------------------------

    @Test
    @DisplayName("AT_MAC of the Challenge tampered on the way: Client-Error from the peer, EAP-Failure from the server")
    void tamperedMacServerToPeer() throws Exception {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v);
        ReferenceEapAkaPeer peer = peer(0);

        byte[] challenge = challenge(server);
        byte[] tampered = flipBit(challenge, macValueOffset(challenge));

        byte[] response = peer.respond(tampered);
        assertNotNull(response);
        // RFC 4187 section 6.3.1: an invalid AT_MAC is answered with Client-Error, code 0.
        assertEquals(RefEapPacket.SUBTYPE_CLIENT_ERROR, subtype(response));
        assertNull(peer.msk(), "no key is released by a peer that did not accept the server");

        assertEquals(Result.FAILURE, server.acceptResponse(decode(response), false));
        assertEquals(FailureCause.PEER_CLIENT_ERROR, server.failureCause());
        assertEquals(0, server.clientErrorCode().orElse(-1));
        // RFC 4187 section 6.3.3 case 1.
        assertEquals(FailureSignal.EAP_FAILURE, server.failureSignal());
        assertNull(peer.respond(server.buildFailure().encode()));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
    }

    @Test
    @DisplayName("AT_MAC of the answer tampered on the way: the server refuses, notifies, and ends in EAP-Failure")
    void tamperedMacPeerToServer() throws Exception {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v);
        ReferenceEapAkaPeer peer = peer(0);

        byte[] response = peer.respond(challenge(server));
        assertNotNull(response);
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response));
        byte[] tampered = flipBit(response, macValueOffset(response));

        assertEquals(Result.FAILURE, server.acceptResponse(decode(tampered), false));
        assertEquals(FailureCause.INVALID_MAC, server.failureCause());
        notificationRoundEndsInFailure(server, peer);
    }

    @Test
    @DisplayName("AT_RES of the answer tampered on the way: the MAC covers it, the server refuses")
    void tamperedResPeerToServer() throws Exception {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v);
        ReferenceEapAkaPeer peer = peer(0);

        byte[] response = peer.respond(challenge(server));
        assertNotNull(response);
        // The last octet of RES: Type, Length, two octets of bit length, then RES (RFC 4187 section 10.8).
        int resAt = RefEapPacket.parse(response).all(RefEapPacket.AT_RES).get(0).offset() + 4;
        byte[] tampered = flipBit(response, resAt + v.xres().length - 1);

        assertEquals(Result.FAILURE, server.acceptResponse(decode(tampered), false));
        assertEquals(FailureCause.INVALID_MAC, server.failureCause(),
                "RFC 4187 section 10.15: AT_MAC is checked before any other attribute");
        notificationRoundEndsInFailure(server, peer);
    }
}
