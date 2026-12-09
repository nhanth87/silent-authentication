/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapAkaServer.FailureCause;
import et.restlink.sas.entitlement.eap.EapAkaServer.Result;
import et.restlink.sas.entitlement.eap.EapAkaServer.State;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.lab.LabSimAkaCard;
import et.restlink.sas.entitlement.lab.LabSimAkaCard.Answer;

/**
 * The lab card as a USIM, measured against the reference authentication centre of this
 * package (which shares no code with it): the card must accept what the AuC issues,
 * refuse what it did not issue, and produce an AUTS the AuC verifies. The EAP side is the
 * product {@link EapAkaServer}, as in the lab.
 */
class LabSimAkaCardOracleTest {

    private static final HexFormat HEX = HexFormat.of();

    /** 3GPP TS 35.208 clause 4.3, test set 1 — the lab subscriber of the simulators. */
    private static final byte[] K = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][1]);
    private static final byte[] OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][6]);
    private static final byte[] OTHER_K = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][1]);
    private static final byte[] OTHER_OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][6]);
    private static final byte[] RAND1 = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][2]);
    private static final byte[] RAND2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);
    private static final byte[] AMF = {(byte) 0x80, 0x00};

    private static final String IMSI = "636010000000001";
    private static final String NAI = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";

    private static EapAkaServer server(AkaAuthCentre.Vector v, String identity) {
        return EapAkaServer.begin(identity.getBytes(StandardCharsets.UTF_8), v.ck(), v.ik(), v.rand(),
                v.autn(), v.xres(), new byte[0]);
    }

    private static String challenge(EapAkaServer server) {
        return Base64.getEncoder().encodeToString(
                server.buildChallenge(server.nextIdentifier(), false).encode());
    }

    private static EapPacket packet(String b64) {
        return EapPacket.parse(Base64.getDecoder().decode(b64), 0);
    }

    private static int subtype(String b64) {
        return Base64.getDecoder().decode(b64)[5] & 0xff;
    }

    @Test
    @DisplayName("the card's default credentials are the simulators' (TS 35.208 test set 1): it accepts the AuC's vector")
    void defaultCardAcceptsTheAucVector() {
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        AkaAuthCentre.Vector v = auc.next(RAND1);
        EapAkaServer server = server(v, NAI);
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI);

        String response = card.respond(challenge(server));

        assertEquals(Answer.CHALLENGE_RESPONSE, card.lastAnswer());
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response));
        assertEquals(Result.SUCCESS, server.acceptResponse(packet(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(auc.sqn(), card.sqn(), "the card's SQNms is the sequence number of the accepted vector");
        // RES on the wire is the XRES the AuC computed (RFC 4187 section 10.8: bit length, then RES).
        byte[] wire = Base64.getDecoder().decode(response);
        try {
            assertArrayEquals(v.xres(), RefEapPacket.resOf(RefEapPacket.parse(wire).all(RefEapPacket.AT_RES).get(0)));
        } catch (RefEapFormatException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    @DisplayName("a vector of another subscriber's key: AUTN does not verify, Authentication-Reject, never a RES")
    void vectorOfAnotherKeyIsRejected() {
        AkaAuthCentre.Vector v = new AkaAuthCentre(OTHER_K, OTHER_OPC, 0, AMF).next(RAND1);
        EapAkaServer server = server(v, NAI);
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI);

        String response = card.respond(challenge(server));

        assertEquals(Answer.AUTHENTICATION_REJECT, card.lastAnswer());
        assertEquals(RefEapPacket.SUBTYPE_AUTH_REJECT, subtype(response));
        assertEquals(Result.FAILURE, server.acceptResponse(packet(response), false));
        assertEquals(FailureCause.PEER_AUTHENTICATION_REJECT, server.failureCause());
        assertEquals(0, card.sqn(), "a refused vector does not move the card's sequence number");
    }

    @Test
    @DisplayName("one wrong bit in AUTN: Authentication-Reject")
    void tamperedAutnIsRejected() {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        byte[] autn = v.autn();
        autn[9] ^= 0x10;
        EapAkaServer server = EapAkaServer.begin(NAI.getBytes(StandardCharsets.UTF_8), v.ck(), v.ik(), v.rand(),
                autn, v.xres(), new byte[0]);
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI);

        assertEquals(RefEapPacket.SUBTYPE_AUTH_REJECT, subtype(card.respond(challenge(server))));
        assertEquals(Answer.AUTHENTICATION_REJECT, card.lastAnswer());
    }

    @Test
    @DisplayName("stale SQN: the card's AUTS is one the AuC verifies; the vector issued after resync is accepted")
    void staleSequenceNumberThenResync() {
        long cardSqn = 1000L << AkaAuthCentre.IND_BITS;
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        EapAkaServer server = server(auc.next(RAND1), NAI);
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI, K, OPC, cardSqn);

        String syncFailure = card.respond(challenge(server));

        assertEquals(Answer.SYNCHRONIZATION_FAILURE, card.lastAnswer());
        assertEquals(RefEapPacket.SUBTYPE_SYNC_FAILURE, subtype(syncFailure));
        assertEquals(Result.SEND_CHALLENGE, server.acceptResponse(packet(syncFailure), false),
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(State.RESYNC_SENT, server.state());
        // TS 33.102 clause 6.3.5: the AuC recovers SQNms and verifies MAC-S.
        assertEquals(AkaAuthCentre.Resync.RESET, auc.resynchronise(server.challengeRand(), server.auts()));
        assertEquals(cardSqn, auc.sqn(), "the AuC took over the card's sequence number");

        AkaAuthCentre.Vector fresh = auc.next(RAND2);
        server.beginResync(fresh.ck(), fresh.ik(), fresh.rand(), fresh.autn(), fresh.xres());
        String response = card.respond(challenge(server));

        assertEquals(Answer.CHALLENGE_RESPONSE, card.lastAnswer());
        assertEquals(Result.SUCCESS, server.acceptResponse(packet(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(auc.sqn(), card.sqn());
    }

    @Test
    @DisplayName("the same vector twice: the second time its sequence number is not fresh (TS 33.102 Annex C.2.2)")
    void replayedVectorIsNotFresh() {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, 0, AMF).next(RAND1);
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI);

        card.respond(challenge(server(v, NAI)));
        assertEquals(Answer.CHALLENGE_RESPONSE, card.lastAnswer());
        card.respond(challenge(server(v, NAI)));
        assertEquals(Answer.SYNCHRONIZATION_FAILURE, card.lastAnswer());
    }

    @Test
    @DisplayName("a Challenge whose AT_MAC the card cannot verify gets a Client-Error, never AT_RES")
    void unverifiableMacIsNotAnswered() throws Exception {
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);

        // Tampered on the way.
        EapAkaServer server = server(auc.next(RAND1), NAI);
        byte[] wire = Base64.getDecoder().decode(challenge(server));
        wire[RefEapPacket.parse(wire).all(RefEapPacket.AT_MAC).get(0).offset() + 4] ^= 0x01;
        LabSimAkaCard card = new LabSimAkaCard(IMSI, NAI);
        String answer = card.respond(Base64.getEncoder().encodeToString(wire));
        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
        assertEquals(RefEapPacket.SUBTYPE_CLIENT_ERROR, subtype(answer));
        assertTrue(RefEapPacket.parse(Base64.getDecoder().decode(answer)).all(RefEapPacket.AT_RES).isEmpty());
        assertEquals(Result.FAILURE, server.acceptResponse(packet(answer), false));
        assertEquals(FailureCause.PEER_CLIENT_ERROR, server.failureCause());

        // Keyed with another identity: the server used the NAI, this card the bare IMSI
        // (RFC 4187 section 7: the identity enters the master key).
        EapAkaServer second = server(auc.next(RAND2), NAI);
        LabSimAkaCard bare = new LabSimAkaCard(IMSI);
        assertEquals(RefEapPacket.SUBTYPE_CLIENT_ERROR, subtype(bare.respond(challenge(second))));
        assertEquals(Answer.CLIENT_ERROR, bare.lastAnswer());
    }
}
