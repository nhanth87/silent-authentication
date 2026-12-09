/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.lab;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import et.restlink.sas.entitlement.eap.EapAkaAttributes;
import et.restlink.sas.entitlement.eap.EapAkaMessage;
import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.lab.LabSimAkaCard;
import et.restlink.sas.entitlement.lab.LabSimAkaCard.Answer;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * The lab SIM card against the server the ECS runs, on the vector an operator AuC would
 * hand it: one server instance builds the Challenge and verifies the answer, the way
 * {@code EntitlementSbb} keeps it in the session.
 *
 * <p><b>The vector is published data</b>, not something this test computes: 3GPP
 * TS 35.208 clause 4.3, test set 1 — K, OPc, RAND, SQN, AMF, f1 (MAC-A), f2 (RES),
 * f3 (CK), f4 (IK), f5 (AK) — with AUTN put together as TS 33.102 clause 6.3.2 defines
 * it, {@code (SQN xor AK) || AMF || MAC}. The card holds K and OPc and has to arrive at
 * the same RES by itself, after it has verified that AUTN.</p>
 */
class LabSimAkaCardTest {

    private static final HexFormat HEX = HexFormat.of();

    private static final String IMSI = "655010000000001";
    private static final byte[] IDENTITY = IMSI.getBytes(StandardCharsets.US_ASCII);

    // TS 35.208 clause 4.3, test set 1.
    private static final byte[] K = HEX.parseHex("465b5ce8b199b49faa5f0a2ee238a6bc");
    private static final byte[] OPC = HEX.parseHex("cd63cb71954a9f4e48a5994e37a02baf");
    private static final byte[] RAND = HEX.parseHex("23553cbe9637a89d218ae64dae47bf35");
    private static final byte[] SQN = HEX.parseHex("ff9bb4d0b607");
    private static final byte[] AMF = HEX.parseHex("b9b9");
    private static final byte[] MAC_A = HEX.parseHex("4a9ffac354dfafb3");
    private static final byte[] RES = HEX.parseHex("a54211d5e3ba50bf");
    private static final byte[] AK = HEX.parseHex("aa689c648370");
    private static final byte[] CK = HEX.parseHex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
    private static final byte[] IK = HEX.parseHex("f769bcd751044604127672711c6d3441");
    private static final byte[] AUTN = autn();

    // TS 35.208 clause 4.3, test set 3: another subscriber.
    private static final byte[] OTHER_K = HEX.parseHex("fec86ba6eb707ed08905757b1bb44b8f");
    private static final byte[] OTHER_OPC = HEX.parseHex("1006020f0a478bf6b699f15c062e42b3");

    /** One SEQ below the vector, same IND: the vector is the next fresh one (TS 33.102 Annex C.2.2). */
    private static final long SQN_JUST_BEFORE = 0xff9bb4d0b607L - 32;

    private static byte[] autn() {
        byte[] out = new byte[16];
        for (int i = 0; i < 6; i++) {
            out[i] = (byte) (SQN[i] ^ AK[i]);
        }
        System.arraycopy(AMF, 0, out, 6, 2);
        System.arraycopy(MAC_A, 0, out, 8, 8);
        return out;
    }

    private static String base64(byte[] raw) {
        return Base64.getEncoder().encodeToString(raw);
    }

    private static EapPacket packet(String b64) {
        return EapPacket.parse(Base64.getDecoder().decode(b64), 0);
    }

    private static EapAkaServer server(byte[] autn) {
        return EapAkaServer.begin(IDENTITY, CK, IK, RAND, autn, RES, new byte[0]);
    }

    private static LabSimAkaCard card() {
        return new LabSimAkaCard(IMSI, IMSI, K, OPC, SQN_JUST_BEFORE);
    }

    @Test
    void theLabCredentialsAreTheOnesOfTheSimulators() {
        assertEquals(HEX.formatHex(K), LabSimAkaCard.DEFAULT_K_HEX);
        assertEquals(HEX.formatHex(OPC), LabSimAkaCard.DEFAULT_OPC_HEX);
    }

    @Test
    void theServerVerifiesTheCardOnTheSameSession() {
        EapAkaServer server = server(AUTN);
        EapPacket challenge = server.buildChallenge(1, false);
        LabSimAkaCard card = card();

        String responseB64 = card.respond(base64(challenge.encode()));

        assertEquals(Answer.CHALLENGE_RESPONSE, card.lastAnswer());
        EapPacket response = packet(responseB64);
        assertEquals(EapPacket.Code.RESPONSE, response.code());
        assertEquals(challenge.identifier(), response.identifier());
        assertEquals(challenge.type(), response.type(), "the method type must mirror the Challenge");
        EapAkaMessage message = EapAkaMessage.parse(response);
        assertEquals(64, EapAkaAttributes.resBitsOf(message.attribute(EapAkaAttributes.AT_RES)));
        assertEquals(HEX.formatHex(RES),
                HEX.formatHex(EapAkaAttributes.resOf(message.attribute(EapAkaAttributes.AT_RES))),
                "f2 of the test set, computed by the card from K, OPc and RAND");

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(response, false),
                () -> "card response rejected: " + server.failureReason().orElse("?"));
        assertEquals(EapAkaServer.State.VERIFIED, server.state());
    }

    @Test
    void anAnswerToAChallengeTheServerNeverSentIsNotAccepted() {
        // The card answers the Challenge of one session; a second server holding the same
        // vector has sent nothing, so there is nothing for the answer to answer.
        String responseB64 = card().respond(base64(server(AUTN).buildChallenge(1, false).encode()));
        EapAkaServer other = server(AUTN);

        assertEquals(EapAkaServer.Result.DISCARDED, other.acceptResponse(packet(responseB64), false));
        assertThrows(IllegalStateException.class, other::takeSessionKeys);
    }

    @Test
    void theCardAuthenticatesTheNetworkBeforeItAnswers() {
        byte[] forged = AUTN.clone();
        forged[8] ^= 0x01;   // first octet of MAC-A
        EapAkaServer server = server(forged);
        LabSimAkaCard card = card();

        String responseB64 = card.respond(base64(server.buildChallenge(1, false).encode()));

        assertEquals(Answer.AUTHENTICATION_REJECT, card.lastAnswer());
        assertNull(EapAkaMessage.parse(packet(responseB64)).attribute(EapAkaAttributes.AT_RES));
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(packet(responseB64), false));
        assertEquals(EapAkaServer.FailureCause.PEER_AUTHENTICATION_REJECT, server.failureCause());
    }

    @Test
    void anotherSubscribersCardCannotAnswerTheChallenge() {
        EapAkaServer server = server(AUTN);
        LabSimAkaCard other = new LabSimAkaCard("655010000000002", "655010000000002",
                OTHER_K, OTHER_OPC, SQN_JUST_BEFORE);

        String responseB64 = other.respond(base64(server.buildChallenge(1, false).encode()));

        // Its key gives another XMAC: to this card the Challenge is not from its network.
        assertEquals(Answer.AUTHENTICATION_REJECT, other.lastAnswer());
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(packet(responseB64), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertThrows(IllegalStateException.class, server::takeSessionKeys);
    }

    @Test
    void aChallengeWhoseMacTheCardCannotVerifyGetsNoRes() {
        // Right key, right AUTN, but the server keyed its MAC with another identity string.
        EapAkaServer server = EapAkaServer.begin(
                ("0" + IMSI + "@nai.epc.mnc001.mcc655.3gppnetwork.org").getBytes(StandardCharsets.US_ASCII),
                CK, IK, RAND, AUTN, RES, new byte[0]);
        LabSimAkaCard card = card();

        String responseB64 = card.respond(base64(server.buildChallenge(1, false).encode()));

        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
        assertNull(EapAkaMessage.parse(packet(responseB64)).attribute(EapAkaAttributes.AT_RES));
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(packet(responseB64), false));
        assertEquals(EapAkaServer.FailureCause.PEER_CLIENT_ERROR, server.failureCause());
    }

    @Test
    void akaPrimeIsRefusedRatherThanFaked() {
        // The server's own Challenge, announced as EAP-AKA' (method type 50).
        byte[] akaPrime = server(AUTN).buildChallenge(1, false).encode();
        akaPrime[4] = 50;

        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> card().respond(base64(akaPrime)));
        assertTrue(e.getMessage().contains("EAP-AKA'"));
    }

    @Test
    void aChallengeWithoutRandIsAClientError() {
        // Built with the attribute factories: AT_AUTN and AT_MAC, no AT_RAND (RFC 4187 §9.3).
        byte[] noRand = EapAkaMessage.of(EapPacket.Code.REQUEST, 1, EapAkaMessage.SUBTYPE_CHALLENGE,
                List.of(EapAkaAttributes.autn(AUTN), EapAkaAttributes.mac(new byte[16]))).encode();
        LabSimAkaCard card = card();

        card.respond(base64(noRand));

        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
        assertEquals(SQN_JUST_BEFORE, card.sqn(), "the USIM was not asked");
    }
}
