/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.lab;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import et.restlink.sas.entitlement.eap.EapAkaKeys;
import et.restlink.sas.entitlement.eap.EapAkaServer;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.lab.LabSimAkaCard.Answer;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The lab card as a USIM against published values, and its answers octet for octet.
 *
 * <p><b>Source of the quintuplet:</b> 3GPP TS 35.208 clause 4.3, test set 1 (the row is
 * the first of {@link MilenageTest#TS_35_208_SETS}): K, RAND, SQN, AMF, OPc, f1 (MAC-A),
 * f2 (RES), f3 (CK), f4 (IK), f5 (AK), f5* (AK for resynchronisation). AUTN is put
 * together from those values as TS 33.102 clause 6.3.2 defines it,
 * {@code (SQN xor AK) || AMF || MAC}; nothing here is computed with the class under
 * test, except MAC-S of AUTS, which the document does not print for an all-zero AMF.</p>
 *
 * <p>The packet layouts are written out by hand from RFC 4187 (§8.1 header, §9.5, §9.6,
 * §9.9, §10.8 AT_RES, §10.9 AT_AUTS, §10.15 AT_MAC, §10.20 AT_CLIENT_ERROR_CODE).</p>
 */
class LabSimAkaCardCodecTest {

    private static final HexFormat HEX = HexFormat.of();

    private static final String[] SET1 = MilenageTest.TS_35_208_SETS[0];
    private static final byte[] K = HEX.parseHex(SET1[1]);
    private static final byte[] RAND = HEX.parseHex(SET1[2]);
    private static final byte[] SQN = HEX.parseHex(SET1[3]);
    private static final byte[] AMF = HEX.parseHex(SET1[4]);
    private static final byte[] OPC = HEX.parseHex(SET1[6]);
    private static final byte[] MAC_A = HEX.parseHex(SET1[7]);
    private static final byte[] RES = HEX.parseHex(SET1[9]);
    private static final byte[] AK = HEX.parseHex(SET1[10]);
    private static final byte[] CK = HEX.parseHex(SET1[11]);
    private static final byte[] IK = HEX.parseHex(SET1[12]);
    private static final byte[] AK_STAR = HEX.parseHex(SET1[13]);
    /** TS 33.102 clause 6.3.2: AUTN = (SQN xor AK) || AMF || MAC. */
    private static final byte[] AUTN = concat(xor(SQN, AK), AMF, MAC_A);

    private static final long SQN_VALUE = Long.parseLong(SET1[3], 16);
    /** One SEQ below the vector, same IND: the vector is the next fresh one (TS 33.102 Annex C.2.2). */
    private static final long SQN_JUST_BEFORE = SQN_VALUE - 32;

    private static final String IMSI = "001010000000001";
    private static final String NAI = "0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org";
    private static final int ID = 7;

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    private static byte[] hmacSha1Truncated(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        return Arrays.copyOf(mac.doFinal(data), 16);
    }

    private static String base64(byte[] raw) {
        return Base64.getEncoder().encodeToString(raw);
    }

    private static String hexOf(String b64) {
        return HEX.formatHex(Base64.getDecoder().decode(b64));
    }

    private static EapPacket packet(String b64) {
        return EapPacket.parse(Base64.getDecoder().decode(b64), 0);
    }

    /** The server as the ECS starts it, with the published quintuplet. */
    private static EapAkaServer server(String identity, byte[] autn) {
        return EapAkaServer.begin(identity.getBytes(StandardCharsets.UTF_8), CK, IK, RAND, autn, RES, new byte[0]);
    }

    private static byte[] challenge(String identity) {
        return server(identity, AUTN).buildChallenge(ID, false).encode();
    }

    private static LabSimAkaCard card(String identity, long sqn) {
        return new LabSimAkaCard(IMSI, identity, K, OPC, sqn);
    }

    @Test
    @DisplayName("Known answer: the published AUTN is accepted and the Response carries the published RES, byte-exact")
    void knownAnswerResponse() throws Exception {
        EapAkaServer server = server(IMSI, AUTN);
        LabSimAkaCard card = card(IMSI, SQN_JUST_BEFORE);

        String response = card.respond(base64(server.buildChallenge(ID, false).encode()));

        assertEquals(Answer.CHALLENGE_RESPONSE, card.lastAnswer());
        byte[] unsigned = concat(
                HEX.parseHex("02" + "07" + "0028"),      // Code 2 Response, Identifier 7, Length 40
                HEX.parseHex("17" + "01" + "0000"),      // Type 23, Subtype 1 AKA-Challenge, Reserved
                HEX.parseHex("0b" + "05" + "0000"),      // AT_MAC, Length 5, Reserved
                new byte[16],                            // MAC, zero while it is computed
                HEX.parseHex("03" + "03" + "0040"),      // AT_RES, Length 3, RES length 64 bits
                RES);                                    // f2 of the test set
        byte[] kAut = EapAkaKeys.deriveSessionKeys(CK, IK, IMSI.getBytes(StandardCharsets.UTF_8)).kAut();
        byte[] expected = unsigned.clone();
        System.arraycopy(hmacSha1Truncated(kAut, unsigned), 0, expected, 12, 16);
        assertEquals(HEX.formatHex(expected), hexOf(response));

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(packet(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(SQN_VALUE, card.sqn());
    }

    @Test
    @DisplayName("Known answer: a stale SQN gives AT_AUTS = (SQNms xor f5*) || MAC-S, byte-exact, and no AT_MAC")
    void knownAnswerAuts() {
        // The card has already accepted this very sequence number.
        LabSimAkaCard card = card(IMSI, SQN_VALUE);

        String response = card.respond(base64(challenge(IMSI)));

        assertEquals(Answer.SYNCHRONIZATION_FAILURE, card.lastAnswer());
        // TS 33.102 clause 6.3.3: MAC-S = f1*(SQNms || RAND || AMF) with an all-zero AMF.
        byte[] macS = new Milenage(K, OPC).f1star(RAND, SQN, new byte[2]);
        byte[] auts = concat(xor(SQN, AK_STAR), macS);
        assertEquals(
                "02" + "07" + "0018"                      // Code 2, Identifier 7, Length 24
                + "17" + "04" + "0000"                    // Type 23, Subtype 4, Reserved
                + "04" + "04" + HEX.formatHex(auts),      // AT_AUTS, Length 4, 14 octets
                hexOf(response));
        assertEquals(SQN_VALUE, card.sqn(), "a refused vector does not move SQNms");
    }

    @Test
    @DisplayName("Annex C.2.1: a factory-new card refuses a jump of more than 2^28 in SEQ")
    void wrapAroundProtection() {
        LabSimAkaCard card = card(IMSI, 0);
        card.respond(base64(challenge(IMSI)));
        assertEquals(Answer.SYNCHRONIZATION_FAILURE, card.lastAnswer());
        assertEquals(0, card.sqn());
    }

    @Test
    @DisplayName("A wrong MAC in AUTN: Authentication-Reject, byte-exact, no attribute (§9.5)")
    void authenticationReject() {
        byte[] badAutn = AUTN.clone();
        badAutn[15] ^= 0x01;
        LabSimAkaCard card = card(IMSI, SQN_JUST_BEFORE);

        String response = card.respond(base64(server(IMSI, badAutn).buildChallenge(ID, false).encode()));

        assertEquals(Answer.AUTHENTICATION_REJECT, card.lastAnswer());
        assertEquals("02" + "07" + "0008" + "17" + "02" + "0000", hexOf(response));
        assertEquals(SQN_JUST_BEFORE, card.sqn());
    }

    @Test
    @DisplayName("An AT_MAC the card cannot verify: Client-Error code 0, byte-exact, and no AT_RES (§6.3.1, §9.9)")
    void clientErrorOnInvalidMac() {
        byte[] tampered = challenge(IMSI);
        tampered[tampered.length - 1] ^= 0x01;   // the last octet of the MAC
        LabSimAkaCard card = card(IMSI, SQN_JUST_BEFORE);

        String response = card.respond(base64(tampered));

        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
        assertEquals(
                "02" + "07" + "000c"                      // Code 2, Identifier 7, Length 12
                + "17" + "0e" + "0000"                    // Type 23, Subtype 14 Client-Error, Reserved
                + "16" + "01" + "0000",                   // AT_CLIENT_ERROR_CODE, Length 1, code 0
                hexOf(response));
    }

    @Test
    @DisplayName("E-17: the identity enters the master key — the NAI card answers, the bare-IMSI card reports an invalid MAC")
    void identityMustBeTheSameString() {
        EapAkaServer server = server(NAI, AUTN);
        String challenge = base64(server.buildChallenge(ID, false).encode());

        LabSimAkaCard bare = card(IMSI, SQN_JUST_BEFORE);
        bare.respond(challenge);
        assertEquals(Answer.CLIENT_ERROR, bare.lastAnswer());

        LabSimAkaCard nai = card(NAI, SQN_JUST_BEFORE);
        String response = nai.respond(challenge);
        assertEquals(Answer.CHALLENGE_RESPONSE, nai.lastAnswer());
        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(packet(response), false));
    }

    @Test
    @DisplayName("A Challenge without its mandatory attributes, or with one twice, is a Client-Error (§6.3.1, §9.3)")
    void malformedChallengeIsAClientError() {
        byte[] good = challenge(IMSI);

        // AT_MAC cut off: Length 48, AT_RAND and AT_AUTN only.
        byte[] noMac = Arrays.copyOf(good, 48);
        noMac[3] = 48;
        LabSimAkaCard card = card(IMSI, SQN_JUST_BEFORE);
        card.respond(base64(noMac));
        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
        assertEquals(SQN_JUST_BEFORE, card.sqn(), "the USIM was not asked");

        // AT_RAND twice (the second in the place of AT_AUTN).
        byte[] twoRands = good.clone();
        twoRands[28] = 0x01;
        card.respond(base64(twoRands));
        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());

        // An attribute type below 128 that RFC 4187 does not define (§8.1: non-skippable).
        byte[] unknown = good.clone();
        unknown[28] = 0x7f;
        card.respond(base64(unknown));
        assertEquals(Answer.CLIENT_ERROR, card.lastAnswer());
    }

    @Test
    @DisplayName("What is not an EAP-Request/AKA-Challenge is not answered at all")
    void refusals() {
        LabSimAkaCard card = card(IMSI, SQN_JUST_BEFORE);
        byte[] good = challenge(IMSI);

        // Announced as EAP-AKA' (Type 50).
        byte[] akaPrime = good.clone();
        akaPrime[4] = 50;
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> card.respond(base64(akaPrime)));
        assertTrue(e.getMessage().contains("EAP-AKA'"), e.getMessage());

        // A Response, not a Request.
        byte[] response = good.clone();
        response[0] = 2;
        assertThrows(IllegalStateException.class, () -> card.respond(base64(response)));

        // Another Subtype (12, AKA-Notification).
        byte[] notification = good.clone();
        notification[5] = 12;
        assertThrows(IllegalStateException.class, () -> card.respond(base64(notification)));

        assertThrows(IllegalStateException.class, () -> card.respond(base64(new byte[] {1, 2, 3})));
        assertThrows(IllegalStateException.class, () -> card.respond("not base64 !"));
        assertEquals(SQN_JUST_BEFORE, card.sqn());
    }

    @Test
    @DisplayName("Credentials are checked when the card is made: K and OPc 16 octets, SQN 48 bits")
    void credentialsAreChecked() {
        assertThrows(IllegalArgumentException.class, () -> new LabSimAkaCard(IMSI, IMSI, new byte[15], OPC, 0));
        assertThrows(IllegalArgumentException.class, () -> new LabSimAkaCard(IMSI, IMSI, K, new byte[17], 0));
        assertThrows(IllegalArgumentException.class, () -> new LabSimAkaCard(IMSI, IMSI, K, OPC, -1));
        assertThrows(IllegalArgumentException.class, () -> new LabSimAkaCard(IMSI, IMSI, K, OPC, 1L << 48));
    }

    @Test
    @DisplayName("LabSimCardMain: the environment provisions the card; a bad key is reported without its value")
    void cliCredentialsFromTheEnvironment() {
        String challenge = base64(challenge(IMSI));

        // Nothing set: the lab subscriber with SQN 0, for which the published SQN is too far ahead.
        LabSimAkaCard fresh = LabSimCardMain.card(IMSI, IMSI, java.util.Map.of());
        fresh.respond(challenge);
        assertEquals(Answer.SYNCHRONIZATION_FAILURE, fresh.lastAnswer());

        LabSimAkaCard inService = LabSimCardMain.card(IMSI, IMSI,
                java.util.Map.of(LabSimCardMain.ENV_SQN, Long.toString(SQN_JUST_BEFORE)));
        inService.respond(challenge);
        assertEquals(Answer.CHALLENGE_RESPONSE, inService.lastAnswer());

        // Another subscriber's key (test set 3): the network's AUTN does not verify.
        LabSimAkaCard other = LabSimCardMain.card(IMSI, IMSI, java.util.Map.of(
                LabSimCardMain.ENV_K, MilenageTest.TS_35_208_SETS[2][1],
                LabSimCardMain.ENV_OPC, MilenageTest.TS_35_208_SETS[2][6],
                LabSimCardMain.ENV_SQN, Long.toString(SQN_JUST_BEFORE)));
        other.respond(challenge);
        assertEquals(Answer.AUTHENTICATION_REJECT, other.lastAnswer());

        String notAKey = "465b5ce8b199b49faa5f0a2ee238a6zz";
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> LabSimCardMain.card(IMSI, IMSI, java.util.Map.of(LabSimCardMain.ENV_K, notAKey)));
        assertTrue(e.getMessage().contains(LabSimCardMain.ENV_K), e.getMessage());
        assertTrue(!e.getMessage().contains("465b5ce8"), "the value must not be echoed");
        assertThrows(IllegalArgumentException.class,
                () -> LabSimCardMain.card(IMSI, IMSI, java.util.Map.of(LabSimCardMain.ENV_SQN, "soon")));
    }

    @Test
    @DisplayName("The default credentials are TS 35.208 test set 1, the lab subscriber of the simulators")
    void defaultCredentials() {
        assertEquals(SET1[1], LabSimAkaCard.DEFAULT_K_HEX);
        assertEquals(SET1[6], LabSimAkaCard.DEFAULT_OPC_HEX);
    }
}
