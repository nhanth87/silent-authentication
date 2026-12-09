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
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atRes8;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.concat;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.packet;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.sign;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Random;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Responses the server must refuse, or must tolerate, by the letter of RFC 4187 §8.1
 * (attribute framing, skippable and non-skippable ranges), §10.1 (which attribute may
 * appear in which message) and §6.3.2 (malformed, unrecognised, invalid and duplicate
 * attributes are errors). Unless the MAC is the point, every packet carries a valid
 * MAC, so that the refusal can only come from the rule under test.
 */
class EapAkaMalformedPacketTest {

    private static EapAkaServer challenged() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        return server;
    }

    private static void assertRefused(EapAkaServer server, byte[] response, String reasonPart) {
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains(reasonPart),
                () -> "expected a reason naming '" + reasonPart + "', got: "
                        + server.failureReason().orElse("?"));
        // RFC 4187 §6.3.2: an error the server finds in a response is notified.
        assertEquals(EapAkaServer.FailureSignal.NOTIFICATION, server.failureSignal());
    }

    private static void assertAccepted(byte[] response) {
        EapAkaServer server = challenged();
        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    /**
     * A Challenge response with AT_RES, one extra attribute and AT_MAC, correctly signed.
     *
     * @param extra one encoded attribute; its length must be a multiple of 4
     */
    private static byte[] responseWith(byte[] extra) {
        return sign(packet(2, ID, 1, atRes8(XRES), extra, atMacZero()),
                8 + 12 + extra.length + 4, kAut());
    }

    // ---- duplicates and unknown attributes (E-19) -------------------------------

    @Test
    @DisplayName("E-19: a duplicate attribute is an error (§6.3.2)")
    void duplicateAttribute() {
        assertRefused(challenged(), responseWith(atRes8(XRES)), "duplicate");
    }

    @Test
    @DisplayName("E-19: two AT_MAC attributes are a duplicate, whatever they contain")
    void duplicateMac() {
        byte[] response = sign(packet(2, ID, 1, atRes8(XRES), atMacZero(), atMacZero()), 8 + 12 + 4, kAut());

        assertRefused(challenged(), response, "duplicate attribute AT_MAC");
    }

    @Test
    @DisplayName("E-19: an unrecognised non-skippable attribute (type 0–127) is an error (§8.1)")
    void unknownNonSkippableAttribute() {
        // Type 99 is unassigned in RFC 4187 §11; Length 1, two value octets.
        assertRefused(challenged(), responseWith(hex("63 01 0000")), "non-skippable");
    }

    @Test
    @DisplayName("E-19: an unrecognised skippable attribute (type 128–255) is ignored and the rest is processed (§8.1)")
    void unknownSkippableAttributeIsIgnored() {
        // Type 200 is unassigned in RFC 4187 §11; Length 2, six value octets.
        assertAccepted(responseWith(hex("c8 02 010203040506")));
    }

    @Test
    @DisplayName("E-06/E-08: AT_KDF (24, RFC 5448) is not an EAP-AKA attribute — non-skippable, so an error; AT_BIDDING (136) is skipped")
    void akaPrimeAttributesAreNotEapAka() {
        assertRefused(challenged(), responseWith(hex("18 01 0001")), "non-skippable attribute AT_KDF");
        assertAccepted(responseWith(hex("88 01 8000")));
    }

    // ---- attributes that RFC 4187 §10.1 does not allow in this message ------------

    @Test
    @DisplayName("§10.1: AT_IDENTITY, AT_RAND, AT_AUTS and AT_PADDING do not belong in a Challenge response")
    void attributesOfOtherMessages() {
        // AT_IDENTITY: Length 2, actual length 4, "0123".
        assertRefused(challenged(), responseWith(hex("0e 02 0004 30313233")), "AT_IDENTITY is not allowed");
        assertRefused(challenged(), responseWith(concat(hex("01 05 0000"), new byte[16])), "AT_RAND is not allowed");
        assertRefused(challenged(), responseWith(concat(hex("04 04"), new byte[14])), "AT_AUTS is not allowed");
        assertRefused(challenged(), responseWith(hex("06 01 0000")), "AT_PADDING is not allowed");
    }

    @Test
    @DisplayName("§6.2: AT_RESULT_IND from the peer is invalid when the server did not send it — and it never does")
    void resultIndWasNotOffered() {
        assertRefused(challenged(), responseWith(hex("87 01 0000")), "AT_RESULT_IND is not allowed");
    }

    @Test
    @DisplayName("§9.4: AT_IV and AT_ENCR_DATA in a Challenge response must not stop a server that does not implement them")
    void encryptedAttributesAreTolerated() {
        // AT_IV: Length 5, 2 reserved octets, 16-octet IV. AT_ENCR_DATA: Length 5, 2 reserved, 16 octets.
        byte[] iv = concat(hex("81 05 0000"), new byte[16]);
        byte[] encrData = concat(hex("82 05 0000"), new byte[16]);

        assertAccepted(responseWith(concat(iv, encrData)));
    }

    // ---- AT_CHECKCODE (§10.13) --------------------------------------------------

    @Test
    @DisplayName("§10.13: an AT_CHECKCODE without a checkcode is correct when no AKA-Identity round took place")
    void emptyCheckcodeIsAccepted() {
        // Type 134, Length 1, two reserved octets, no checkcode.
        assertAccepted(responseWith(hex("86 01 0000")));
    }

    @Test
    @DisplayName("§10.13: a 20-octet checkcode claims an AKA-Identity round that never happened — invalid")
    void checkcodeOverNothingIsInvalid() {
        // Type 134, Length 6 (24 octets), two reserved octets, 20-octet checkcode.
        assertRefused(challenged(), responseWith(concat(hex("86 06 0000"), new byte[20])),
                "invalid AT_CHECKCODE");
        // Length 2: six value octets, neither 0 nor 20 octets of checkcode.
        assertRefused(challenged(), responseWith(hex("86 02 0000 01020304")), "AT_CHECKCODE");
    }

    // ---- malformed attributes -----------------------------------------------------

    @Test
    @DisplayName("E-01: an attribute Length of 0 is malformed (§8.1: the value is two or more octets)")
    void zeroAttributeLength() {
        byte[] response = sign(
                packet(2, ID, 1, atRes8(XRES), atMacZero(), hex("c8 00 0000")), 8 + 12 + 4, kAut());

        assertRefused(challenged(), response, "Length 0");
    }

    @Test
    @DisplayName("E-01: an attribute whose Length runs past the packet is malformed")
    void attributeRunsPastThePacket() {
        // AT_RES claims Length 9 (36 octets) in a packet that has 32 octets of attributes.
        byte[] response = packet(2, ID, 1, concat(hex("03 09 0040"), XRES), atMacZero());

        assertRefused(challenged(), response, "octets remain");
    }

    @Test
    @DisplayName("E-03: an AT_MAC that is not Length 5 does not verify")
    void shortMac() {
        // AT_MAC with Length 4: two reserved octets and only 12 octets of MAC.
        byte[] response = packet(2, ID, 1, atRes8(XRES), concat(hex("0b 04 0000"), new byte[12]));

        EapAkaServer server = challenged();
        assertRefused(server, response, "AT_MAC");
        assertEquals(EapAkaServer.FailureCause.INVALID_MAC, server.failureCause());
    }

    @Test
    @DisplayName("E-04: an AT_RES bit length outside 32–128, or larger than the octets carried, is malformed (§10.8)")
    void resBitLength() {
        // 16 bits: below the floor.
        assertRefused(challenged(),
                sign(packet(2, ID, 1, concat(hex("03 03 0010"), XRES), atMacZero()), 8 + 12 + 4, kAut()),
                "AT_RES declares 16 bits");
        // 136 bits: above the ceiling.
        assertRefused(challenged(),
                sign(packet(2, ID, 1, concat(hex("03 03 0088"), XRES), atMacZero()), 8 + 12 + 4, kAut()),
                "AT_RES declares 136 bits");
        // 128 bits declared, 8 octets carried.
        assertRefused(challenged(),
                sign(packet(2, ID, 1, concat(hex("03 03 0080"), XRES), atMacZero()), 8 + 12 + 4, kAut()),
                "AT_RES declares 128 bits but carries 8 octets");
    }

    @Test
    @DisplayName("E-04: a bit length that is not a whole number of octets never equals a whole-octet XRES")
    void oddResBitLength() {
        // 63 bits declared over the 8 octets of the right RES.
        assertRefused(challenged(),
                sign(packet(2, ID, 1, concat(hex("03 03 003f"), XRES), atMacZero()), 8 + 12 + 4, kAut()),
                "AT_RES does not match");
    }

    // ---- EAP-AKA header and Subtype (E-02) ---------------------------------------

    @Test
    @DisplayName("E-02: a response without a complete EAP-AKA header is undecodable")
    void truncatedEapAkaHeader() {
        // Code 2, Identifier, Length 6, Type 23, Subtype 1 — the two reserved octets are missing.
        assertRefused(challenged(), hex("02 2a 0006 17 01"), "undecodable");
    }

    @Test
    @DisplayName("E-02: a Subtype the server does not expect in a response is an error (§6.3.2)")
    void unexpectedSubtypes() {
        assertRefused(challenged(), packet(2, ID, 5), "unexpected EAP-AKA Subtype in the response: AKA-Identity");
        assertRefused(challenged(), packet(2, ID, 12), "AKA-Notification");
        assertRefused(challenged(), packet(2, ID, 13), "AKA-Reauthentication");
        assertRefused(challenged(), packet(2, ID, 99), "Subtype 99");
    }

    @Test
    @DisplayName("E-02: the old layout — attributes straight after the Type octet, 1-octet value lengths — is refused")
    void preRfcLayoutIsRefused() {
        // What the codec produced before: Type 23, then AT_MAC(11) with "length 16", AT_RES(3) with "length 8".
        byte[] old = concat(hex("02 2a 0021 17 0b 10"), new byte[16], hex("03 08"), XRES);

        EapAkaServer server = challenged();
        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(old), false));
        assertEquals(EapAkaServer.FailureCause.PROTOCOL_ERROR, server.failureCause());
    }

    // ---- hostile input -------------------------------------------------------------

    @Test
    @DisplayName("Random Type-Data behind a valid EAP header never authenticates and never throws")
    void fuzzNeverAuthenticates() {
        Random random = new Random(41870L);
        for (int i = 0; i < 20_000; i++) {
            byte[] typeData = new byte[random.nextInt(64)];
            random.nextBytes(typeData);
            if (typeData.length > 0 && random.nextBoolean()) {
                // Half of the cases carry a Subtype the server dispatches on.
                typeData[0] = (byte) new int[] {1, 2, 4, 14}[random.nextInt(4)];
            }
            int length = 5 + typeData.length;
            if (length < EapPacket.MIN_PACKET_LEN) {
                continue;
            }
            byte[] encoded = concat(new byte[] {2, (byte) ID, (byte) (length >>> 8), (byte) length, 23}, typeData);
            EapAkaServer server = challenged();

            EapAkaServer.Result result = server.acceptResponse(parse(encoded), false);

            assertNotEquals(EapAkaServer.Result.SUCCESS, result);
            assertNotEquals(EapAkaServer.State.VERIFIED, server.state());
        }
    }
}
