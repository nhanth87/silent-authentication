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
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atMacZero;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challenge;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.concat;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hexOf;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hmacSha1Truncated;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut2;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.packet;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.sign;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * AT_MAC (RFC 4187 §10.15): HMAC-SHA1-128 over the whole EAP packet — EAP header,
 * EAP-AKA header, every attribute — with the MAC field zero; and the rule of §9.3 that
 * a Challenge always carries one.
 */
class EapAkaMacTest {

    private static final byte[] NONE = new byte[0];

    // ---- the server ------------------------------------------------------------------

    @Test
    @DisplayName("E-02/E-03/E-09/E-10: the Challenge is byte-exact — Subtype 1, reserved octets, AT_MAC over the packet")
    void challengeIsByteExact() {
        byte[] expected = challenge(ID, RAND, AUTN, kAut());

        byte[] actual = server().buildChallenge(ID, false).encode();

        assertEquals(hexOf(expected), hexOf(actual));
    }

    @Test
    @DisplayName("E-09: the Challenge carries exactly AT_RAND, AT_AUTN and AT_MAC (§9.3), and the MAC is not a placeholder")
    void challengeAlwaysCarriesAMac() {
        EapAkaMessage message = EapAkaMessage.parse(server().buildChallenge(ID, false));

        assertEquals(EapPacket.Code.REQUEST, message.code());
        assertEquals(EapAkaMessage.SUBTYPE_CHALLENGE, message.subtype());
        assertEquals(List.of(EapAkaAttributes.AT_RAND, EapAkaAttributes.AT_AUTN, EapAkaAttributes.AT_MAC),
                message.attributes().stream().map(EapAkaAttributes.Attribute::type).toList());
        assertArrayEquals(RAND, EapAkaAttributes.randOf(message.attribute(EapAkaAttributes.AT_RAND)));
        assertArrayEquals(AUTN, EapAkaAttributes.autnOf(message.attribute(EapAkaAttributes.AT_AUTN)));
        assertFalse(java.util.Arrays.equals(new byte[16],
                EapAkaAttributes.macOf(message.attribute(EapAkaAttributes.AT_MAC))));
        assertTrue(message.verifyMac(kAut(), NONE));
    }

    @Test
    @DisplayName("E-10: the MAC covers the EAP header — the same Response under another Identifier does not verify")
    void macCoversTheEapHeader() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        // Signed for Identifier ID, then the Identifier octet is rewritten.
        byte[] response = challengeResponse(ID, XRES, kAut());
        byte[] moved = response.clone();
        moved[1] = (byte) (ID + 1);
        EapAkaServer other = server();
        other.buildChallenge(ID + 1, false);

        assertEquals(EapAkaServer.Result.FAILURE, other.acceptResponse(parse(moved), false));
        assertTrue(other.failureReason().orElse("").contains("AT_MAC"),
                () -> "reason was: " + other.failureReason().orElse("?"));
        // The untouched packet verifies, so the refusal above is the header and nothing else.
        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§10.15: a flipped MAC bit fails closed and names AT_MAC")
    void tamperedMac() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] response = challengeResponse(ID, XRES, kAut());
        response[response.length - 1] ^= 0x01;

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains("AT_MAC"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§10.15: a flipped RES bit under the old MAC is a MAC failure, not a RES failure")
    void macIsCheckedBeforeRes() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] response = challengeResponse(ID, XRES, kAut());
        response[8 + 4] ^= 0x01;   // first RES octet

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertTrue(server.failureReason().orElse("").contains("AT_MAC"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§10.15: with an invalid MAC nothing else is looked at — not even an attribute that would be an error")
    void invalidMacHidesEverythingElse() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        // An unrecognised non-skippable attribute (type 99) and a zero MAC.
        byte[] response = packet(2, ID, 1, hex("63 01 0000"), atMacZero());

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertEquals(EapAkaServer.FailureCause.INVALID_MAC, server.failureCause());
    }

    @Test
    @DisplayName("§9.4: a Challenge response without AT_MAC is refused")
    void missingMac() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] response = packet(2, ID, 1, concat(hex("03 03 0040"), XRES));

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertTrue(server.failureReason().orElse("").contains("AT_MAC missing"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("E-10: the MAC is verified over the octets received — non-zero pad octets are part of it")
    void macIsOverThePacketAsReceived() {
        byte[] xres = hex("a0a1a2a3a4a5a6a7a8a9");
        EapAkaServer server = EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, xres, new byte[0]);
        server.buildChallenge(ID, false);
        // AT_RES: Length 4, 80 bits, RES, and two pad octets that are not zero. A decoder
        // that re-encoded the attribute before computing the MAC would zero them and fail.
        byte[] response = sign(
                packet(2, ID, 1, concat(hex("03 04 0050"), xres, hex("beef")), atMacZero()), 8 + 16 + 4, kAut());

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    // ---- EapAkaMessage ---------------------------------------------------------------

    @Test
    @DisplayName("A decoded message keeps the octets it was decoded from and verifies against them")
    void decodedMessageKeepsItsOctets() {
        byte[] wire = challenge(ID, RAND, AUTN, kAut());

        EapAkaMessage message = EapAkaMessage.parse(wire);

        assertArrayEquals(wire, message.encode());
        assertEquals(ID, message.identifier());
        assertTrue(message.verifyMac(kAut(), NONE));
        assertFalse(message.verifyMac(kAut2(), NONE), "another K_aut");
        assertEquals(message, EapAkaMessage.parse(message.toPacket()));
    }

    @Test
    @DisplayName("RFC 3748 §4.1: octets beyond the EAP Length are not part of the packet, nor of the MAC")
    void trailingOctetsAreOutsideTheMac() {
        byte[] wire = concat(challenge(ID, RAND, AUTN, kAut()), hex("deadbeef"));

        assertTrue(EapAkaMessage.parse(wire).verifyMac(kAut(), NONE));
    }

    @Test
    @DisplayName("§10.15: withMac writes HMAC-SHA1-128 over the packet with the MAC field zero, behind two zero reserved octets")
    void withMacIsTheRfcConstruction() {
        EapAkaMessage unsigned = EapAkaMessage.of(EapPacket.Code.RESPONSE, ID, EapAkaMessage.SUBTYPE_CHALLENGE,
                List.of(EapAkaAttributes.res(XRES), EapAkaAttributes.mac(new byte[16])));
        // Code 2, Identifier, Length 40, Type 23, Subtype 1, Reserved; AT_RES; AT_MAC with a zero MAC.
        assertEquals("022a0028" + "17010000" + "03030040" + hexOf(XRES) + "0b050000" + "00".repeat(16),
                hexOf(unsigned.encode()));

        EapAkaMessage signed = unsigned.withMac(kAut(), NONE);

        assertEquals(hexOf(challengeResponse(ID, XRES, kAut())), hexOf(signed.encode()));
        assertArrayEquals(hmacSha1Truncated(kAut(), unsigned.encode()),
                EapAkaAttributes.macOf(signed.attribute(EapAkaAttributes.AT_MAC)));
    }

    @Test
    @DisplayName("§10.15: message-specific data, when a message has any, is appended to the MAC input")
    void messageSpecificData() {
        EapAkaMessage unsigned = EapAkaMessage.of(EapPacket.Code.RESPONSE, ID, EapAkaMessage.SUBTYPE_CHALLENGE,
                List.of(EapAkaAttributes.mac(new byte[16])));
        byte[] extra = hex("000102030405060708090a0b0c0d0e0f");

        EapAkaMessage signed = unsigned.withMac(kAut(), extra);

        assertArrayEquals(hmacSha1Truncated(kAut(), concat(unsigned.encode(), extra)),
                EapAkaAttributes.macOf(signed.attribute(EapAkaAttributes.AT_MAC)));
        assertTrue(signed.verifyMac(kAut(), extra));
        assertFalse(signed.verifyMac(kAut(), NONE));
        assertNotEquals(hexOf(signed.encode()), hexOf(unsigned.withMac(kAut(), NONE).encode()));
    }

    @Test
    @DisplayName("A message without AT_MAC, or with two, has no MAC to fill in or to verify")
    void noMacOrTwo() {
        EapAkaMessage none = EapAkaMessage.of(EapPacket.Code.RESPONSE, ID,
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(new byte[14])));
        assertFalse(none.verifyMac(kAut(), NONE));
        assertThrows(IllegalStateException.class, () -> none.withMac(kAut(), NONE));

        EapAkaMessage two = EapAkaMessage.of(EapPacket.Code.RESPONSE, ID, EapAkaMessage.SUBTYPE_CHALLENGE,
                List.of(EapAkaAttributes.mac(new byte[16]), EapAkaAttributes.mac(new byte[16])));
        assertFalse(two.verifyMac(kAut(), NONE));
        assertThrows(IllegalStateException.class, () -> two.withMac(kAut(), NONE));

        // An AT_MAC of Length 4 (14 value octets) has no room for a 16-octet MAC.
        EapAkaMessage shortMac = EapAkaMessage.of(EapPacket.Code.RESPONSE, ID, EapAkaMessage.SUBTYPE_CHALLENGE,
                List.of(new EapAkaAttributes.Attribute(EapAkaAttributes.AT_MAC, new byte[14]),
                        EapAkaAttributes.res(XRES)));
        assertFalse(shortMac.verifyMac(kAut(), NONE));
        assertThrows(IllegalStateException.class, () -> shortMac.withMac(kAut(), NONE));
    }

    @Test
    @DisplayName("Only an EAP-AKA Request or Response is an EAP-AKA message; its text form shows no value")
    void messageBoundaries() {
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaMessage.parse(hex("03 2a 0004")), "EAP-Success");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaMessage.parse(hex("02 2a 0006 03 04")), "legacy Nak");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaMessage.parse(hex("02 2a 0007 17 01 00")), "half an EAP-AKA header");
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaMessage.of(EapPacket.Code.SUCCESS, ID, 1, List.of()));

        String text = EapAkaMessage.parse(challengeResponse(ID, XRES, kAut())).toString();
        assertTrue(text.contains("AKA-Challenge"), text);
        assertFalse(text.contains(hexOf(XRES)), text);
    }
}
