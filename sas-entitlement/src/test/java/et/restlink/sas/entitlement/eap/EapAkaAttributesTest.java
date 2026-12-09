/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTN;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTS;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.ID;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.RAND;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.concat;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hexOf;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import et.restlink.sas.entitlement.eap.EapAkaAttributes.Attribute;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The attribute codec against the layouts of RFC 4187 §8.1 (generic attribute) and §10
 * (one per attribute type), with the type numbers of §11. Expected octets are written
 * out by hand from the RFC figures.
 */
class EapAkaAttributesTest {

    private static String encoded(Attribute attribute) {
        return hexOf(EapAkaAttributes.serialize(List.of(attribute)));
    }

    /** Decode one attribute from its octets. */
    private static Attribute decoded(String hexOctets) {
        List<Attribute> attributes = EapAkaAttributes.parseAttributes(hex(hexOctets), 0);
        assertEquals(1, attributes.size());
        return attributes.get(0);
    }

    // ---- framing (§8.1) ----------------------------------------------------------

    @Test
    @DisplayName("E-01: Length counts 4-octet units and includes Type and Length (§8.1)")
    void lengthIsInFourOctetUnits() {
        // Type-Data of a Response: Subtype 1, Reserved, AT_RES (Length 3), AT_MAC (Length 5).
        byte[] typeData = parse(challengeResponse(ID, XRES, kAut())).data();

        List<Attribute> attributes = EapAkaAttributes.parse(typeData);

        assertEquals(2, attributes.size());
        assertEquals(EapAkaAttributes.AT_RES, attributes.get(0).type());
        assertEquals(4 * 3 - 2, attributes.get(0).value().length);
        assertEquals(EapAkaAttributes.AT_MAC, attributes.get(1).type());
        assertEquals(4 * 5 - 2, attributes.get(1).value().length);
    }

    @Test
    @DisplayName("E-01: the encoder writes Length in 4-octet units")
    void encoderWritesFourOctetUnits() {
        byte[] value = hex("0000 000102030405060708090a0b0c0d0e0f");   // reserved + 16 octets

        byte[] encoded = EapAkaAttributes.serialize(
                List.of(new Attribute(EapAkaAttributes.AT_MAC, value)));

        assertEquals("0b050000000102030405060708090a0b0c0d0e0f", hexOf(encoded));
    }

    @Test
    @DisplayName("E-01: Length 0, a Length past the end and a cut header are malformed")
    void malformedFraming() {
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.parseAttributes(hex("01 00 0000"), 0), "Length 0");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.parseAttributes(hex("01 02 0000"), 0), "8 octets claimed, 4 present");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.parseAttributes(hex("01 01 0000 02"), 0), "one octet of a header");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.parse(hex("01 00")), "Type-Data shorter than the EAP-AKA header");
        assertEquals(List.of(), EapAkaAttributes.parse(hex("02 0000")), "a message without attributes");
    }

    @Test
    @DisplayName("§8.1: a raw value that does not end on a 4-octet boundary is refused, never padded; nothing parses to a different re-encoding")
    void noSilentPaddingAndRoundTrip() {
        // Three value octets would need three pad octets the caller did not ask for: the
        // length of an attribute is a multiple of 4 octets (§8.1) and where padding goes is
        // part of each attribute's own layout (§10.5, §10.8), not of the framing.
        for (int length : new int[] {0, 1, 3, 4, 5, 16}) {
            Attribute raw = new Attribute(200, new byte[length]);
            assertThrows(IllegalArgumentException.class,
                    () -> EapAkaAttributes.serialize(List.of(raw)), "value of " + length + " octets");
        }
        assertEquals("c802010203040506", encoded(new Attribute(200, hex("010203040506"))),
                "six value octets fill two units exactly");
        assertEquals("c8010102", encoded(new Attribute(200, hex("0102"))));

        Random random = new Random(4242L);
        int parsed = 0;
        for (int i = 0; i < 20_000; i++) {
            byte[] buffer = new byte[random.nextInt(48)];
            random.nextBytes(buffer);
            if (buffer.length > 1 && random.nextBoolean()) {
                buffer[1] = (byte) (1 + random.nextInt(3));   // a plausible Length
            }
            try {
                List<Attribute> attributes = EapAkaAttributes.parseAttributes(buffer, 0);
                assertArrayEquals(buffer, EapAkaAttributes.serialize(attributes));
                parsed++;
            } catch (EapPacket.MalformedPacketException expected) {
                // acceptable: refused, never misread
            }
        }
        assertTrue(parsed > 100, "the fuzz must reach the accepting path, reached it " + parsed + " times");
    }

    @Test
    @DisplayName("§8.1: an attribute is at most 255 units")
    void maximumLength() {
        assertEquals(1020, EapAkaAttributes.serialize(List.of(new Attribute(200, new byte[1018]))).length);
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaAttributes.serialize(List.of(new Attribute(200, new byte[1019]))));
    }

    // ---- type numbers (§11) --------------------------------------------------------

    @Test
    @DisplayName("E-08: the attribute type numbers are those of RFC 4187 §11 and RFC 5448 §6.2")
    void attributeTypeNumbers() {
        assertEquals(1, EapAkaAttributes.AT_RAND);
        assertEquals(2, EapAkaAttributes.AT_AUTN);
        assertEquals(3, EapAkaAttributes.AT_RES);
        assertEquals(4, EapAkaAttributes.AT_AUTS);
        assertEquals(6, EapAkaAttributes.AT_PADDING);
        assertEquals(7, EapAkaAttributes.AT_NONCE_MT);
        assertEquals(10, EapAkaAttributes.AT_PERMANENT_ID_REQ);
        assertEquals(11, EapAkaAttributes.AT_MAC);
        assertEquals(12, EapAkaAttributes.AT_NOTIFICATION);
        assertEquals(13, EapAkaAttributes.AT_ANY_ID_REQ);
        assertEquals(14, EapAkaAttributes.AT_IDENTITY);
        assertEquals(15, EapAkaAttributes.AT_VERSION_LIST);
        assertEquals(16, EapAkaAttributes.AT_SELECTED_VERSION);
        assertEquals(17, EapAkaAttributes.AT_FULLAUTH_ID_REQ);
        assertEquals(19, EapAkaAttributes.AT_COUNTER);
        assertEquals(20, EapAkaAttributes.AT_COUNTER_TOO_SMALL);
        assertEquals(21, EapAkaAttributes.AT_NONCE_S);
        assertEquals(22, EapAkaAttributes.AT_CLIENT_ERROR_CODE);
        assertEquals(129, EapAkaAttributes.AT_IV);
        assertEquals(130, EapAkaAttributes.AT_ENCR_DATA);
        assertEquals(132, EapAkaAttributes.AT_NEXT_PSEUDONYM);
        assertEquals(133, EapAkaAttributes.AT_NEXT_REAUTH_ID);
        assertEquals(134, EapAkaAttributes.AT_CHECKCODE);
        assertEquals(135, EapAkaAttributes.AT_RESULT_IND);
        // RFC 5448 §6.2
        assertEquals(23, EapAkaAttributes.AT_KDF_INPUT);
        assertEquals(24, EapAkaAttributes.AT_KDF);
        assertEquals(136, EapAkaAttributes.AT_BIDDING);
    }

    @Test
    @DisplayName("E-08/E-19: 0–127 is non-skippable, 128–255 skippable; EAP-SIM-only and EAP-AKA' types are not EAP-AKA attributes")
    void classification() {
        assertFalse(EapAkaAttributes.isSkippable(0));
        assertFalse(EapAkaAttributes.isSkippable(127));
        assertTrue(EapAkaAttributes.isSkippable(128));
        assertTrue(EapAkaAttributes.isSkippable(255));

        assertTrue(EapAkaAttributes.isEapAka(EapAkaAttributes.AT_ENCR_DATA), "130 is AT_ENCR_DATA (§11)");
        assertTrue(EapAkaAttributes.isEapAka(EapAkaAttributes.AT_CHECKCODE));
        assertFalse(EapAkaAttributes.isEapAka(EapAkaAttributes.AT_NONCE_MT), "EAP-SIM only");
        assertFalse(EapAkaAttributes.isEapAka(EapAkaAttributes.AT_VERSION_LIST), "EAP-SIM only");
        assertFalse(EapAkaAttributes.isEapAka(EapAkaAttributes.AT_KDF), "EAP-AKA'");
        assertFalse(EapAkaAttributes.isEapAka(5), "unassigned in §11");
        assertFalse(EapAkaAttributes.isEapAka(8), "unassigned in §11");
        assertFalse(EapAkaAttributes.isEapAka(9), "unassigned in §11");
        assertEquals("AT_RES", EapAkaAttributes.name(3));
        assertEquals("type 9", EapAkaAttributes.name(9));
    }

    // ---- one layout per attribute (§10) ---------------------------------------------

    @Test
    @DisplayName("E-03: AT_RAND, AT_AUTN and AT_MAC are Length 5 — two reserved octets, then 16 octets (§10.6, §10.7, §10.15)")
    void reservedThenSixteen() {
        assertEquals("01050000" + hexOf(RAND), encoded(EapAkaAttributes.rand(RAND)));
        assertEquals("02050000" + hexOf(AUTN), encoded(EapAkaAttributes.autn(AUTN)));
        assertEquals("0b050000" + hexOf(RAND), encoded(EapAkaAttributes.mac(RAND)));

        assertArrayEquals(RAND, EapAkaAttributes.randOf(decoded("01050000" + hexOf(RAND))));
        assertArrayEquals(AUTN, EapAkaAttributes.autnOf(decoded("02050000" + hexOf(AUTN))));
        // Reserved octets are ignored on reception.
        assertArrayEquals(RAND, EapAkaAttributes.macOf(decoded("0b05ffff" + hexOf(RAND))));

        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.rand(new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.mac(new byte[20]));
        // Length 4: 14 value octets — the old layout of a bare 16-octet value does not fit either.
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.randOf(decoded("0104" + "00".repeat(14))));
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.macOf(decoded("0b06" + "00".repeat(22))));
    }

    @Test
    @DisplayName("E-04: AT_RES carries the RES length in bits, then RES, zero-padded (§10.8)")
    void res() {
        assertEquals("03030040" + hexOf(XRES), encoded(EapAkaAttributes.res(XRES)));
        assertEquals("03020020" + "a0a1a2a3", encoded(EapAkaAttributes.res(hex("a0a1a2a3"))));
        // 10 octets: 80 bits, Length 4, two pad octets.
        assertEquals("03040050" + "a0a1a2a3a4a5a6a7a8a9" + "0000",
                encoded(EapAkaAttributes.res(hex("a0a1a2a3a4a5a6a7a8a9"))));
        assertEquals("03050080" + "00".repeat(16), encoded(EapAkaAttributes.res(new byte[16])));

        Attribute padded = decoded("03040050" + "a0a1a2a3a4a5a6a7a8a9" + "0000");
        assertEquals(80, EapAkaAttributes.resBitsOf(padded));
        assertArrayEquals(hex("a0a1a2a3a4a5a6a7a8a9"), EapAkaAttributes.resOf(padded));

        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.res(new byte[3]));
        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.res(new byte[17]));
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.resBitsOf(decoded("0302001f" + "a0a1a2a3")), "31 bits");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.resBitsOf(decoded("03050081" + "00".repeat(16))), "129 bits");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.resOf(decoded("03020040" + "a0a1a2a3")), "64 bits in 4 octets");
    }

    @Test
    @DisplayName("E-05: AT_AUTS is Length 4 — 14 octets, no reserved octets (§10.9)")
    void auts() {
        assertEquals("0404" + hexOf(AUTS), encoded(EapAkaAttributes.auts(AUTS)));
        assertArrayEquals(AUTS, EapAkaAttributes.autsOf(decoded("0404" + hexOf(AUTS))));

        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.auts(new byte[16]));
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.autsOf(decoded("0405" + "00".repeat(18))));
    }

    @Test
    @DisplayName("§10.5: AT_IDENTITY carries the actual length in octets, then the identity, zero-padded")
    void identity() {
        byte[] nai = "0001010000000001@example.org".getBytes(StandardCharsets.UTF_8);   // 28 octets
        assertEquals("0e08001c" + hexOf(nai), encoded(EapAkaAttributes.identity(nai)));
        // 5 octets: Length 3 (12 octets), actual length 5, identity, three pad octets.
        assertEquals("0e030005" + "3031323334" + "000000",
                encoded(EapAkaAttributes.identity("01234".getBytes(StandardCharsets.UTF_8))));

        assertArrayEquals("01234".getBytes(StandardCharsets.UTF_8),
                EapAkaAttributes.identityOf(decoded("0e030005" + "3031323334" + "000000")));
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.identityOf(decoded("0e020007" + "30313233")), "7 octets claimed, 4 carried");
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.identityOf(decoded("0e020000" + "30313233")), "an empty identity");
        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.identity(new byte[0]));
    }

    @Test
    @DisplayName("§10.19, §10.20: AT_NOTIFICATION and AT_CLIENT_ERROR_CODE are Length 1 with a 2-octet code")
    void codes() {
        assertEquals("0c014000",
                encoded(EapAkaAttributes.notification(EapAkaAttributes.NOTIFICATION_GENERAL_FAILURE)));
        assertEquals("0c010000",
                encoded(EapAkaAttributes.notification(EapAkaAttributes.NOTIFICATION_GENERAL_FAILURE_AFTER_AUTH)));
        assertEquals("16010000",
                encoded(EapAkaAttributes.clientErrorCode(EapAkaAttributes.CLIENT_ERROR_UNABLE_TO_PROCESS)));

        assertEquals(16384, EapAkaAttributes.notificationCodeOf(decoded("0c014000")));
        assertEquals(0x0102, EapAkaAttributes.clientErrorCodeOf(decoded("16010102")));
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.clientErrorCodeOf(decoded("1602000000000000")), "Length 2");
        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.notification(65536));
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaAttributes.notificationCodeOf(decoded("16010000")), "wrong attribute type");
    }

    @Test
    @DisplayName("§6.1, §10.19: the S bit clear implies failure; 16384 is the code used before authentication")
    void notificationBits() {
        assertTrue(EapAkaAttributes.notificationImpliesFailure(0));
        assertTrue(EapAkaAttributes.notificationImpliesFailure(16384));
        assertTrue(EapAkaAttributes.notificationImpliesFailure(1026));
        assertFalse(EapAkaAttributes.notificationImpliesFailure(32768));

        assertTrue(EapAkaAttributes.notificationIsBeforeAuthentication(16384));
        assertFalse(EapAkaAttributes.notificationIsBeforeAuthentication(0));
        assertFalse(EapAkaAttributes.notificationIsBeforeAuthentication(1026));
        assertFalse(EapAkaAttributes.notificationIsBeforeAuthentication(1031));
        assertFalse(EapAkaAttributes.notificationIsBeforeAuthentication(32768));
    }

    @Test
    @DisplayName("§10.13, §10.14: AT_CHECKCODE is two reserved octets and 0 or 20 octets; AT_RESULT_IND is Length 1")
    void checkcodeAndResultInd() {
        assertEquals("86010000", encoded(EapAkaAttributes.checkcode(new byte[0])));
        assertEquals("86060000" + "11".repeat(20), encoded(EapAkaAttributes.checkcode(hex("11".repeat(20)))));
        assertEquals("87010000", encoded(EapAkaAttributes.resultInd()));

        assertEquals(0, EapAkaAttributes.checkcodeOf(decoded("86010000")).length);
        assertEquals(20, EapAkaAttributes.checkcodeOf(decoded("86060000" + "11".repeat(20))).length);
        assertThrows(EapPacket.MalformedPacketException.class,
                () -> EapAkaAttributes.checkcodeOf(decoded("86020000" + "11".repeat(4))));
        assertThrows(IllegalArgumentException.class, () -> EapAkaAttributes.checkcode(new byte[16]));
    }

    // ---- lookups -----------------------------------------------------------------

    @Test
    @DisplayName("E-19: a duplicate is reported, not collapsed")
    void lookups() {
        List<Attribute> attributes = List.of(
                EapAkaAttributes.res(XRES), EapAkaAttributes.mac(new byte[16]), EapAkaAttributes.res(XRES));

        assertEquals(EapAkaAttributes.AT_RES, EapAkaAttributes.firstDuplicate(attributes));
        assertEquals(-1, EapAkaAttributes.firstDuplicate(attributes.subList(0, 2)));
        assertNotNull(EapAkaAttributes.first(attributes, EapAkaAttributes.AT_MAC));
        assertNull(EapAkaAttributes.first(attributes, EapAkaAttributes.AT_AUTS));
        assertNull(EapAkaAttributes.firstValue(attributes, EapAkaAttributes.AT_AUTS));
        assertArrayEquals(concat(hex("0040"), XRES),
                EapAkaAttributes.firstValue(attributes, EapAkaAttributes.AT_RES), "the raw Value field");
    }

    @Test
    @DisplayName("An attribute never prints its value")
    void toStringIsSafe() {
        String text = EapAkaAttributes.res(XRES).toString();

        assertEquals("Attribute[AT_RES, value=<10 octets>]", text);
        assertThrows(IllegalArgumentException.class, () -> new Attribute(256, new byte[2]));
    }
}
