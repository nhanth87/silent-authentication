/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Wire layouts of the reference codec, written out octet by octet from the figures of
 * RFC 4187 sections 8.1 and 10.x so that a mistake shared by the reference peer and the
 * reference server stub cannot hide here.
 */
class RefEapPacketTest {

    private static final HexFormat HEX = HexFormat.of();

    private static byte[] hex(String s) {
        return HEX.parseHex(s.replace(" ", ""));
    }

    @Test
    @DisplayName("RFC 4187 8.1 + 10.2: EAP-Request/AKA-Identity with AT_PERMANENT_ID_REQ")
    void identityRequestLayout() throws Exception {
        // Code=1 Id=5 Length=12 | Type=23 Subtype=5 Reserved=0000 | AT=10 Len=1 Reserved=0000
        byte[] wire = hex("01 05 000c 17 05 0000 0a 01 0000");
        RefEapPacket built = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 5, RefEapPacket.SUBTYPE_IDENTITY,
                List.of(RefEapPacket.reservedOnly(RefEapPacket.AT_PERMANENT_ID_REQ)));
        assertEquals(HEX.formatHex(wire), HEX.formatHex(built.encode()));

        RefEapPacket parsed = RefEapPacket.parse(wire);
        assertEquals(1, parsed.code());
        assertEquals(5, parsed.identifier());
        assertEquals(23, parsed.type());
        assertEquals(5, parsed.subtype());
        assertEquals(1, parsed.attributes().size());
        assertEquals(10, parsed.attributes().get(0).type());
    }

    @Test
    @DisplayName("RFC 4187 10.5: AT_IDENTITY carries the actual length and zero padding")
    void identityAttributeLayout() throws Exception {
        // RFC 4187 4.1.1.6 example username: "0" | IMSI 295023820005424 (16 octets, no padding)
        byte[] user = "0295023820005424".getBytes(StandardCharsets.US_ASCII);
        RefEapPacket.Attribute exact = RefEapPacket.identity(user);
        assertEquals("0e05" + "0010" + "30323935303233383230303035343234",
                HEX.formatHex(encodeOne(exact)));
        assertArrayEquals(user, RefEapPacket.identityOf(exact));

        // 17 octets: 2 + 2 + 17 = 21, padded to 24 (Length = 6) with three zero octets
        byte[] longer = "0295023820005424@".getBytes(StandardCharsets.US_ASCII);
        RefEapPacket.Attribute padded = RefEapPacket.identity(longer);
        assertEquals("0e06" + "0011" + "3032393530323338323030303534323440" + "000000",
                HEX.formatHex(encodeOne(padded)));
        assertArrayEquals(longer, RefEapPacket.identityOf(padded));
    }

    @Test
    @DisplayName("RFC 4187 10.6/10.7/10.8/10.9: AT_RAND, AT_AUTN, AT_RES, AT_AUTS")
    void akaParameterLayouts() throws Exception {
        byte[] sixteen = hex("000102030405060708090a0b0c0d0e0f");
        assertEquals("0105" + "0000" + "000102030405060708090a0b0c0d0e0f",
                HEX.formatHex(encodeOne(RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, sixteen))));
        assertEquals("0205" + "0000" + "000102030405060708090a0b0c0d0e0f",
                HEX.formatHex(encodeOne(RefEapPacket.reservedPlus16(RefEapPacket.AT_AUTN, sixteen))));

        // RES of 64 bits: Length = 3 (12 octets), "RES Length" in BITS = 0x0040
        byte[] res = hex("a54211d5e3ba50bf");
        RefEapPacket.Attribute atRes = RefEapPacket.res(res);
        assertEquals("0303" + "0040" + "a54211d5e3ba50bf", HEX.formatHex(encodeOne(atRes)));
        assertArrayEquals(res, RefEapPacket.resOf(atRes));

        // AUTS is 14 octets and directly follows the two header octets: Length = 4, no reserved field
        byte[] auts = hex("0102030405060708090a0b0c0d0e");
        RefEapPacket.Attribute atAuts = RefEapPacket.auts(auts);
        assertEquals("0404" + "0102030405060708090a0b0c0d0e", HEX.formatHex(encodeOne(atAuts)));
        assertArrayEquals(auts, RefEapPacket.autsOf(atAuts));
    }

    @Test
    @DisplayName("RFC 4187 10.19/10.20: AT_NOTIFICATION and AT_CLIENT_ERROR_CODE are one 16-bit code")
    void sixteenBitCodes() throws Exception {
        assertEquals("0c01" + "4000",
                HEX.formatHex(encodeOne(RefEapPacket.code16(RefEapPacket.AT_NOTIFICATION, 16384))));
        RefEapPacket.Attribute err = RefEapPacket.code16(RefEapPacket.AT_CLIENT_ERROR_CODE, 0);
        assertEquals("1601" + "0000", HEX.formatHex(encodeOne(err)));
        assertEquals(0, RefEapPacket.code16Of(err));
    }

    @Test
    @DisplayName("RFC 4187 10.15: AT_MAC is HMAC-SHA1-128 over the packet with the MAC field zeroed")
    void macCoversWholePacketWithZeroedField() throws Exception {
        byte[] kAut = hex("00112233445566778899aabbccddeeff");
        RefEapPacket packet = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 9, RefEapPacket.SUBTYPE_CHALLENGE, List.of(
                RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, new byte[16]),
                RefEapPacket.reservedPlus16(RefEapPacket.AT_AUTN, new byte[16]),
                RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16])));
        byte[] wire = packet.encodeWithMac(kAut);

        // Recompute with nothing but the JDK: zero the 16 MAC octets, HMAC-SHA1, keep 16 octets.
        byte[] zeroed = wire.clone();
        int macValueAt = wire.length - 16; // AT_MAC is the last attribute
        Arrays.fill(zeroed, macValueAt, wire.length, (byte) 0);
        Mac hmac = Mac.getInstance("HmacSHA1");
        hmac.init(new SecretKeySpec(kAut, "HmacSHA1"));
        byte[] expected = Arrays.copyOf(hmac.doFinal(zeroed), 16);
        assertArrayEquals(expected, Arrays.copyOfRange(wire, macValueAt, wire.length));
        assertEquals("0b050000", HEX.formatHex(Arrays.copyOfRange(wire, macValueAt - 4, macValueAt)));

        assertTrue(RefEapPacket.macValid(kAut, wire));
        byte[] tampered = wire.clone();
        tampered[9] ^= 1; // inside AT_RAND
        assertFalse(RefEapPacket.macValid(kAut, tampered));
        byte[] otherKey = kAut.clone();
        otherKey[0] ^= 1;
        assertFalse(RefEapPacket.macValid(otherKey, wire));
        // no AT_MAC at all is never "valid"
        assertFalse(RefEapPacket.macValid(kAut, hex("01 05 000c 17 05 0000 0a 01 0000")));
    }

    @Test
    @DisplayName("RFC 3748 4: octets beyond Length are padding; a Length beyond the data is refused")
    void lengthField() throws Exception {
        byte[] exact = hex("01 05 000c 17 05 0000 0a 01 0000");
        byte[] withPadding = hex("01 05 000c 17 05 0000 0a 01 0000 ffff");
        assertEquals(HEX.formatHex(exact), HEX.formatHex(RefEapPacket.parse(withPadding).encode()));

        RefEapFormatException tooLong = assertThrows(RefEapFormatException.class,
                () -> RefEapPacket.parse(hex("01 05 000d 17 05 0000 0a 01 0000")));
        assertFalse(tooLong.answerable(), "a packet that must be silently discarded gets no answer");
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.parse(hex("01 05 00")));
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.parse(null));
        RefEapFormatException badCode = assertThrows(RefEapFormatException.class,
                () -> RefEapPacket.parse(hex("07 05 0004")));
        assertFalse(badCode.answerable());
    }

    @Test
    @DisplayName("malformed EAP-AKA bodies are refused but stay answerable with their Identifier")
    void malformedAttributes() {
        // attribute Length = 0 would never advance
        RefEapFormatException zero = assertThrows(RefEapFormatException.class,
                () -> RefEapPacket.parse(hex("01 2a 000c 17 01 0000 01 00 0000")));
        assertTrue(zero.answerable());
        assertEquals(0x2a, zero.identifier());
        // attribute runs past the end of the packet
        assertThrows(RefEapFormatException.class,
                () -> RefEapPacket.parse(hex("01 2a 000c 17 01 0000 01 05 0000")));
        // EAP-AKA header cut short (no Reserved field)
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.parse(hex("01 2a 0006 17 01")));
        // a trailing fragment that is not a whole attribute
        assertThrows(RefEapFormatException.class,
                () -> RefEapPacket.parse(hex("01 2a 000e 17 01 0000 0a 01 0000 0a01")));
    }

    @Test
    @DisplayName("strict readers: wrong sizes are malformed, never truncated or padded")
    void strictReaders() {
        RefEapPacket.Attribute shortRand = new RefEapPacket.Attribute(RefEapPacket.AT_RAND, new byte[14], -1);
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.sixteenOf(shortRand));
        // AT_RES whose bit length is not a whole number of octets, or exceeds the attribute
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.resOf(
                new RefEapPacket.Attribute(RefEapPacket.AT_RES, hex("0041 a54211d5e3ba50bf 00000000"), -1)));
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.resOf(
                new RefEapPacket.Attribute(RefEapPacket.AT_RES, hex("0080 a54211d5e3ba50bf"), -1)));
        // AT_IDENTITY claiming more octets than it carries
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.identityOf(
                new RefEapPacket.Attribute(RefEapPacket.AT_IDENTITY, hex("0009 30313233"), -1)));
        assertThrows(RefEapFormatException.class, () -> RefEapPacket.autsOf(
                new RefEapPacket.Attribute(RefEapPacket.AT_AUTS, new byte[10], -1)));
    }

    @Test
    @DisplayName("RFC 3748 4.2/5.1/5.3.1: Success, Failure, Identity and legacy Nak")
    void baseEapPackets() throws Exception {
        assertEquals("03070004", HEX.formatHex(RefEapPacket.result(RefEapPacket.CODE_SUCCESS, 7).encode()));
        assertEquals("04070004", HEX.formatHex(RefEapPacket.result(RefEapPacket.CODE_FAILURE, 7).encode()));
        assertEquals("0207000603" + "17", HEX.formatHex(RefEapPacket.plain(RefEapPacket.CODE_RESPONSE, 7,
                RefEapPacket.TYPE_NAK, new byte[] {RefEapPacket.TYPE_AKA}).encode()));
        RefEapPacket idReq = RefEapPacket.parse(hex("01 01 0005 01"));
        assertEquals(RefEapPacket.TYPE_IDENTITY, idReq.type());
        assertEquals(0, idReq.typeData().length);
        RefEapPacket success = RefEapPacket.parse(hex("03 07 0004"));
        assertEquals(RefEapPacket.CODE_SUCCESS, success.code());
    }

    private static byte[] encodeOne(RefEapPacket.Attribute attribute) {
        byte[] wire = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 1, RefEapPacket.SUBTYPE_CHALLENGE,
                List.of(attribute)).encode();
        return Arrays.copyOfRange(wire, 8, wire.length);
    }
}
