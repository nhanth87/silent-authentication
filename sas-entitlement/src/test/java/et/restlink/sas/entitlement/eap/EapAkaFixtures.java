/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hand-built EAP-AKA packets for the tests of this package.
 *
 * <p>Nothing here goes through the codec under test: every packet is assembled octet by
 * octet from the layouts of RFC 4187 §8.1 (EAP header, EAP-AKA header, attribute
 * header) and §10 (one layout per attribute), and the AT_MAC is computed with
 * {@code javax.crypto} directly. Only K_aut comes from {@link EapAkaKeys}, whose
 * generator is pinned separately by the published vector in {@code EapAkaKeysTest}.</p>
 *
 * <p>All values are artificial. No real subscriber material appears in this file.</p>
 */
final class EapAkaFixtures {

    static final HexFormat HEX = HexFormat.of();

    /** Permanent identity: leading "0", IMSI, realm (RFC 4187 §4.1.1.6). Artificial IMSI. */
    static final byte[] IDENTITY =
            "0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org".getBytes(StandardCharsets.UTF_8);

    static final byte[] CK = hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    static final byte[] IK = hex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
    static final byte[] RAND = hex("101112131415161718191a1b1c1d1e1f");
    static final byte[] AUTN = hex("202122232425262728292a2b2c2d2e2f");
    /** 8-octet RES / XRES (64 bits). */
    static final byte[] XRES = hex("a0a1a2a3a4a5a6a7");
    /** 14-octet AUTS (RFC 4187 §10.9: 112 bits). */
    static final byte[] AUTS = hex("e0e1e2e3e4e5e6e7e8e9eaebeced");

    /** The vector issued after a resynchronisation: every element differs. */
    static final byte[] CK2 = hex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
    static final byte[] IK2 = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    static final byte[] RAND2 = hex("303132333435363738393a3b3c3d3e3f");
    static final byte[] AUTN2 = hex("404142434445464748494a4b4c4d4e4f");
    static final byte[] XRES2 = hex("5051525354555657");

    /** Identifier of the first request in these tests. */
    static final int ID = 0x2a;

    private EapAkaFixtures() {
    }

    static byte[] hex(String s) {
        return HEX.parseHex(s.replace(" ", "").replace("\n", ""));
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    /** K_aut for the first vector and {@link #IDENTITY} (RFC 4187 §7). */
    static byte[] kAut() {
        return EapAkaKeys.deriveSessionKeys(CK, IK, IDENTITY).kAut();
    }

    /** K_aut for the vector issued after a resynchronisation. */
    static byte[] kAut2() {
        return EapAkaKeys.deriveSessionKeys(CK2, IK2, IDENTITY).kAut();
    }

    /** HMAC-SHA1-128 (RFC 4187 §10.15), straight from the JCA. */
    static byte[] hmacSha1Truncated(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            return Arrays.copyOf(mac.doFinal(data), 16);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * EAP header + EAP-AKA header (RFC 4187 §8.1) in front of the given attributes.
     *
     * @param code       1 = Request, 2 = Response
     * @param subtype    RFC 4187 §11
     * @param attributes the already encoded attributes
     */
    static byte[] packet(int code, int identifier, int subtype, byte[]... attributes) {
        byte[] body = concat(attributes);
        int length = 8 + body.length;
        return concat(
                new byte[] {
                        (byte) code,                 // Code
                        (byte) identifier,           // Identifier
                        (byte) (length >>> 8),       // Length, high octet
                        (byte) length,               // Length, low octet
                        23,                          // Type = EAP-AKA
                        (byte) subtype,              // Subtype
                        0, 0 },                      // Reserved
                body);
    }

    /**
     * Fill the AT_MAC of a packet: the MAC runs over the whole packet with the MAC
     * field zero (RFC 4187 §10.15). {@code packet} must hold zeros in that field.
     *
     * @param macValueOffset offset of the 16-octet MAC inside the packet
     */
    static byte[] sign(byte[] packet, int macValueOffset, byte[] kAut) {
        byte[] mac = hmacSha1Truncated(kAut, packet);
        byte[] out = packet.clone();
        System.arraycopy(mac, 0, out, macValueOffset, 16);
        return out;
    }

    /** AT_RAND: type 1, Length 5, 2 reserved octets, RAND (RFC 4187 §10.6). */
    static byte[] atRand(byte[] rand) {
        return concat(hex("01 05 0000"), rand);
    }

    /** AT_AUTN: type 2, Length 5, 2 reserved octets, AUTN (RFC 4187 §10.7). */
    static byte[] atAutn(byte[] autn) {
        return concat(hex("02 05 0000"), autn);
    }

    /** AT_MAC with a zero MAC: type 11, Length 5, 2 reserved octets (RFC 4187 §10.15). */
    static byte[] atMacZero() {
        return hex("0b 05 0000 00000000000000000000000000000000");
    }

    /** AT_RES for an 8-octet RES: type 3, Length 3, RES length 64 bits (RFC 4187 §10.8). */
    static byte[] atRes8(byte[] res) {
        return concat(hex("03 03 0040"), res);
    }

    /** AT_AUTS: type 4, Length 4, 14 octets, no reserved field (RFC 4187 §10.9). */
    static byte[] atAuts(byte[] auts) {
        return concat(hex("04 04"), auts);
    }

    /** The EAP-Request/AKA-Challenge the server must produce: AT_RAND, AT_AUTN, AT_MAC. */
    static byte[] challenge(int identifier, byte[] rand, byte[] autn, byte[] kAut) {
        byte[] unsigned = packet(1, identifier, 1, atRand(rand), atAutn(autn), atMacZero());
        // 8 header octets, 20 of AT_RAND, 20 of AT_AUTN, 4 of the AT_MAC header.
        return sign(unsigned, 8 + 20 + 20 + 4, kAut);
    }

    /** A well-formed EAP-Response/AKA-Challenge: AT_RES (8 octets) then AT_MAC. */
    static byte[] challengeResponse(int identifier, byte[] res, byte[] kAut) {
        byte[] unsigned = packet(2, identifier, 1, atRes8(res), atMacZero());
        // 8 header octets, 12 of AT_RES, 4 of the AT_MAC header.
        return sign(unsigned, 8 + 12 + 4, kAut);
    }

    /** EAP-Response/AKA-Synchronization-Failure: AT_AUTS only, no AT_MAC (RFC 4187 §9.6). */
    static byte[] synchronizationFailure(int identifier, byte[] auts) {
        return packet(2, identifier, 4, atAuts(auts));
    }

    /** EAP-Response/AKA-Authentication-Reject: no attributes (RFC 4187 §9.5). */
    static byte[] authenticationReject(int identifier) {
        return packet(2, identifier, 2);
    }

    /** EAP-Response/AKA-Client-Error with the 2-octet error code (RFC 4187 §9.9, §10.20). */
    static byte[] clientError(int identifier, int code) {
        return packet(2, identifier, 14,
                new byte[] {22, 1, (byte) (code >>> 8), (byte) code});
    }

    static EapPacket parse(byte[] encoded) {
        return EapPacket.parse(encoded, 0);
    }

    static EapAkaServer server() {
        return EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, XRES, new byte[0]);
    }

    static String hexOf(byte[] bytes) {
        return HEX.formatHex(bytes);
    }
}
