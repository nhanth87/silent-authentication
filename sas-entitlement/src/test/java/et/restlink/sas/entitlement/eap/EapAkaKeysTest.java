/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * PRF and key derivation of EAP-AKA (RFC 4187 §7, Appendix A).
 *
 * <p>RFC 4187 publishes no known-answer vector of its own; Appendix A only restates the
 * FIPS 186-2 (change notice 1) generator. The one published vector for that generator is
 * the example of the change notice (conformance matrix §3.4, row E-18), asserted here.</p>
 */
class EapAkaKeysTest {

    private static final HexFormat HEX = HexFormat.of();

    private static byte[] hex(String s) {
        return HEX.parseHex(s.replace(" ", ""));
    }

    /** FIPS 186-2 change notice 1 example: the seed-key. */
    private static final byte[] FIPS_XKEY = hex("bd029bbe 7f51960b cf9edb2b 61f06f0f eb5a38b6");

    /** FIPS 186-2 change notice 1 example: x_0 = w_0 | w_1 for XSEED = 0. */
    private static final byte[] FIPS_X0 = hex(
            "2070b322 3dba372f de1c0ffc 7b2e3b49 8b260614"
                    + "3c6c18ba cb0f6c55 babb1378 8e20d737 a3275116");

    @Test
    @DisplayName("E-18: the PRF reproduces the FIPS 186-2 change notice 1 example (x_0, 40 octets)")
    void prfReproducesThePublishedVector() {
        assertArrayEquals(FIPS_X0, EapAkaKeys.fips186Prf(FIPS_XKEY, 40));
    }

    @Test
    @DisplayName("E-18: G(t, XVAL) is w_0 of the published example")
    void gIsTheCompressionFunctionOverTheZeroPaddedBlock() {
        byte[] t = hex("67452301 EFCDAB89 98BADCFE 10325476 C3D2E1F0");
        assertArrayEquals(Arrays.copyOf(FIPS_X0, 20), EapAkaKeys.g(t, FIPS_XKEY));
    }

    @Test
    @DisplayName("the PRF output is a prefix-stable stream: 160 octets start with the 40-octet example")
    void longerOutputStartsWithTheShorterOne() {
        byte[] long160 = EapAkaKeys.fips186Prf(FIPS_XKEY, EapAkaKeys.MK_LEN);
        assertEquals(160, long160.length);
        assertArrayEquals(FIPS_X0, Arrays.copyOf(long160, 40));
        // An odd length is cut from the same stream, never re-derived.
        assertArrayEquals(Arrays.copyOf(long160, 33), EapAkaKeys.fips186Prf(FIPS_XKEY, 33));
    }

    @Test
    @DisplayName("§7: K_encr | K_aut | MSK | EMSK are cut from PRF(MK) in that order, MK = SHA1(Identity|IK|CK)")
    void sessionKeysAreThePartitionOfThePrfStream() throws Exception {
        byte[] identity = "0244070100000001@nai.epc.mnc007.mcc244.3gppnetwork.org"
                .getBytes(StandardCharsets.UTF_8);
        byte[] ik = hex("b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0");
        byte[] ck = hex("c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0");

        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(identity);
        sha1.update(ik);
        sha1.update(ck);
        byte[] stream = EapAkaKeys.fips186Prf(sha1.digest(), 160);

        EapAkaKeys.SessionKeys keys = EapAkaKeys.deriveSessionKeys(ck, ik, identity);
        assertArrayEquals(Arrays.copyOfRange(stream, 0, 16), keys.kEncr());
        assertArrayEquals(Arrays.copyOfRange(stream, 16, 32), keys.kAut());
        assertArrayEquals(Arrays.copyOfRange(stream, 32, 96), keys.msk());
        assertArrayEquals(Arrays.copyOfRange(stream, 96, 160), keys.emsk());
    }

    @Test
    @DisplayName("§7: the identity is part of MK — another identity gives other keys")
    void identityChangesTheKeys() {
        byte[] ik = hex("b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0");
        byte[] ck = hex("c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0");
        EapAkaKeys.SessionKeys a = EapAkaKeys.deriveSessionKeys(ck, ik,
                "0244070100000001@example.org".getBytes(StandardCharsets.UTF_8));
        EapAkaKeys.SessionKeys b = EapAkaKeys.deriveSessionKeys(ck, ik,
                "244070100000001".getBytes(StandardCharsets.UTF_8));
        assertFalse(Arrays.equals(a.kAut(), b.kAut()));
    }

    @Test
    @DisplayName("bad inputs are refused, not padded")
    void badInputs() {
        byte[] sixteen = new byte[16];
        byte[] id = {'0'};
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaKeys.deriveSessionKeys(new byte[15], sixteen, id));
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaKeys.deriveSessionKeys(sixteen, new byte[17], id));
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaKeys.deriveSessionKeys(sixteen, sixteen, new byte[0]));
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaKeys.fips186Prf(new byte[19], 40));
        assertThrows(IllegalArgumentException.class,
                () -> EapAkaKeys.macAka(new byte[15], new byte[4]));
    }
}
