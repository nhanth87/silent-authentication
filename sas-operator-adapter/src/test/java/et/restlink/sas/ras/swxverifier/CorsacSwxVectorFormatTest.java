/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.ras.swxverifier;

import et.restlink.sas.diameter.DiameterConfig;
import et.restlink.sas.ras.authvector.AuthVector;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The octet formats of the SWx vector exchange (3GPP TS 29.273 clause 8.1.2.1.1):
 * table 8.1.2.1.1/3 for the request after a synchronization failure (SIP-Authorization =
 * RAND as sent to the terminal, then AUTS as received from it) and table 8.1.2.1.1/5 for
 * the answer (SIP-Authenticate = RAND then AUTN, SIP-Authorization = XRES).
 */
class CorsacSwxVectorFormatTest {

    private static final HexFormat HEX = HexFormat.of();
    // 3GPP TS 35.208 clause 4.3, test set 1: RAND, f2, f3, f4; AUTN as in TS 33.102 clause 6.3.2.
    private static final byte[] RAND = HEX.parseHex("23553cbe9637a89d218ae64dae47bf35");
    private static final byte[] AUTN = HEX.parseHex("55f328b43577b9b94a9ffac354dfafb3");
    private static final byte[] XRES = HEX.parseHex("a54211d5e3ba50bf");
    private static final byte[] CK = HEX.parseHex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
    private static final byte[] IK = HEX.parseHex("f769bcd751044604127672711c6d3441");
    /** 14 lab octets with the size of an AUTS. */
    private static final byte[] AUTS = HEX.parseHex("ba853f3c123c01cfaf9ec4e871e9");

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ---- request after a synchronization failure (table 8.1.2.1.1/3) ------------------

    @Test
    void resyncAuthorizationIsRandThenAuts() {
        byte[] value = CorsacSwxVerifierBackend.resyncAuthorization(RAND, AUTS);
        assertEquals(30, value.length);
        assertArrayEquals(RAND, Arrays.copyOfRange(value, 0, 16));
        assertArrayEquals(AUTS, Arrays.copyOfRange(value, 16, 30));
    }

    @Test
    void resyncAuthorizationRefusesAnyOtherSize() {
        assertThrows(IllegalArgumentException.class,
                () -> CorsacSwxVerifierBackend.resyncAuthorization(RAND, new byte[16]));
        assertThrows(IllegalArgumentException.class,
                () -> CorsacSwxVerifierBackend.resyncAuthorization(RAND, new byte[13]));
        assertThrows(IllegalArgumentException.class,
                () -> CorsacSwxVerifierBackend.resyncAuthorization(RAND, null));
        assertThrows(IllegalArgumentException.class,
                () -> CorsacSwxVerifierBackend.resyncAuthorization(new byte[8], AUTS));
        assertThrows(IllegalArgumentException.class,
                () -> CorsacSwxVerifierBackend.resyncAuthorization(null, AUTS));
    }

    @Test
    void resyncWithAWrongSizeNeverReachesTheLink() {
        // Not started: there is no stack to reach. A refusal for the size is an
        // IllegalArgumentException; anything else would mean the request went further.
        CorsacSwxVerifierBackend backend = new CorsacSwxVerifierBackend(DiameterConfig.defaults());
        for (byte[][] bad : new byte[][][] {
                {RAND, new byte[16]}, {RAND, null}, {null, AUTS}, {new byte[8], AUTS}}) {
            CompletableFuture<AuthVector> out = backend.resync("655010000000001", AuthVector.EAP_AKA,
                    bad[0], bad[1]);
            ExecutionException e = assertThrows(ExecutionException.class,
                    () -> out.get(200, TimeUnit.MILLISECONDS));
            assertInstanceOf(IllegalArgumentException.class, e.getCause());
        }
    }

    // ---- answer (table 8.1.2.1.1/5) ----------------------------------------------------

    @Test
    void theAnswerIsSplitIntoRandAndAutn() {
        AuthVector vector = CorsacSwxVerifierBackend.vectorOf(concat(RAND, AUTN), XRES, CK, IK,
                AuthVector.EAP_AKA);
        assertArrayEquals(RAND, vector.rand());
        assertArrayEquals(AUTN, vector.autn());
        assertArrayEquals(XRES, vector.xres());
        assertArrayEquals(CK, vector.ck());
        assertArrayEquals(IK, vector.ik());
        assertEquals(AuthVector.EAP_AKA, vector.scheme());
    }

    @Test
    void aSipAuthenticateThatIsNotExactlyRandAndAutnIsRefused() {
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                Arrays.copyOf(concat(RAND, AUTN), 31), XRES, CK, IK, AuthVector.EAP_AKA));
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                Arrays.copyOf(concat(RAND, AUTN), 33), XRES, CK, IK, AuthVector.EAP_AKA));
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                null, XRES, CK, IK, AuthVector.EAP_AKA));
    }

    @Test
    void xresIsFourToSixteenOctets() {
        // RFC 4187 section 10.8: RES is 32 to 128 bits.
        byte[] four = Arrays.copyOf(XRES, 4);
        assertArrayEquals(four, CorsacSwxVerifierBackend.vectorOf(concat(RAND, AUTN), four, CK, IK,
                AuthVector.EAP_AKA).xres());
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                concat(RAND, AUTN), new byte[3], CK, IK, AuthVector.EAP_AKA));
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                concat(RAND, AUTN), new byte[17], CK, IK, AuthVector.EAP_AKA));
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                concat(RAND, AUTN), null, CK, IK, AuthVector.EAP_AKA));
    }

    @Test
    void keysMayBeAbsentButNeverOfAnotherSize() {
        // Absent keys are passed on as absent: the caller refuses a vector without session
        // keys (AuthVector.hasSessionKeys). A key of another size is a malformed answer.
        AuthVector vector = CorsacSwxVerifierBackend.vectorOf(concat(RAND, AUTN), XRES, null, null,
                AuthVector.EAP_AKA);
        assertNull(vector.ck());
        assertNull(vector.ik());
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                concat(RAND, AUTN), XRES, new byte[8], IK, AuthVector.EAP_AKA));
        assertThrows(IllegalStateException.class, () -> CorsacSwxVerifierBackend.vectorOf(
                concat(RAND, AUTN), XRES, CK, new byte[32], AuthVector.EAP_AKA));
    }

    @Test
    void aMalformedAnswerItemIsTypedInvalid() {
        // TS 29.273 table 8.1.2.1.1/5: SIP-Authenticate is RAND||AUTN, 32 octets.
        IllegalStateException e = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> CorsacSwxVerifierBackend.vectorOf(concat(RAND, java.util.Arrays.copyOf(AUTN, 15)),
                        XRES, CK, IK, AuthVector.EAP_AKA));
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.INVALID,
                et.restlink.sas.ras.authvector.AuthVectorFailure.of(e));
    }
}
