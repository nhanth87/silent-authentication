/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.testapp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The vectors the lab HSS hands out over SWx: MILENAGE quintuplets with a real AUTN
 * (3GPP TS 33.102 clause 6.3.2), a sequence number per subscriber, and re-synchronisation
 * (clause 6.3.5). Recomputed here from {@link Milenage} — validated against TS 35.208 in
 * {@link MilenageTest} — the way a USIM checks them.
 */
class SubscriberVectorTest {

    private static final HexFormat HEX = HexFormat.of();
    /** RAND of TS 35.208 V18.0.0 clause 4.3.1 (test set 1) and 4.3.3 (test set 3). */
    private static final byte[] RAND1 = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][2]);
    private static final byte[] RAND3 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);

    private static Milenage labMilenage() {
        return new Milenage(HEX.parseHex(SubscriberState.LAB_K_HEX), HEX.parseHex(SubscriberState.LAB_OPC_HEX));
    }

    private static SubscriberState demo() {
        return new SubscriberState(HssSimulator.DEMO_IMSI, HssSimulator.DEMO_MSISDN);
    }

    /** What a USIM does with AUTN (TS 33.102 clause 6.3.3): returns SQN, or -1 if the MAC is wrong. */
    private static long usimSqn(Milenage m, byte[] rand, byte[] autn) {
        byte[] ak = m.f5(rand);
        byte[] sqn = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqn[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] xmac = m.f1(rand, sqn, Arrays.copyOfRange(autn, 6, 8));
        if (!Arrays.equals(xmac, Arrays.copyOfRange(autn, 8, 16))) {
            return -1;
        }
        return Long.parseLong(HEX.formatHex(sqn), 16);
    }

    /** AUTS a card at {@code sqnMs} answers with (TS 33.102 clause 6.3.3, AMF all zeros). */
    private static byte[] auts(Milenage m, byte[] rand, long sqnMs) {
        byte[] sqn = HEX.parseHex(String.format("%012x", sqnMs));
        byte[] akStar = m.f5star(rand);
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqn[i] ^ akStar[i]);
        }
        System.arraycopy(m.f1star(rand, sqn, new byte[2]), 0, auts, 6, 8);
        return auts;
    }

    @Test
    @DisplayName("the documented lab credentials are TS 35.208 test set 1, AMF with the separation bit")
    void labCredentials() {
        assertEquals(MilenageTest.TS_35_208_SETS[0][1], SubscriberState.LAB_K_HEX);
        assertEquals(MilenageTest.TS_35_208_SETS[0][6], SubscriberState.LAB_OPC_HEX);
        assertEquals("8000", SubscriberState.LAB_AMF_HEX);
    }

    @Test
    @DisplayName("the quintuplet is MILENAGE and its AUTN verifies like on a USIM")
    void quintupletIsMilenageWithARealAutn() {
        SubscriberState state = demo();
        byte[][] q = state.mintQuintuplets(List.of(RAND1)).get(0);
        assertArrayEquals(RAND1, q[0]);
        // XRES, CK, IK for this K/OPc/RAND are published: TS 35.208 clause 4.3.1 f2, f3, f4
        assertEquals(MilenageTest.TS_35_208_SETS[0][9], HEX.formatHex(q[1]));
        assertEquals(MilenageTest.TS_35_208_SETS[0][11], HEX.formatHex(q[2]));
        assertEquals(MilenageTest.TS_35_208_SETS[0][12], HEX.formatHex(q[3]));
        assertEquals(SubscriberState.LAB_AMF_HEX, HEX.formatHex(q[4], 6, 8));
        assertEquals((1L << 5) | 1, usimSqn(labMilenage(), RAND1, q[4]), "first vector: SEQ 1, IND 1");
        assertEquals((1L << 5) | 1, state.sqn());
    }

    @Test
    @DisplayName("each vector takes a higher SEQ; one answer shares one IND; subscribers have their own key and counter")
    void sequenceNumbers() {
        SubscriberState state = demo();
        Milenage m = labMilenage();
        List<byte[][]> batch = state.mintQuintuplets(List.of(RAND1, RAND3));
        assertEquals((1L << 5) | 1, usimSqn(m, RAND1, batch.get(0)[4]));
        assertEquals((2L << 5) | 1, usimSqn(m, RAND3, batch.get(1)[4]));
        assertEquals((3L << 5) | 2, usimSqn(m, RAND1, state.mintQuintuplets(List.of(RAND1)).get(0)[4]));

        byte[] k2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][1]);
        byte[] opc2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][6]);
        SubscriberState other = new SubscriberState("655010000000002", "+251922222222", k2, opc2,
                HEX.parseHex("8000"), 100L << 5);
        byte[][] q = other.mintQuintuplets(List.of(RAND3)).get(0);
        assertEquals(MilenageTest.TS_35_208_SETS[2][9], HEX.formatHex(q[1]), "f2 of TS 35.208 test set 3");
        assertEquals((101L << 5) | 1, usimSqn(new Milenage(k2, opc2), RAND3, q[4]));
        assertEquals(-1, usimSqn(m, RAND3, q[4]), "another subscriber's key does not verify it");
    }

    @Test
    @DisplayName("re-synchronisation: a verified AUTS moves SQNhe to the card's SQNms; a forged one moves nothing")
    void resynchronisation() {
        SubscriberState state = demo();
        Milenage m = labMilenage();
        state.mintQuintuplets(List.of(RAND1));
        long before = state.sqn();
        long cardSqn = (9000L << 5) | 4;
        byte[] good = auts(m, RAND1, cardSqn);

        byte[] badMac = good.clone();
        badMac[13] ^= 1;
        assertEquals(SubscriberState.Resync.REJECTED, state.resynchronise(RAND1, badMac));
        assertEquals(SubscriberState.Resync.REJECTED, state.resynchronise(RAND3, good), "AUTS is bound to its RAND");
        assertEquals(SubscriberState.Resync.REJECTED, state.resynchronise(RAND1, new byte[12]));
        assertEquals(SubscriberState.Resync.REJECTED, state.resynchronise(null, good));
        assertEquals(before, state.sqn());
        // already ahead of the card: nothing to reset (TS 33.102 clause 6.3.5 step 3)
        assertEquals(SubscriberState.Resync.IN_RANGE, state.resynchronise(RAND1, auts(m, RAND1, 0)));
        assertEquals(before, state.sqn());

        assertEquals(SubscriberState.Resync.RESET, state.resynchronise(RAND1, good));
        assertEquals(cardSqn, state.sqn());
        assertEquals((9001L << 5) | 5, usimSqn(m, RAND3, state.mintQuintuplets(List.of(RAND3)).get(0)[4]));
    }

    @Test
    @DisplayName("resetDefaults() also restores the sequence number; nothing secret in toString()")
    void resetAndNoSecrets() {
        SubscriberState state = demo();
        state.mintQuintuplets(List.of(RAND1));
        state.resetDefaults();
        assertEquals(0, state.sqn());
        assertFalse(state.toString().contains(SubscriberState.LAB_K_HEX));
    }
}
