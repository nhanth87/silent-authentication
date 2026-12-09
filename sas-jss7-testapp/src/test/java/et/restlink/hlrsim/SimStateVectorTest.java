/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.hlrsim;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The vectors the lab HLR hands out: MILENAGE quintuplets with a real AUTN (3GPP TS 33.102
 * clause 6.3.2), per-subscriber sequence numbers and re-synchronisation (clause 6.3.5).
 * Everything is recomputed here from {@link Milenage} — validated against TS 35.208 in
 * {@link MilenageTest} — the way a USIM would check it.
 */
class SimStateVectorTest {

    private static final HexFormat HEX = HexFormat.of();
    /** RAND of TS 35.208 V18.0.0 clause 4.3.1 (test set 1) and 4.3.3 (test set 3). */
    private static final byte[] RAND1 = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][2]);
    private static final byte[] RAND3 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);

    private static Milenage labMilenage() {
        return new Milenage(HEX.parseHex(SimState.LAB_K_HEX), HEX.parseHex(SimState.LAB_OPC_HEX));
    }

    private static SimState.Subscriber defaultSubscriber(SimState state) {
        return state.byImsi(SimState.DEFAULT_IMSI).orElseThrow();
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
        assertEquals(MilenageTest.TS_35_208_SETS[0][1], SimState.LAB_K_HEX);
        assertEquals(MilenageTest.TS_35_208_SETS[0][6], SimState.LAB_OPC_HEX);
        assertEquals("8000", SimState.LAB_AMF_HEX);
        assertEquals(SimState.VectorMode.MILENAGE, new SimState().vectorMode(), "real vectors by default");
    }

    @Test
    @DisplayName("default subscriber: the quintuplet is MILENAGE and its AUTN verifies like on a USIM")
    void quintupletIsMilenageWithARealAutn() {
        SimState state = new SimState();
        byte[][] q = state.mintQuintuplet(defaultSubscriber(state), RAND1);
        Milenage m = labMilenage();

        assertArrayEquals(RAND1, q[0]);
        // RES, CK, IK for this K/OPc/RAND are published: TS 35.208 clause 4.3.1 f2, f3, f4
        assertEquals(MilenageTest.TS_35_208_SETS[0][9], HEX.formatHex(q[1]));
        assertEquals(MilenageTest.TS_35_208_SETS[0][11], HEX.formatHex(q[2]));
        assertEquals(MilenageTest.TS_35_208_SETS[0][12], HEX.formatHex(q[3]));

        byte[] autn = q[4];
        assertEquals(16, autn.length);
        assertEquals(SimState.LAB_AMF_HEX, HEX.formatHex(autn, 6, 8));
        long sqn = usimSqn(m, RAND1, autn);
        assertEquals((1L << 5) | 1, sqn, "first vector of a new subscriber: SEQ 1, IND 1");
        assertEquals(sqn, state.sqn(SimState.DEFAULT_IMSI));
    }

    @Test
    @DisplayName("sequence numbers: each vector a higher SEQ, one IND per SAI answer, counters per subscriber")
    void sequenceNumbers() {
        SimState state = new SimState();
        Milenage m = labMilenage();
        SimState.Subscriber sub = defaultSubscriber(state);
        List<byte[][]> batch = state.mintQuintuplets(sub, List.of(RAND1, RAND3, RAND1));
        assertEquals(3, batch.size());
        assertEquals((1L << 5) | 1, usimSqn(m, RAND1, batch.get(0)[4]));
        assertEquals((2L << 5) | 1, usimSqn(m, RAND3, batch.get(1)[4]));
        assertEquals((3L << 5) | 1, usimSqn(m, RAND1, batch.get(2)[4]));
        assertEquals((4L << 5) | 2, usimSqn(m, RAND1, state.mintQuintuplet(sub, RAND1)[4]));
        assertEquals(4, state.issuedCount());

        // a second subscriber with its own key and counter
        byte[] k2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][1]);
        byte[] opc2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][6]);
        state.add("655010000000002", "+251922222222", k2, opc2, 100L << 5);
        SimState.Subscriber other = state.byImsi("655010000000002").orElseThrow();
        byte[][] q = state.mintQuintuplet(other, RAND3);
        assertEquals(MilenageTest.TS_35_208_SETS[2][9], HEX.formatHex(q[1]), "f2 of TS 35.208 test set 3");
        assertEquals((101L << 5) | 1, usimSqn(new Milenage(k2, opc2), RAND3, q[4]));
        assertEquals(-1, usimSqn(m, RAND3, q[4]), "another subscriber's key does not verify it");
        assertEquals((4L << 5) | 2, state.sqn(SimState.DEFAULT_IMSI), "the first counter did not move");
    }

    @Test
    @DisplayName("re-synchronisation: a verified AUTS moves SQNhe to the card's SQNms")
    void resynchronisation() {
        SimState state = new SimState();
        Milenage m = labMilenage();
        SimState.Subscriber sub = defaultSubscriber(state);
        byte[][] refused = state.mintQuintuplet(sub, RAND1);
        long cardSqn = (9000L << 5) | 4;

        assertEquals(AkaAuthCentre.Resync.RESET, state.resynchronise(sub, refused[0], auts(m, RAND1, cardSqn)));
        assertEquals(cardSqn, state.sqn(SimState.DEFAULT_IMSI));
        byte[][] fresh = state.mintQuintuplet(sub, RAND3);
        assertEquals((9001L << 5) | 5, usimSqn(m, RAND3, fresh[4]));
    }

    @Test
    @DisplayName("re-synchronisation: forged, mismatched or malformed AUTS is refused and changes nothing")
    void resynchronisationRefused() {
        SimState state = new SimState();
        Milenage m = labMilenage();
        SimState.Subscriber sub = defaultSubscriber(state);
        state.mintQuintuplet(sub, RAND1);
        long before = state.sqn(SimState.DEFAULT_IMSI);
        byte[] good = auts(m, RAND1, (9000L << 5) | 4);

        byte[] badMac = good.clone();
        badMac[13] ^= 1;
        assertEquals(AkaAuthCentre.Resync.REJECTED, state.resynchronise(sub, RAND1, badMac));
        assertEquals(AkaAuthCentre.Resync.REJECTED, state.resynchronise(sub, RAND3, good), "AUTS is bound to its RAND");
        assertEquals(AkaAuthCentre.Resync.REJECTED, state.resynchronise(sub, RAND1, new byte[12]));
        assertEquals(AkaAuthCentre.Resync.REJECTED, state.resynchronise(sub, RAND1, null));
        assertEquals(before, state.sqn(SimState.DEFAULT_IMSI));
        // already ahead of the card: no reset needed (TS 33.102 clause 6.3.5 step 3)
        assertEquals(AkaAuthCentre.Resync.IN_RANGE, state.resynchronise(sub, RAND1, auts(m, RAND1, 0)));
        assertEquals(before, state.sqn(SimState.DEFAULT_IMSI));
    }

    @Test
    @DisplayName("reset() restores the default subscriber with a fresh counter")
    void reset() {
        SimState state = new SimState();
        state.mintQuintuplet(defaultSubscriber(state), RAND1);
        state.reset();
        assertEquals(0, state.sqn(SimState.DEFAULT_IMSI));
        assertEquals(0, state.issuedCount());
        assertEquals((1L << 5) | 1, usimSqn(labMilenage(), RAND1, state.mintQuintuplet(defaultSubscriber(state), RAND1)[4]));
    }

    @Test
    @DisplayName("legacy mode keeps the old key-less derivation, publishes RES, and cannot resynchronise")
    void legacyLabMode() throws Exception {
        SimState state = new SimState(SimState.VectorMode.LAB_SHA256);
        SimState.Subscriber sub = defaultSubscriber(state);
        byte[][] q = state.mintQuintuplet(sub, RAND1);
        // The rule the lab card of sas-entitlement re-derives: SHA-256(label|imsi|"|"|part|RAND)
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        sha.update("TS43-LAB-QUINTUPLET|655010000000001|RES".getBytes(StandardCharsets.US_ASCII));
        sha.update(RAND1);
        assertEquals(HEX.formatHex(sha.digest(), 0, 8), HEX.formatHex(q[1]));
        assertNotEquals(MilenageTest.TS_35_208_SETS[0][9], HEX.formatHex(q[1]));
        assertArrayEquals(q[1], state.expectedRes(SimState.DEFAULT_IMSI, RAND1).orElseThrow());
        assertEquals(AkaAuthCentre.Resync.REJECTED, state.resynchronise(sub, RAND1, new byte[14]));
    }

    @Test
    @DisplayName("MILENAGE mode never publishes the expected RES")
    void noResOracleWithRealKeys() {
        SimState state = new SimState();
        assertTrue(state.expectedRes(SimState.DEFAULT_IMSI, RAND1).isEmpty());
        assertEquals(0, state.sqn(SimState.DEFAULT_IMSI), "asking must not consume a sequence number");
        assertFalse(state.toString().contains(SimState.LAB_K_HEX));
    }
}
