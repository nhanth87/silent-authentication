/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The reference USIM ({@link ReferenceUsim}, TS 33.102 clause 6.3.3 + Annex C.2) and the
 * authentication centre the lab simulators use ({@link AkaAuthCentre}, TS 33.102 clauses
 * 6.3.2, 6.3.5 + Annex C.1), each checked against the published TS 35.208 values and
 * against the other.
 */
class ReferenceUsimTest {

    private static final HexFormat HEX = HexFormat.of();

    /** TS 35.208 V18.0.0 clause 4.3.1, test set 1 (see {@link MilenageTest}). */
    private static final String[] SET1 = MilenageTest.TS_35_208_SETS[0];
    private static final byte[] K = HEX.parseHex(SET1[1]);
    private static final byte[] RAND = HEX.parseHex(SET1[2]);
    private static final long SQN = Long.parseLong(SET1[3], 16);
    private static final byte[] AMF = HEX.parseHex(SET1[4]);
    private static final byte[] OPC = HEX.parseHex(SET1[6]);
    private static final String MAC_A = SET1[7];
    private static final String RES = SET1[9];
    private static final String AK = SET1[10];
    private static final String CK = SET1[11];
    private static final String IK = SET1[12];
    private static final String AK_STAR = SET1[13];

    /** AUTN = (SQN xor AK) || AMF || MAC-A, TS 33.102 clause 6.3.2, from the published values. */
    private static byte[] publishedAutn() {
        long concealed = SQN ^ Long.parseLong(AK, 16);
        return HEX.parseHex(String.format("%012x", concealed) + SET1[4] + MAC_A);
    }

    /** One SEQ step below {@code sqn}, same IND (IND is the low 5 bits, Annex C.3.2). */
    private static long oneSeqBelow(long sqn) {
        return sqn - 32;
    }

    // ---- authentication centre -----------------------------------------------------------

    @Test
    @DisplayName("AuC: the vector for the published SQN/RAND/AMF is the published quintuplet")
    void aucProducesThePublishedVector() {
        // Next vector uses SEQ + 1 and IND + 1 (Annex C.1.1.2, C.3.4): start one step before.
        long start = SQN - 32 - 1;
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, start, AMF);
        AkaAuthCentre.Vector v = auc.next(RAND);
        assertEquals(HEX.formatHex(RAND), HEX.formatHex(v.rand()));
        assertEquals(RES, HEX.formatHex(v.xres()));
        assertEquals(CK, HEX.formatHex(v.ck()));
        assertEquals(IK, HEX.formatHex(v.ik()));
        assertEquals(HEX.formatHex(publishedAutn()), HEX.formatHex(v.autn()));
        assertEquals(SQN, auc.sqn());
    }

    @Test
    @DisplayName("AuC: every vector takes a higher SEQ; a batch shares one IND, the next batch moves on")
    void aucSequenceNumbers() {
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        auc.next(RAND);
        assertEquals((1L << 5) | 1, auc.sqn());
        List<AkaAuthCentre.Vector> batch = auc.batch(List.of(RAND, RAND, RAND));
        assertEquals(3, batch.size());
        assertEquals((4L << 5) | 2, auc.sqn());
        // same RAND, different SQN: MAC differs, RES does not
        assertNotEquals(HEX.formatHex(batch.get(0).autn()), HEX.formatHex(batch.get(1).autn()));
        assertArrayEquals(batch.get(0).xres(), batch.get(1).xres());
        // IND wraps modulo 32
        AkaAuthCentre wrap = new AkaAuthCentre(K, OPC, (9L << 5) | 31, AMF);
        wrap.next(RAND);
        assertEquals(10L << 5, wrap.sqn());
    }

    // ---- USIM ------------------------------------------------------------------------------

    @Test
    @DisplayName("USIM: accepts the published AUTN and returns the published RES, CK, IK")
    void usimAcceptsPublishedVector() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, oneSeqBelow(SQN));
        ReferenceUsim.Result r = usim.authenticate(RAND, publishedAutn());
        ReferenceUsim.Accepted ok = assertInstanceOf(ReferenceUsim.Accepted.class, r);
        assertEquals(RES, HEX.formatHex(ok.res()));
        assertEquals(CK, HEX.formatHex(ok.ck()));
        assertEquals(IK, HEX.formatHex(ok.ik()));
        assertEquals(SQN, usim.sqnMs());
    }

    @Test
    @DisplayName("USIM: a wrong MAC is an authentication failure and changes nothing")
    void usimRejectsWrongMac() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, oneSeqBelow(SQN));
        for (int octet : new int[] {0, 5, 6, 7, 8, 15}) { // SQN xor AK, AMF and MAC octets
            byte[] autn = publishedAutn();
            autn[octet] ^= 0x01;
            assertInstanceOf(ReferenceUsim.MacFailure.class, usim.authenticate(RAND, autn), "octet " + octet);
        }
        byte[] otherRand = RAND.clone();
        otherRand[3] ^= 0x10;
        assertInstanceOf(ReferenceUsim.MacFailure.class, usim.authenticate(otherRand, publishedAutn()));
        assertEquals(oneSeqBelow(SQN), usim.sqnMs());
        // a card with another key sees a wrong MAC, not a sequence problem
        byte[] otherK = K.clone();
        otherK[0] ^= 1;
        assertInstanceOf(ReferenceUsim.MacFailure.class,
                new ReferenceUsim(otherK, OPC, 0).authenticate(RAND, publishedAutn()));
    }

    @Test
    @DisplayName("USIM: a replayed AUTN is a synchronisation failure; AUTS = (SQNms xor f5*) || f1*(AMF=0)")
    void usimReplayGivesAuts() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, oneSeqBelow(SQN));
        assertInstanceOf(ReferenceUsim.Accepted.class, usim.authenticate(RAND, publishedAutn()));
        ReferenceUsim.SyncFailure sync = assertInstanceOf(ReferenceUsim.SyncFailure.class,
                usim.authenticate(RAND, publishedAutn()));
        byte[] auts = sync.auts();
        assertEquals(14, auts.length);
        // Conc(SQNms) with the published f5* output for this RAND
        long concealed = Long.parseLong(HEX.formatHex(Arrays.copyOf(auts, 6)), 16);
        assertEquals(SQN, concealed ^ Long.parseLong(AK_STAR, 16));
        // MAC-S over SQNms with the all-zero AMF of TS 33.102 clause 6.3.3
        byte[] macS = new Milenage(K, OPC).f1star(RAND, HEX.parseHex(SET1[3]), new byte[2]);
        assertEquals(HEX.formatHex(macS), HEX.formatHex(Arrays.copyOfRange(auts, 6, 14)));
        assertEquals(SQN, usim.sqnMs(), "a refused challenge does not move the counter");
    }

    @Test
    @DisplayName("USIM: a jump of more than delta = 2^28 in SEQ is refused (Annex C.2.1)")
    void usimRefusesHugeJump() {
        ReferenceUsim fresh = new ReferenceUsim(K, OPC, 0);
        assertInstanceOf(ReferenceUsim.SyncFailure.class, fresh.authenticate(RAND, publishedAutn()));
        assertEquals(0, fresh.sqnMs());
    }

    @Test
    @DisplayName("USIM: out-of-order use is tolerated per index, a stale SEQ in the same slot is not")
    void usimArrayMechanism() {
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        ReferenceUsim usim = new ReferenceUsim(K, OPC, 0);
        AkaAuthCentre.Vector first = auc.next(RAND);   // SEQ 1, IND 1
        AkaAuthCentre.Vector second = auc.next(RAND);  // SEQ 2, IND 2
        // delivered out of order: the newer one first
        assertInstanceOf(ReferenceUsim.Accepted.class, usim.authenticate(second.rand(), second.autn()));
        assertInstanceOf(ReferenceUsim.Accepted.class, usim.authenticate(first.rand(), first.autn()));
        assertEquals((2L << 5) | 2, usim.sqnMs(), "SQNms is the highest accepted, not the last");
        // either of them again is refused
        assertInstanceOf(ReferenceUsim.SyncFailure.class, usim.authenticate(first.rand(), first.autn()));
        assertInstanceOf(ReferenceUsim.SyncFailure.class, usim.authenticate(second.rand(), second.autn()));
    }

    @Test
    @DisplayName("USIM: lengths are checked")
    void usimLengths() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, 0);
        assertThrows(IllegalArgumentException.class, () -> usim.authenticate(new byte[15], new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> usim.authenticate(new byte[16], new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> new ReferenceUsim(K, OPC, -1));
        assertThrows(IllegalArgumentException.class, () -> new ReferenceUsim(K, OPC, 1L << 48));
    }

    // ---- re-synchronisation, both ends --------------------------------------------------------

    @Test
    @DisplayName("resync: AuC behind the card -> AUTS -> SQNhe := SQNms -> next vector accepted")
    void resynchronisation() {
        long cardSqn = (5000L << 5) | 7;
        ReferenceUsim usim = new ReferenceUsim(K, OPC, cardSqn);
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);

        AkaAuthCentre.Vector stale = auc.next(RAND);
        ReferenceUsim.SyncFailure sync = assertInstanceOf(ReferenceUsim.SyncFailure.class,
                usim.authenticate(stale.rand(), stale.autn()));

        assertEquals(AkaAuthCentre.Resync.RESET, auc.resynchronise(stale.rand(), sync.auts()));
        assertEquals(cardSqn, auc.sqn());

        byte[] newRand = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);
        AkaAuthCentre.Vector fresh = auc.next(newRand);
        ReferenceUsim.Accepted ok = assertInstanceOf(ReferenceUsim.Accepted.class,
                usim.authenticate(fresh.rand(), fresh.autn()));
        assertArrayEquals(fresh.xres(), ok.res());
        assertArrayEquals(fresh.ck(), ok.ck());
        assertArrayEquals(fresh.ik(), ok.ik());
        assertTrue(usim.sqnMs() > cardSqn);
    }

    @Test
    @DisplayName("resync: a forged or mismatched AUTS never moves SQNhe")
    void resynchronisationRejectsForgery() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, (5000L << 5) | 7);
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        AkaAuthCentre.Vector stale = auc.next(RAND);
        byte[] auts = ((ReferenceUsim.SyncFailure) usim.authenticate(stale.rand(), stale.autn())).auts();
        long before = auc.sqn();

        byte[] badMac = auts.clone();
        badMac[13] ^= 1;
        assertEquals(AkaAuthCentre.Resync.REJECTED, auc.resynchronise(stale.rand(), badMac));

        byte[] otherRand = RAND.clone();
        otherRand[0] ^= 1; // AUTS is bound to the RAND of the refused challenge
        assertEquals(AkaAuthCentre.Resync.REJECTED, auc.resynchronise(otherRand, auts));

        assertEquals(AkaAuthCentre.Resync.REJECTED, auc.resynchronise(stale.rand(), new byte[13]));
        assertEquals(AkaAuthCentre.Resync.REJECTED, auc.resynchronise(stale.rand(), null));
        assertEquals(before, auc.sqn());
    }

    @Test
    @DisplayName("resync: when SQNhe is already ahead of the card it is left alone (TS 33.102 6.3.5 step 3)")
    void resynchronisationWhenAlreadyInRange() {
        ReferenceUsim usim = new ReferenceUsim(K, OPC, 0);
        AkaAuthCentre auc = new AkaAuthCentre(K, OPC, 0, AMF);
        AkaAuthCentre.Vector v = auc.next(RAND);
        assertInstanceOf(ReferenceUsim.Accepted.class, usim.authenticate(v.rand(), v.autn()));
        // the serving node re-uses the quintuplet: the card answers with AUTS
        byte[] auts = ((ReferenceUsim.SyncFailure) usim.authenticate(v.rand(), v.autn())).auts();
        auc.next(RAND); // meanwhile the AuC has moved on
        long before = auc.sqn();
        assertEquals(AkaAuthCentre.Resync.IN_RANGE, auc.resynchronise(v.rand(), auts));
        assertEquals(before, auc.sqn());
        AkaAuthCentre.Vector next = auc.next(RAND);
        assertInstanceOf(ReferenceUsim.Accepted.class, usim.authenticate(next.rand(), next.autn()));
    }
}
