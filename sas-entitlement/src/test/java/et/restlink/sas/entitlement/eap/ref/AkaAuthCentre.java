/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * The authentication-centre side of UMTS AKA for one subscriber: quintuplet generation
 * and re-synchronisation, on top of {@link Milenage}.
 *
 * <ul>
 *   <li>Vector (3GPP TS 33.102 clause 6.3.2): MAC = f1(SQN, RAND, AMF), XRES = f2(RAND),
 *       CK = f3(RAND), IK = f4(RAND), AK = f5(RAND),
 *       AUTN = (SQN xor AK) || AMF || MAC.</li>
 *   <li>Sequence numbers (TS 33.102 Annex C.1.1.2 and C.3.2, "not time-based"):
 *       SQN = SEQ || IND with a 5-bit IND; every vector takes SEQ + 1; every request
 *       (batch) takes the next IND modulo 32 and the vectors of one batch share it
 *       (Annex C.3.4).</li>
 *   <li>Re-synchronisation (TS 33.102 clause 6.3.5): AUTS = (SQNms xor f5*(RAND)) ||
 *       f1*(SQNms, RAND, AMF = 0000); see {@link #resynchronise(byte[], byte[])}.</li>
 * </ul>
 *
 * <p>The same source is copied into the two standalone lab simulators (only the package
 * line differs); keep the copies identical. Uses only the JDK and {@link Milenage}; logs
 * nothing and exposes neither K nor OPc.</p>
 */
final class AkaAuthCentre {

    /** Length of IND in bits, TS 33.102 Annex C.3.2. */
    static final int IND_BITS = 5;
    private static final long IND_MASK = (1L << IND_BITS) - 1;
    /** Largest jump in SEQ a USIM accepts, TS 33.102 Annex C.2.1 with the value of C.3.2. */
    static final long DELTA = 1L << 28;
    private static final long SQN_MAX = (1L << 48) - 1;
    private static final long SEQ_MAX = SQN_MAX >>> IND_BITS;
    /** AUTS = Conc(SQNms) (6 octets) || MAC-S (8 octets), TS 33.102 clause 6.3.3. */
    static final int AUTS_LEN = 14;

    /** Outcome of a re-synchronisation request. */
    enum Resync {
        /** AUTS verified and SQNhe was set to SQNms (clause 6.3.5 steps 4 and 5). */
        RESET,
        /** SQNhe was already ahead of the card: nothing to change (step 3). */
        IN_RANGE,
        /** AUTS is malformed or its MAC-S is wrong: nothing changed, no vector may be issued. */
        REJECTED
    }

    /** One authentication vector (quintuplet). The arrays are this record's own copies. */
    record Vector(byte[] rand, byte[] xres, byte[] ck, byte[] ik, byte[] autn) {
    }

    private final Milenage milenage;
    private final byte[] amf;
    private long sqnHe;

    /**
     * @param k     subscriber key, 16 octets
     * @param opc   OPc, 16 octets
     * @param sqnHe the last sequence number used, 0 for a new subscriber (Annex C.3.2)
     * @param amf   authentication management field, 2 octets
     */
    AkaAuthCentre(byte[] k, byte[] opc, long sqnHe, byte[] amf) {
        this.milenage = new Milenage(k, opc);
        if (amf == null || amf.length != Milenage.AMF_LEN) {
            throw new IllegalArgumentException("AMF must be 2 octets");
        }
        if (sqnHe < 0 || sqnHe > SQN_MAX) {
            throw new IllegalArgumentException("SQN must fit in 48 bits");
        }
        this.amf = amf.clone();
        this.sqnHe = sqnHe;
    }

    /** One vector as a batch of its own: next IND, SEQ + 1. */
    synchronized Vector next(byte[] rand) {
        return batch(List.of(rand)).get(0);
    }

    /** One vector per RAND, all with the next IND and consecutive SEQ values. */
    synchronized List<Vector> batch(List<byte[]> rands) {
        long ind = ((sqnHe & IND_MASK) + 1) & IND_MASK;
        long seq = sqnHe >>> IND_BITS;
        List<Vector> vectors = new ArrayList<>(rands.size());
        for (byte[] rand : rands) {
            if (seq >= SEQ_MAX) {
                // Annex C.2.1: the counter must never wrap; a lab subscriber is re-provisioned instead.
                throw new IllegalStateException("sequence number space exhausted");
            }
            seq++;
            long sqn = (seq << IND_BITS) | ind;
            vectors.add(vector(rand, sqn));
            sqnHe = sqn;
        }
        return vectors;
    }

    private Vector vector(byte[] rand, long sqn) {
        byte[] sqnOctets = sqnOctets(sqn);
        byte[] mac = milenage.f1(rand, sqnOctets, amf);
        byte[] ak = milenage.f5(rand);
        byte[] autn = new byte[16];
        for (int i = 0; i < 6; i++) {
            autn[i] = (byte) (sqnOctets[i] ^ ak[i]);
        }
        System.arraycopy(amf, 0, autn, 6, 2);
        System.arraycopy(mac, 0, autn, 8, 8);
        return new Vector(rand.clone(), milenage.f2(rand), milenage.f3(rand), milenage.f4(rand), autn);
    }

    /**
     * Handles an authentication data request with a synchronisation failure indication,
     * TS 33.102 clause 6.3.5 steps 1 to 5.
     *
     * @param rand the RAND of the challenge the card refused
     * @param auts the AUTS the card answered with
     */
    synchronized Resync resynchronise(byte[] rand, byte[] auts) {
        if (rand == null || rand.length != Milenage.RAND_LEN || auts == null || auts.length != AUTS_LEN) {
            return Resync.REJECTED;
        }
        // Step 1: SQNms = Conc(SQNms) xor f5*(RAND)
        byte[] akStar = milenage.f5star(rand);
        byte[] sqnMsOctets = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqnMsOctets[i] = (byte) (auts[i] ^ akStar[i]);
        }
        long sqnMs = sqnValue(sqnMsOctets);
        // Steps 2 and 3: would the next SQN generated from SQNhe be accepted by the card?
        long seqMs = sqnMs >>> IND_BITS;
        long nextSeq = (sqnHe >>> IND_BITS) + 1;
        if (nextSeq > seqMs && nextSeq - seqMs <= DELTA) {
            return Resync.IN_RANGE;
        }
        // Step 4: verify MAC-S = f1*(SQNms, RAND, AMF) with the all-zero AMF of clause 6.3.3.
        byte[] expected = milenage.f1star(rand, sqnMsOctets, new byte[Milenage.AMF_LEN]);
        byte[] received = new byte[8];
        System.arraycopy(auts, 6, received, 0, 8);
        if (!MessageDigest.isEqual(expected, received)) {
            return Resync.REJECTED;
        }
        // Step 5: reset the counter to the card's value.
        sqnHe = sqnMs;
        return Resync.RESET;
    }

    /** The last sequence number used (SQNhe). */
    synchronized long sqn() {
        return sqnHe;
    }

    /** A 48-bit sequence number as 6 big-endian octets. */
    static byte[] sqnOctets(long sqn) {
        byte[] out = new byte[6];
        for (int i = 5; i >= 0; i--) {
            out[i] = (byte) sqn;
            sqn >>>= 8;
        }
        return out;
    }

    /** 6 big-endian octets as a 48-bit sequence number. */
    static long sqnValue(byte[] octets) {
        long v = 0;
        for (int i = 0; i < 6; i++) {
            v = (v << 8) | (octets[i] & 0xff);
        }
        return v;
    }
}
