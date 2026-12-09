/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * A reference USIM: the user authentication function of 3GPP TS 33.102 clause 6.3.3
 * (figure 9) with MILENAGE, and the sequence number handling of Annex C.2.
 *
 * <ol>
 *   <li>AK = f5(RAND); SQN = (SQN xor AK) xor AK.</li>
 *   <li>XMAC = f1(SQN, RAND, AMF); if it differs from the MAC in AUTN the network is not
 *       authenticated: {@link MacFailure}.</li>
 *   <li>SQN must be in the correct range (Annex C.2.1 and C.2.2), otherwise
 *       {@link SyncFailure} with AUTS = (SQNms xor f5*(RAND)) || f1*(SQNms, RAND, 0000).</li>
 *   <li>Otherwise RES = f2(RAND), CK = f3(RAND), IK = f4(RAND): {@link Accepted}.</li>
 * </ol>
 *
 * <p>Sequence numbers follow profile 2 of Annex C.3.2: SQN = SEQ || IND with a 5-bit IND,
 * an array of 32 accepted SEQ values, delta = 2^28, no age limit L. A card created with a
 * non-zero SQN models a card in service: every array slot starts at that SEQ, so nothing
 * at or below it is accepted. A card created with 0 is the factory state of Annex C.2.2.</p>
 *
 * <p>Independent of the product code; never logs.</p>
 */
final class ReferenceUsim {

    private static final int IND_BITS = 5;
    private static final int ARRAY_SIZE = 1 << IND_BITS;   // a = 32, Annex C.3.2
    private static final long DELTA = 1L << 28;            // Annex C.3.2
    private static final long SQN_MAX = (1L << 48) - 1;

    /** Result of one AUTHENTICATE command. */
    sealed interface Result permits Accepted, SyncFailure, MacFailure {
    }

    /** The network is authenticated and the sequence number is fresh. */
    record Accepted(byte[] res, byte[] ck, byte[] ik) implements Result {
    }

    /** MAC correct, sequence number not acceptable: the 14-octet AUTS to send back. */
    record SyncFailure(byte[] auts) implements Result {
    }

    /** The MAC in AUTN is wrong: this challenge does not come from the home network. */
    record MacFailure() implements Result {
    }

    private final Milenage milenage;
    private final long[] seqMs = new long[ARRAY_SIZE];
    private long sqnMs;

    ReferenceUsim(byte[] k, byte[] opc, long sqnMs) {
        this.milenage = new Milenage(k, opc);
        if (sqnMs < 0 || sqnMs > SQN_MAX) {
            throw new IllegalArgumentException("SQN must fit in 48 bits");
        }
        this.sqnMs = sqnMs;
        Arrays.fill(seqMs, sqnMs >>> IND_BITS);
    }

    synchronized Result authenticate(byte[] rand, byte[] autn) {
        if (rand == null || rand.length != 16 || autn == null || autn.length != 16) {
            throw new IllegalArgumentException("RAND and AUTN are 16 octets each");
        }
        byte[] ak = milenage.f5(rand);
        byte[] sqnOctets = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqnOctets[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] amf = Arrays.copyOfRange(autn, 6, 8);
        byte[] mac = Arrays.copyOfRange(autn, 8, 16);
        byte[] xmac = milenage.f1(rand, sqnOctets, amf);
        if (!MessageDigest.isEqual(xmac, mac)) {
            return new MacFailure();
        }

        long sqn = 0;
        for (byte b : sqnOctets) {
            sqn = (sqn << 8) | (b & 0xff);
        }
        long seq = sqn >>> IND_BITS;
        int ind = (int) (sqn & (ARRAY_SIZE - 1));
        long highestSeq = sqnMs >>> IND_BITS;
        // Annex C.2.1: no jump of more than delta. Annex C.2.2 (a)/(b): fresh for its own slot.
        boolean fresh = seq - highestSeq <= DELTA && seq > seqMs[ind];
        if (!fresh) {
            return new SyncFailure(auts(rand));
        }
        seqMs[ind] = seq;
        if (sqn > sqnMs) {
            sqnMs = sqn; // SQNms is the highest sequence number in the array (Annex C.2)
        }
        return new Accepted(milenage.f2(rand), milenage.f3(rand), milenage.f4(rand));
    }

    /** AUTS for the current SQNms and this RAND, TS 33.102 clause 6.3.3 (figure 10). */
    private byte[] auts(byte[] rand) {
        byte[] sqnOctets = new byte[6];
        long v = sqnMs;
        for (int i = 5; i >= 0; i--) {
            sqnOctets[i] = (byte) v;
            v >>>= 8;
        }
        byte[] akStar = milenage.f5star(rand);
        byte[] macS = milenage.f1star(rand, sqnOctets, new byte[2]); // AMF is all zeros here
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqnOctets[i] ^ akStar[i]);
        }
        System.arraycopy(macS, 0, auts, 6, 8);
        return auts;
    }

    /** The highest sequence number this card has accepted. */
    synchronized long sqnMs() {
        return sqnMs;
    }
}
