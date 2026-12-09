/*
 * Silent Auth UE SDK (Android) — Restlink (Ethiopia).
 * Test card: a USIM with MILENAGE (3GPP TS 35.206) behind the IccAuthenticator
 * seam, for the unit tests and the lab end-to-end run. Java 8.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.uesdk.android;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * A USIM that holds K and OPc and runs the user side of AKA, 3GPP TS 33.102 clause
 * 6.3.3: AK = f5(RAND), SQN = (SQN xor AK) xor AK; XMAC = f1(SQN, RAND, AMF) must
 * equal the MAC in AUTN, else the challenge is rejected; the SQN must be fresh
 * (Annex C.2, profile 2 of C.3.2: SEQ || 5-bit IND, delta 2^28), else AUTS =
 * (SQNms xor f5*(RAND)) || f1*(SQNms, RAND, AMF 0000); otherwise RES = f2, CK = f3,
 * IK = f4. MILENAGE is TS 35.206 clause 4.1 with AES-128 as the kernel (clause 4.2).
 *
 * <p>Lab and test only: a real handset asks its USIM through
 * {@link TelephonyIccAuthenticator}. Never logs, and has no {@code toString()} that
 * would show K or OPc.</p>
 */
public final class MilenageCard implements IccAuthenticator {

    private static final int IND_BITS = 5;
    private static final int ARRAY_SIZE = 1 << IND_BITS;
    private static final long DELTA = 1L << 28;

    private final String imsi;
    private final byte[] k;
    private final byte[] opc;
    private final long[] seqMs = new long[ARRAY_SIZE];
    private long sqnMs;
    private int calls;

    /**
     * @param imsi  the IMSI the card reports
     * @param k     subscriber key, 16 octets
     * @param opc   OPc, 16 octets
     * @param sqnMs the card's highest accepted sequence number (0 for a new card)
     */
    public MilenageCard(String imsi, byte[] k, byte[] opc, long sqnMs) {
        if (k == null || k.length != 16 || opc == null || opc.length != 16) {
            throw new IllegalArgumentException("K and OPc are 16 octets");
        }
        this.imsi = imsi;
        this.k = k.clone();
        this.opc = opc.clone();
        this.sqnMs = sqnMs;
        Arrays.fill(seqMs, sqnMs >>> IND_BITS);
    }

    @Override
    public String subscriberId() {
        return imsi;
    }

    /** How many times the network asked this card. */
    public synchronized int calls() {
        return calls;
    }

    @Override
    public synchronized AkaResult authenticate(byte[] rand, byte[] autn) {
        calls++;
        if (rand == null || rand.length != 16 || autn == null || autn.length != 16) {
            throw new IllegalArgumentException("RAND and AUTN are 16 octets");
        }
        byte[] ak = f5(rand);
        byte[] sqn = new byte[6];
        for (int i = 0; i < 6; i++) {
            sqn[i] = (byte) (autn[i] ^ ak[i]);
        }
        byte[] amf = Arrays.copyOfRange(autn, 6, 8);
        byte[] mac = Arrays.copyOfRange(autn, 8, 16);
        if (!MessageDigest.isEqual(f1(rand, sqn, amf), mac)) {
            return AkaResult.authenticationRejected();
        }
        long value = 0;
        for (byte b : sqn) {
            value = (value << 8) | (b & 0xff);
        }
        long seq = value >>> IND_BITS;
        int ind = (int) (value & (ARRAY_SIZE - 1));
        boolean fresh = seq - (sqnMs >>> IND_BITS) <= DELTA && seq > seqMs[ind];
        if (!fresh) {
            return AkaResult.synchronisationFailure(auts(rand));
        }
        seqMs[ind] = seq;
        sqnMs = Math.max(sqnMs, value);
        return AkaResult.success(f2(rand), f3(rand), f4(rand));
    }

    private byte[] auts(byte[] rand) {
        byte[] sqn = new byte[6];
        long v = sqnMs;
        for (int i = 5; i >= 0; i--) {
            sqn[i] = (byte) v;
            v >>>= 8;
        }
        byte[] akStar = f5star(rand);
        byte[] macS = f1star(rand, sqn, new byte[2]);
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqn[i] ^ akStar[i]);
        }
        System.arraycopy(macS, 0, auts, 6, 8);
        return auts;
    }

    // ---- MILENAGE, TS 35.206 clause 4.1 ------------------------------------------------

    /** OPc = OP xor E[OP]K (TS 35.206 clause 4.1). */
    public static byte[] opc(byte[] k, byte[] op) {
        return xor(op, aes(k, op));
    }

    byte[] f1(byte[] rand, byte[] sqn, byte[] amf) {
        return Arrays.copyOfRange(out1(rand, sqn, amf), 0, 8);
    }

    byte[] f1star(byte[] rand, byte[] sqn, byte[] amf) {
        return Arrays.copyOfRange(out1(rand, sqn, amf), 8, 16);
    }

    byte[] f2(byte[] rand) {
        return Arrays.copyOfRange(out(rand, 0, 1), 8, 16);
    }

    byte[] f3(byte[] rand) {
        return out(rand, 4, 2);
    }

    byte[] f4(byte[] rand) {
        return out(rand, 8, 4);
    }

    byte[] f5(byte[] rand) {
        return Arrays.copyOfRange(out(rand, 0, 1), 0, 6);
    }

    byte[] f5star(byte[] rand) {
        return Arrays.copyOfRange(out(rand, 12, 8), 0, 6);
    }

    /** OUT1 = E[TEMP xor rot(IN1 xor OPc, r1 = 64) xor c1 = 0]K xor OPc, IN1 = SQN||AMF||SQN||AMF. */
    private byte[] out1(byte[] rand, byte[] sqn, byte[] amf) {
        byte[] in1 = new byte[16];
        System.arraycopy(sqn, 0, in1, 0, 6);
        System.arraycopy(amf, 0, in1, 6, 2);
        System.arraycopy(sqn, 0, in1, 8, 6);
        System.arraycopy(amf, 0, in1, 14, 2);
        return xor(aes(k, xor(temp(rand), rot(xor(in1, opc), 8))), opc);
    }

    /**
     * OUTn = E[rot(TEMP xor OPc, rn) xor cn]K xor OPc; r2..r5 = 0, 32, 64, 96 bits and
     * c2..c5 have one bit set in the last octet (1, 2, 4, 8).
     */
    private byte[] out(byte[] rand, int rotOctets, int lastOctetOfC) {
        byte[] block = rot(xor(temp(rand), opc), rotOctets);
        block[15] ^= (byte) lastOctetOfC;
        return xor(aes(k, block), opc);
    }

    /** TEMP = E[RAND xor OPc]K. */
    private byte[] temp(byte[] rand) {
        return aes(k, xor(rand, opc));
    }

    /** rot(x, r) of TS 35.206 clause 2.2.4, r a whole number of octets: towards the MSB. */
    private static byte[] rot(byte[] x, int octets) {
        byte[] y = new byte[16];
        for (int i = 0; i < 16; i++) {
            y[i] = x[(i + octets) % 16];
        }
        return y;
    }

    private static byte[] aes(byte[] key, byte[] block) {
        try {
            Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-128 unavailable", e);
        }
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] r = new byte[a.length];
        for (int i = 0; i < r.length; i++) {
            r[i] = (byte) (a[i] ^ b[i]);
        }
        return r;
    }
}
