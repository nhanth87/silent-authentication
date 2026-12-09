/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * MILENAGE, the 3GPP example algorithm set for the AKA functions f1, f1*, f2, f3, f4, f5
 * and f5* (3GPP TS 35.206 clause 4.1 "Algorithm Framework" with the kernel of clause 4.2,
 * Rijndael with a 128-bit key and block, i.e. AES-128).
 *
 * <p>Uses only the JDK. The same source is copied into the two standalone lab simulators
 * (only the package line differs); keep the copies identical.</p>
 *
 * <p>Notation of TS 35.206 clause 2.2.3: bit 0 is the most significant bit, so every value
 * is a big-endian byte string and "the first 48 bits" are the first 6 octets.</p>
 *
 * <p>An instance holds one subscriber's K and OPc. It never logs and has no
 * {@code toString()} that would reveal them.</p>
 */
final class Milenage {

    /** Octet lengths, TS 35.206 clause 2.4 tables 1 to 9 (128, 128, 48, 16, 64, 48 bits). */
    static final int KEY_LEN = 16;
    static final int RAND_LEN = 16;
    static final int SQN_LEN = 6;
    static final int AMF_LEN = 2;
    static final int MAC_LEN = 8;
    static final int RES_LEN = 8;
    static final int AK_LEN = 6;

    private final byte[] k;
    private final byte[] opc;

    /**
     * @param k   subscriber key K, 16 octets
     * @param opc OPc, 16 octets; derive it with {@link #opc(byte[], byte[])} when only the
     *            operator constant OP is known
     */
    Milenage(byte[] k, byte[] opc) {
        this.k = requireLen(k, KEY_LEN, "K").clone();
        this.opc = requireLen(opc, KEY_LEN, "OPc").clone();
    }

    /** TS 35.206 clause 4.1: OPc = OP xor E[OP]K. */
    static byte[] opc(byte[] k, byte[] op) {
        requireLen(k, KEY_LEN, "K");
        requireLen(op, KEY_LEN, "OP");
        return xor(op, encrypt(k, op));
    }

    /** f1: network authentication code MAC-A = OUT1[0..63] (8 octets). */
    byte[] f1(byte[] rand, byte[] sqn, byte[] amf) {
        return slice(out1(rand, sqn, amf), 0, MAC_LEN);
    }

    /** f1*: resynchronisation authentication code MAC-S = OUT1[64..127] (8 octets). */
    byte[] f1star(byte[] rand, byte[] sqn, byte[] amf) {
        return slice(out1(rand, sqn, amf), 8, MAC_LEN);
    }

    /** f2: RES = OUT2[64..127] (8 octets). */
    byte[] f2(byte[] rand) {
        return slice(out(rand, 0, 1), 8, RES_LEN);
    }

    /** f3: CK = OUT3 (16 octets). */
    byte[] f3(byte[] rand) {
        return out(rand, 4, 2);
    }

    /** f4: IK = OUT4 (16 octets). */
    byte[] f4(byte[] rand) {
        return out(rand, 8, 4);
    }

    /** f5: anonymity key AK = OUT2[0..47] (6 octets). */
    byte[] f5(byte[] rand) {
        return slice(out(rand, 0, 1), 0, AK_LEN);
    }

    /** f5*: anonymity key for resynchronisation, AK = OUT5[0..47] (6 octets). */
    byte[] f5star(byte[] rand) {
        return slice(out(rand, 12, 8), 0, AK_LEN);
    }

    /** TEMP = E[RAND xor OPc]K. */
    private byte[] temp(byte[] rand) {
        requireLen(rand, RAND_LEN, "RAND");
        return encrypt(k, xor(rand, opc));
    }

    /**
     * OUT1 = E[TEMP xor rot(IN1 xor OPc, r1) xor c1]K xor OPc, with r1 = 64 and c1 = 0, and
     * IN1 = SQN || AMF || SQN || AMF.
     */
    private byte[] out1(byte[] rand, byte[] sqn, byte[] amf) {
        requireLen(sqn, SQN_LEN, "SQN");
        requireLen(amf, AMF_LEN, "AMF");
        byte[] temp = temp(rand);
        byte[] in1 = new byte[16];
        System.arraycopy(sqn, 0, in1, 0, SQN_LEN);
        System.arraycopy(amf, 0, in1, 6, AMF_LEN);
        System.arraycopy(sqn, 0, in1, 8, SQN_LEN);
        System.arraycopy(amf, 0, in1, 14, AMF_LEN);
        byte[] rotated = rotOctets(xor(in1, opc), 8); // r1 = 64 bits
        return xor(encrypt(k, xor(temp, rotated)), opc);
    }

    /**
     * OUTn = E[rot(TEMP xor OPc, rn) xor cn]K xor OPc for n = 2..5. The rotations
     * (r2 = 0, r3 = 32, r4 = 64, r5 = 96 bits) are whole octets; the constants c2..c5 are
     * zero except for one bit in the last octet (c2[127], c3[126], c4[125], c5[124]), i.e.
     * the last octet is 1, 2, 4 and 8.
     */
    private byte[] out(byte[] rand, int rotOctets, int lastOctetOfC) {
        byte[] temp = temp(rand);
        byte[] block = rotOctets(xor(temp, opc), rotOctets);
        block[15] ^= (byte) lastOctetOfC;
        return xor(encrypt(k, block), opc);
    }

    /**
     * rot(x, r) of TS 35.206 clause 2.2.4 for r a multiple of 8: rotate towards the most
     * significant bit, so output octet i is input octet (i + r/8) mod 16.
     */
    private static byte[] rotOctets(byte[] x, int octets) {
        byte[] y = new byte[16];
        for (int i = 0; i < 16; i++) {
            y[i] = x[(i + octets) % 16];
        }
        return y;
    }

    private static byte[] encrypt(byte[] key, byte[] block) {
        try {
            Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return aes.doFinal(block);
        } catch (GeneralSecurityException e) {
            // AES-128 is mandatory in every JDK; there is nothing sensible to fall back to.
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

    private static byte[] slice(byte[] a, int from, int len) {
        byte[] r = new byte[len];
        System.arraycopy(a, from, r, 0, len);
        return r;
    }

    private static byte[] requireLen(byte[] value, int len, String name) {
        if (value == null || value.length != len) {
            throw new IllegalArgumentException(name + " must be " + len + " octets");
        }
        return value;
    }
}
