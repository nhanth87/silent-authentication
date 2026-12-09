/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

/**
 * The pseudo-random function EAP-AKA derives its keys with: the generator of FIPS 186-2
 * Appendix 3.1 as revised by change notice 1 (Algorithm 1), used as a general-purpose
 * generator, i.e. without the "mod q" (RFC 4187 section 7 and Appendix A).
 *
 * <pre>
 *   t = 67452301 EFCDAB89 98BADCFE 10325476 C3D2E1F0
 *   for j = 0 .. m-1:
 *     for i = 0 .. 1:
 *       XVAL = XKEY                      (XSEED_j = 0, b = 160)
 *       w_i  = G(t, XVAL)
 *       XKEY = (1 + XKEY + w_i) mod 2^160
 *     x_j = w_0 | w_1
 * </pre>
 *
 * <p>G(t, c) is built from SHA-1 as FIPS 186-2 Appendix 3.3 describes: the chaining
 * variables start at t, the only message block is c followed by zero bits up to 512, and
 * the result is H0..H4 after that one block. That is <em>not</em> SHA-1(c): there is no
 * "1" bit and no length field. The JDK only offers the padded hash, so the compression
 * function is written out here from RFC 3174 sections 5 and 6.1.</p>
 *
 * <p>Independent of the product code on purpose: nothing here is shared with
 * {@code et.restlink.sas.entitlement.eap}.</p>
 */
final class RefFips186Prf {

    private static final int SEED_LEN = 20; // b = 160 bits, RFC 4187 section 7

    private RefFips186Prf() {
    }

    /**
     * Runs the generator from {@code xkey} and returns the first {@code length} octets of
     * x_0 | x_1 | ...
     *
     * @param xkey   the 160-bit seed-key (the Master Key on full authentication); not modified
     * @param length number of octets wanted, at least 1
     */
    static byte[] generate(byte[] xkey, int length) {
        if (xkey == null || xkey.length != SEED_LEN) {
            throw new IllegalArgumentException("XKEY must be 160 bits");
        }
        if (length <= 0) {
            throw new IllegalArgumentException("length must be positive");
        }
        byte[] key = xkey.clone();
        byte[] out = new byte[length];
        int produced = 0;
        while (produced < length) {
            byte[] w = g(key);                       // step 3.2 b (XVAL = XKEY)
            int n = Math.min(SEED_LEN, length - produced);
            System.arraycopy(w, 0, out, produced, n);
            produced += n;
            key = addOnePlus(key, w);                // step 3.2 c
        }
        return out;
    }

    /** G(t, XVAL) of FIPS 186-2 Appendix 3.3 for a 160-bit XVAL. */
    static byte[] g(byte[] xval) {
        byte[] block = new byte[64];                 // M1 = c || 0^(512-b)
        System.arraycopy(xval, 0, block, 0, SEED_LEN);
        int[] h = initialState();                    // H_j = t_j
        compress(h, block, 0);
        return toBytes(h);
    }

    /** t of the generator, which is also the SHA-1 initial value (RFC 3174 section 6.1). */
    static int[] initialState() {
        return new int[] {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    }

    /**
     * One SHA-1 block step, RFC 3174 section 6.1 (a) to (e), with the functions and
     * constants of section 5. Updates {@code h} in place.
     */
    static void compress(int[] h, byte[] block, int offset) {
        int[] w = new int[80];
        for (int t = 0; t < 16; t++) {               // (a) sixteen big-endian words
            int p = offset + 4 * t;
            w[t] = ((block[p] & 0xff) << 24) | ((block[p + 1] & 0xff) << 16)
                    | ((block[p + 2] & 0xff) << 8) | (block[p + 3] & 0xff);
        }
        for (int t = 16; t < 80; t++) {              // (b)
            w[t] = Integer.rotateLeft(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
        }
        int a = h[0];                                // (c)
        int b = h[1];
        int c = h[2];
        int d = h[3];
        int e = h[4];
        for (int t = 0; t < 80; t++) {               // (d)
            int f;
            int k;
            if (t < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999;
            } else if (t < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            } else if (t < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }
            int temp = Integer.rotateLeft(a, 5) + f + e + w[t] + k;
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = temp;
        }
        h[0] += a;                                   // (e)
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    /** H0 | H1 | H2 | H3 | H4 as 20 big-endian octets. */
    static byte[] toBytes(int[] h) {
        byte[] out = new byte[SEED_LEN];
        for (int i = 0; i < 5; i++) {
            out[4 * i] = (byte) (h[i] >>> 24);
            out[4 * i + 1] = (byte) (h[i] >>> 16);
            out[4 * i + 2] = (byte) (h[i] >>> 8);
            out[4 * i + 3] = (byte) h[i];
        }
        return out;
    }

    /** (1 + xkey + w) mod 2^160 on big-endian 20-octet integers. */
    private static byte[] addOnePlus(byte[] xkey, byte[] w) {
        byte[] sum = new byte[SEED_LEN];
        int carry = 1;
        for (int i = SEED_LEN - 1; i >= 0; i--) {
            int v = (xkey[i] & 0xff) + (w[i] & 0xff) + carry;
            sum[i] = (byte) v;
            carry = v >>> 8;
        }
        return sum;
    }
}
