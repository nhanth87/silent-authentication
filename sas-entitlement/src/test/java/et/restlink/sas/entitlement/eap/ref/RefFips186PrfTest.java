/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** {@link RefFips186Prf}: the published vector, and the hand-written SHA-1 kernel against the JDK. */
class RefFips186PrfTest {

    private static final HexFormat HEX = HexFormat.of();

    /**
     * XKEY of the worked example in FIPS 186-2 (with change notice 1), Appendix 5
     * "Example of the DSA".
     */
    private static final String XKEY = "bd029bbe7f51960bcf9edb2b61f06f0feb5a38b6";

    /**
     * First 20 octets: the value {@code x = G(t, XKEY)} printed in FIPS 186-2 Appendix 5
     * (it is below q, so the "mod q" of the DSA use changes nothing).
     */
    private static final String W0 = "2070b3223dba372fde1c0ffc7b2e3b498b260614";

    /**
     * The 40-octet x_0 = w_0 | w_1 for that XKEY, as published for the general-purpose
     * generator of change notice 1 and named as the acceptance vector in the task contract.
     */
    private static final String X0 =
            "2070b3223dba372fde1c0ffc7b2e3b498b2606143c6c18bacb0f6c55babb13788e20d737a3275116";

    @Test
    @DisplayName("FIPS 186-2 Appendix 5: G(t, XKEY) is the published x")
    void firstWordIsThePublishedX() {
        assertEquals(W0, HEX.formatHex(RefFips186Prf.generate(HEX.parseHex(XKEY), 20)));
    }

    @Test
    @DisplayName("published vector: XKEY bd029bbe... gives x_0 = 2070b322...a3275116")
    void publishedFortyOctetVector() {
        assertEquals(X0, HEX.formatHex(RefFips186Prf.generate(HEX.parseHex(XKEY), 40)));
    }

    @Test
    @DisplayName("longer outputs continue the same stream; the seed array is not modified")
    void streamIsPrefixConsistent() {
        byte[] xkey = HEX.parseHex(XKEY);
        byte[] long160 = RefFips186Prf.generate(xkey, 160); // RFC 4187 section 7: 16+16+64+64
        assertEquals(160, long160.length);
        assertEquals(X0, HEX.formatHex(Arrays.copyOf(long160, 40)));
        assertArrayEquals(Arrays.copyOf(long160, 33), RefFips186Prf.generate(xkey, 33));
        assertEquals(XKEY, HEX.formatHex(xkey));
    }

    @Test
    @DisplayName("XKEY + 1 + w carries across octets (mod 2^160)")
    void carryPropagates() {
        // All-ones seed: the "+ 1" alone already carries through every octet.
        byte[] ones = new byte[20];
        Arrays.fill(ones, (byte) 0xff);
        byte[] out = RefFips186Prf.generate(ones, 40);
        byte[] w0 = RefFips186Prf.g(ones);
        assertArrayEquals(w0, Arrays.copyOf(out, 20));
        // XKEY' = (1 + (2^160 - 1) + w0) mod 2^160 = w0
        assertArrayEquals(RefFips186Prf.g(w0), Arrays.copyOfRange(out, 20, 40));
    }

    @Test
    @DisplayName("seed must be 160 bits; length must be positive")
    void argumentsChecked() {
        assertThrows(IllegalArgumentException.class, () -> RefFips186Prf.generate(new byte[19], 20));
        assertThrows(IllegalArgumentException.class, () -> RefFips186Prf.generate(null, 20));
        assertThrows(IllegalArgumentException.class, () -> RefFips186Prf.generate(new byte[20], 0));
    }

    /**
     * The compression function is written by hand (the JDK only exposes padded SHA-1). To
     * check it independently of the PRF vector, build plain SHA-1 from it with the padding
     * of RFC 3174 section 4 and compare with the JDK digest.
     */
    @Test
    @DisplayName("hand-written SHA-1 compression + RFC 3174 padding equals the JDK SHA-1")
    void compressionAgreesWithJdkSha1() throws Exception {
        Random rnd = new Random(4187);
        MessageDigest jdk = MessageDigest.getInstance("SHA-1");
        for (int len : new int[] {0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 200, 1000}) {
            byte[] msg = new byte[len];
            rnd.nextBytes(msg);
            assertEquals(HEX.formatHex(jdk.digest(msg)), HEX.formatHex(sha1ViaCompression(msg)),
                    "length " + len);
        }
        assertEquals("a9993e364706816aba3e25717850c26c9cd0d89d", // RFC 3174 section 7.3, TEST1 "abc"
                HEX.formatHex(sha1ViaCompression("abc".getBytes(StandardCharsets.US_ASCII))));
    }

    private static byte[] sha1ViaCompression(byte[] msg) {
        ByteArrayOutputStream padded = new ByteArrayOutputStream();
        padded.writeBytes(msg);
        padded.write(0x80);
        while (padded.size() % 64 != 56) {
            padded.write(0);
        }
        long bits = (long) msg.length * 8;
        for (int shift = 56; shift >= 0; shift -= 8) {
            padded.write((int) (bits >>> shift));
        }
        byte[] all = padded.toByteArray();
        int[] h = RefFips186Prf.initialState();
        for (int off = 0; off < all.length; off += 64) {
            RefFips186Prf.compress(h, all, off);
        }
        return RefFips186Prf.toBytes(h);
    }
}
