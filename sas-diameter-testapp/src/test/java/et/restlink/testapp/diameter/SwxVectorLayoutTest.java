/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.testapp.diameter;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import et.restlink.testapp.HssSimulator;
import et.restlink.testapp.SubscriberState;

/**
 * Octet layout of the SWx authentication data the simulator puts on, and takes off, the
 * wire (3GPP TS 29.273 clause 8.1.2.1.1, tables /3 and /5). The Diameter exchange itself
 * is not driven here; these are the two pure conversions {@link SwxHandler} uses.
 */
class SwxVectorLayoutTest {

    private static final HexFormat HEX = HexFormat.of();
    /** RAND of 3GPP TS 35.208 V18.0.0 clause 4.3.1 (test set 1). */
    private static final byte[] RAND = HEX.parseHex("23553cbe9637a89d218ae64dae47bf35");

    @Test
    @DisplayName("table 8.1.2.1.1/5: SIP-Authenticate is RAND followed by AUTN, 32 octets")
    void challengeIsRandThenAutn() {
        SubscriberState state = new SubscriberState(HssSimulator.DEMO_IMSI, HssSimulator.DEMO_MSISDN);
        byte[][] q = state.mintQuintuplets(List.of(RAND)).get(0);
        byte[] challenge = SwxHandler.challenge(q);
        assertEquals(32, challenge.length);
        assertEquals(HEX.formatHex(RAND), HEX.formatHex(challenge, 0, 16));
        assertEquals(HEX.formatHex(q[4]), HEX.formatHex(challenge, 16, 32));
        // XRES (SIP-Authorization), CK and IK for this RAND under the lab K/OPc are the
        // published f2, f3, f4 outputs of TS 35.208 clause 4.3.1.
        assertEquals("a54211d5e3ba50bf", HEX.formatHex(q[1]));
        assertEquals("b40ba9a3c58b2a05bbf0d987b21bf8cb", HEX.formatHex(q[2]));
        assertEquals("f769bcd751044604127672711c6d3441", HEX.formatHex(q[3]));
    }

    @Test
    @DisplayName("table 8.1.2.1.1/3: SIP-Authorization of a resync request is RAND (16) followed by AUTS (14)")
    void resyncValueIsRandThenAuts() {
        byte[] auts = HEX.parseHex("0102030405060708090a0b0c0d0e");
        byte[] value = HEX.parseHex(HEX.formatHex(RAND) + HEX.formatHex(auts));
        byte[][] parts = SwxHandler.resyncParts(value);
        assertArrayEquals(RAND, parts[0]);
        assertArrayEquals(auts, parts[1]);
    }

    @Test
    @DisplayName("any other length is refused: AUTS alone, a truncated or an over-long value, nothing")
    void resyncValueOfAnotherLengthIsRefused() {
        assertNull(SwxHandler.resyncParts(new byte[14]), "AUTS without the RAND it answers");
        assertNull(SwxHandler.resyncParts(new byte[29]));
        assertNull(SwxHandler.resyncParts(new byte[31]));
        assertNull(SwxHandler.resyncParts(new byte[0]));
        assertNull(SwxHandler.resyncParts(null));
    }
}
