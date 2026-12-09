/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap;

import static et.restlink.sas.entitlement.eap.EapAkaFixtures.AUTN;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.CK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.ID;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IDENTITY;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.IK;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.RAND;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.XRES;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.atMacZero;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.challengeResponse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.concat;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.hex;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.kAut;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.packet;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.parse;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.server;
import static et.restlink.sas.entitlement.eap.EapAkaFixtures.sign;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The full-authentication round of RFC 4187 §3 (Figure 1): EAP-Request/AKA-Challenge,
 * EAP-Response/AKA-Challenge, success. The peer side is the hand-built packets of
 * {@link EapAkaFixtures}, not the codec under test.
 */
class EapAkaChallengeResponseTest {

    @Test
    @DisplayName("E-01/E-02/E-04/E-10: an RFC-shaped Response (AT_RES with bit length, AT_MAC over the packet) verifies")
    void happyPath() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        EapAkaServer.Result result =
                server.acceptResponse(parse(challengeResponse(ID, XRES, kAut())), false);

        assertEquals(EapAkaServer.Result.SUCCESS, result,
                () -> "refused: " + server.failureReason().orElse("?"));
        assertEquals(EapAkaServer.State.VERIFIED, server.state());

        // RFC 4187 §7: the keys handed over are the partition of PRF(MK).
        EapAkaKeys.SessionKeys expected = EapAkaKeys.deriveSessionKeys(CK, IK, IDENTITY);
        EapAkaServer.DerivedKeys keys = server.takeSessionKeys();
        assertArrayEquals(expected.kAut(), keys.kAut());
        assertArrayEquals(expected.kEncr(), keys.kEncr());
        assertArrayEquals(expected.msk(), keys.msk());
        assertArrayEquals(expected.emsk(), keys.emsk());
        assertEquals(null, keys.kRe(), "plain EAP-AKA has no K_re");
        assertThrows(IllegalStateException.class, server::takeSessionKeys,
                "the keys are handed over once");
    }

    @Test
    @DisplayName("E-23: a 4-octet RES (32 bits, the floor of RFC 4187 §10.8) is a usable quintuplet")
    void fourOctetRes() {
        byte[] xres = hex("a0a1a2a3");
        EapAkaServer server = EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, xres, new byte[0]);
        assertEquals(EapAkaServer.State.CHALLENGE_SENT, server.state(),
                () -> "refused: " + server.failureReason().orElse("?"));
        server.buildChallenge(ID, false);

        // AT_RES: type 3, Length 2 (8 octets), RES length 32 bits, RES.
        byte[] unsigned = packet(2, ID, 1, concat(hex("03 02 0020"), xres), atMacZero());
        byte[] response = sign(unsigned, 8 + 8 + 4, kAut());

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§10.8: a 16-octet RES (128 bits, the ceiling) verifies")
    void sixteenOctetRes() {
        byte[] xres = hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
        EapAkaServer server = EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, xres, new byte[0]);
        server.buildChallenge(ID, false);

        // AT_RES: type 3, Length 5 (20 octets), RES length 128 bits, RES.
        byte[] unsigned = packet(2, ID, 1, concat(hex("03 05 0080"), xres), atMacZero());
        byte[] response = sign(unsigned, 8 + 20 + 4, kAut());

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§10.8: a 10-octet RES is padded to the attribute boundary and still verifies")
    void paddedRes() {
        byte[] xres = hex("a0a1a2a3a4a5a6a7a8a9");
        EapAkaServer server = EapAkaServer.begin(IDENTITY, CK, IK, RAND, AUTN, xres, new byte[0]);
        server.buildChallenge(ID, false);

        // AT_RES: type 3, Length 4 (16 octets), RES length 80 bits, RES, 2 pad octets.
        byte[] unsigned = packet(2, ID, 1, concat(hex("03 04 0050"), xres, hex("0000")), atMacZero());
        byte[] response = sign(unsigned, 8 + 16 + 4, kAut());

        assertEquals(EapAkaServer.Result.SUCCESS, server.acceptResponse(parse(response), false),
                () -> "refused: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("A wrong RES under a valid MAC fails closed and names AT_RES")
    void wrongRes() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] wrong = XRES.clone();
        wrong[7] ^= 0x01;

        assertEquals(EapAkaServer.Result.FAILURE,
                server.acceptResponse(parse(challengeResponse(ID, wrong, kAut())), false));
        assertEquals(EapAkaServer.State.FAILED, server.state());
        assertTrue(server.failureReason().orElse("").contains("AT_RES"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("E-04: a RES that is a prefix of XRES (shorter bit length) is not a match")
    void truncatedResIsNotAMatch() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);

        // AT_RES declares 32 bits and carries the first four octets of the 64-bit XRES.
        byte[] unsigned = packet(2, ID, 1,
                concat(hex("03 02 0020"), java.util.Arrays.copyOf(XRES, 4)), atMacZero());
        byte[] response = sign(unsigned, 8 + 8 + 4, kAut());

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertTrue(server.failureReason().orElse("").contains("AT_RES"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }

    @Test
    @DisplayName("§9.4: a Response without AT_RES fails closed")
    void missingRes() {
        EapAkaServer server = server();
        server.buildChallenge(ID, false);
        byte[] response = sign(packet(2, ID, 1, atMacZero()), 8 + 4, kAut());

        assertEquals(EapAkaServer.Result.FAILURE, server.acceptResponse(parse(response), false));
        assertTrue(server.failureReason().orElse("").contains("AT_RES"),
                () -> "reason was: " + server.failureReason().orElse("?"));
    }
}
