/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.eap.ref;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import et.restlink.sas.entitlement.eap.ref.ReferenceEapAkaServerStub.IdRequest;

/**
 * The reference EAP-AKA peer (RFC 4187) driven only through {@code byte[] respond(byte[])},
 * against the reference server stub of the same package. Neither side touches the product
 * codec in {@code et.restlink.sas.entitlement.eap}.
 */
class ReferenceEapAkaPeerTest {

    private static final HexFormat HEX = HexFormat.of();

    /** Lab subscriber: K and OPc of TS 35.208 V18.0.0 clause 4.3.1 (test set 1). */
    private static final byte[] K = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][1]);
    private static final byte[] OPC = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][6]);
    private static final byte[] RAND1 = HEX.parseHex(MilenageTest.TS_35_208_SETS[0][2]);
    private static final byte[] RAND2 = HEX.parseHex(MilenageTest.TS_35_208_SETS[2][2]);
    private static final byte[] AMF = {(byte) 0x80, 0x00};

    /** RFC 4187 4.1.1.6: "0" | IMSI, here with a realm. */
    private static final String IDENTITY = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";

    private static byte[] hex(String s) {
        return HEX.parseHex(s.replace(" ", ""));
    }

    private static ReferenceEapAkaPeer peer(long sqn) {
        return new ReferenceEapAkaPeer(K, OPC, sqn, IDENTITY);
    }

    private static ReferenceEapAkaServerStub server(long sqnHe, IdRequest idRequest) {
        List<byte[]> rands = new ArrayList<>(List.of(RAND1, RAND2));
        return new ReferenceEapAkaServerStub(new AkaAuthCentre(K, OPC, sqnHe, AMF), idRequest, IDENTITY,
                () -> rands.remove(0));
    }

    /** Runs the conversation to its end and returns every packet, requests and responses alternating. */
    private static List<byte[]> run(ReferenceEapAkaServerStub server, ReferenceEapAkaPeer peer) {
        List<byte[]> trace = new ArrayList<>();
        byte[] request = server.start();
        for (int i = 0; i < 12 && request != null; i++) {
            trace.add(request);
            byte[] response = peer.respond(request);
            if (response == null) {
                return trace;
            }
            trace.add(response);
            request = server.handle(response);
        }
        return trace;
    }

    private static int subtype(byte[] wire) {
        return wire[5] & 0xff;
    }

    // ---- the happy path ----------------------------------------------------------------------

    @Test
    @DisplayName("full authentication: AKA-Identity, AKA-Challenge, EAP-Success, same MSK on both sides")
    void fullAuthentication() throws Exception {
        ReferenceEapAkaServerStub server = server(0, IdRequest.PERMANENT);
        ReferenceEapAkaPeer peer = peer(0);
        List<byte[]> trace = run(server, peer);

        assertEquals(5, trace.size(), "Identity req/resp, Challenge req/resp, Success");
        assertEquals(RefEapPacket.SUBTYPE_IDENTITY, subtype(trace.get(0)));
        assertEquals(RefEapPacket.SUBTYPE_IDENTITY, subtype(trace.get(1)));
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(trace.get(2)));
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(trace.get(3)));
        assertEquals("03", HEX.formatHex(trace.get(4), 0, 1));

        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());
        assertEquals(ReferenceEapAkaServerStub.Outcome.SUCCESS, server.outcome());
        assertEquals(IDENTITY, server.identity());
        assertEquals(64, peer.msk().length);
        assertArrayEquals(server.msk(), peer.msk());
        assertArrayEquals(server.emsk(), peer.emsk());

        // The identity response is exactly header + AT_IDENTITY (RFC 4187 9.2, 10.5).
        RefEapPacket idResp = RefEapPacket.parse(trace.get(1));
        assertEquals(RefEapPacket.CODE_RESPONSE, idResp.code());
        assertEquals(trace.get(0)[1], trace.get(1)[1], "Identifier echoes the request");
        assertEquals(1, idResp.attributes().size());
        assertEquals(IDENTITY, new String(RefEapPacket.identityOf(idResp.attributes().get(0)),
                StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("challenge response: AT_RES = f2 (64 bits) and AT_MAC under K_aut from MK = SHA1(Identity|IK|CK)")
    void challengeResponseIsDerivedAsTheRfcSays() throws Exception {
        ReferenceEapAkaServerStub server = server(0, IdRequest.PERMANENT);
        List<byte[]> trace = run(server, peer(0));
        byte[] response = trace.get(3);

        // Recompute everything here from Milenage and the validated PRF, not from the peer.
        Milenage m = new Milenage(K, OPC);
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(IDENTITY.getBytes(StandardCharsets.UTF_8));
        sha1.update(m.f4(RAND1)); // IK
        sha1.update(m.f3(RAND1)); // CK
        byte[] stream = RefFips186Prf.generate(sha1.digest(), 160);
        byte[] kAut = Arrays.copyOfRange(stream, 16, 32);   // after K_encr (RFC 4187 section 7)
        byte[] msk = Arrays.copyOfRange(stream, 32, 96);

        RefEapPacket parsed = RefEapPacket.parse(response);
        assertEquals(2, parsed.attributes().size());
        assertEquals(RefEapPacket.AT_RES, parsed.attributes().get(0).type());
        assertEquals(RefEapPacket.AT_MAC, parsed.attributes().get(1).type());
        assertEquals("0303" + "0040" + HEX.formatHex(m.f2(RAND1)), HEX.formatHex(response, 8, 20));
        assertTrue(RefEapPacket.macValid(kAut, response));
        assertTrue(RefEapPacket.macValid(kAut, trace.get(2)), "the server's challenge uses the same K_aut");
        assertArrayEquals(msk, server.msk());
    }

    @Test
    @DisplayName("no AKA-Identity round: the identity of EAP-Response/Identity keys the MK")
    void identityFromEapIdentityResponse() {
        ReferenceEapAkaPeer peer = peer(0);
        byte[] idResponse = peer.respond(hex("01 01 0005 01"));
        assertEquals("0201" + String.format("%04x", 5 + IDENTITY.length()) + "01"
                + HEX.formatHex(IDENTITY.getBytes(StandardCharsets.UTF_8)), HEX.formatHex(idResponse));

        ReferenceEapAkaServerStub server = server(0, IdRequest.NONE);
        byte[] challenge = server.start();
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(challenge));
        byte[] success = server.handle(peer.respond(challenge));
        assertEquals("03", HEX.formatHex(success, 0, 1));
        assertNull(peer.respond(success));
        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());
        assertArrayEquals(server.msk(), peer.msk());
    }

    @Test
    @DisplayName("AT_CHECKCODE over the AKA-Identity round is verified and echoed")
    void checkcode() throws Exception {
        ReferenceEapAkaServerStub server = server(0, IdRequest.ANY);
        server.includeCheckcode(true);
        ReferenceEapAkaPeer peer = peer(0);
        List<byte[]> trace = run(server, peer);
        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());

        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(trace.get(0));
        sha1.update(trace.get(1));
        String expected = "8606" + "0000" + HEX.formatHex(sha1.digest());
        assertTrue(HEX.formatHex(trace.get(2)).contains(expected), "request carries SHA1 of the identity round");
        assertTrue(HEX.formatHex(trace.get(3)).contains(expected), "response echoes it");
    }

    @Test
    @DisplayName("a wrong AT_CHECKCODE is a client error")
    void wrongCheckcode() throws Exception {
        ReferenceEapAkaServerStub server = server(0, IdRequest.ANY);
        server.includeCheckcode(true);
        ReferenceEapAkaPeer peer = peer(0);
        byte[] idRequest = server.start();
        byte[] idResponse = peer.respond(idRequest);
        // The server "saw" a different identity response than the peer sent (tampering in transit):
        // same Identifier and well-formed, but another identity string.
        RefEapPacket forged = RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, idResponse[1] & 0xff,
                RefEapPacket.SUBTYPE_IDENTITY,
                List.of(RefEapPacket.identity(IDENTITY.getBytes(StandardCharsets.UTF_8))));
        byte[] forgedWire = forged.encode();
        forgedWire[forgedWire.length - 1] = 0x01; // a padding octet differs: "as-is" hashing must notice
        byte[] challenge = server.handle(forgedWire);
        assertClientError(peer.respond(challenge));
    }

    // ---- AUTN failures -------------------------------------------------------------------------

    @Test
    @DisplayName("synchronisation failure: AT_AUTS only, then a new challenge after the AuC resynchronised")
    void synchronisationFailureThenSuccess() throws Exception {
        long cardSqn = (700L << 5) | 3;
        ReferenceEapAkaServerStub server = server(0, IdRequest.FULLAUTH);
        ReferenceEapAkaPeer peer = peer(cardSqn);
        List<byte[]> trace = run(server, peer);

        assertEquals(7, trace.size());
        byte[] syncFailure = trace.get(3);
        assertEquals(RefEapPacket.SUBTYPE_SYNC_FAILURE, subtype(syncFailure));
        RefEapPacket parsed = RefEapPacket.parse(syncFailure);
        assertEquals(1, parsed.attributes().size(), "RFC 4187 9.6: AT_AUTS and no AT_MAC");
        byte[] auts = RefEapPacket.autsOf(parsed.attributes().get(0));
        // AUTS as TS 33.102 6.3.3 defines it, recomputed from Milenage for the refused RAND
        Milenage m = new Milenage(K, OPC);
        byte[] sqnMs = HEX.parseHex(String.format("%012x", cardSqn));
        byte[] akStar = m.f5star(RAND1);
        for (int i = 0; i < 6; i++) {
            assertEquals((byte) (sqnMs[i] ^ akStar[i]), auts[i], "Conc(SQNms) octet " + i);
        }
        assertEquals(HEX.formatHex(m.f1star(RAND1, sqnMs, new byte[2])), HEX.formatHex(auts, 6, 14));

        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(trace.get(4)));
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(trace.get(5)));
        assertEquals(1, server.resyncs());
        assertEquals(ReferenceEapAkaPeer.Outcome.SUCCESS, peer.outcome());
        assertArrayEquals(server.msk(), peer.msk());
    }

    @Test
    @DisplayName("an AUTN the card cannot verify: AKA-Authentication-Reject without attributes, then EAP-Failure")
    void authenticationReject() {
        byte[] otherK = K.clone();
        otherK[15] ^= 0x01;
        ReferenceEapAkaServerStub rogue = new ReferenceEapAkaServerStub(
                new AkaAuthCentre(otherK, OPC, 0, AMF), IdRequest.PERMANENT, IDENTITY, () -> RAND1);
        ReferenceEapAkaPeer peer = peer(0);
        List<byte[]> trace = run(rogue, peer);

        byte[] reject = trace.get(3);
        assertEquals("02" + HEX.formatHex(trace.get(2), 1, 2) + "0008" + "17" + "02" + "0000", HEX.formatHex(reject));
        assertEquals("04", HEX.formatHex(trace.get(4), 0, 1));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
        assertNull(peer.msk());
    }

    // ---- error handling of RFC 4187 6.3.1 ---------------------------------------------------------

    private static void assertClientError(byte[] response) {
        assertNotNull(response);
        // Code 2 | Id | Length 12 | Type 23 | Subtype 14 | Reserved | AT_CLIENT_ERROR_CODE(22) Len 1 code 0
        assertEquals("000c" + "17" + "0e" + "0000" + "1601" + "0000", HEX.formatHex(response, 2, 12));
        assertEquals(0x02, response[0]);
    }

    /** A challenge the test builds itself, MACed with the keys the peer will derive. */
    private static byte[] handBuiltChallenge(int identifier, long sqnHe, List<RefEapPacket.Attribute> extra,
            boolean breakMac) {
        AkaAuthCentre.Vector v = new AkaAuthCentre(K, OPC, sqnHe, AMF).next(RAND1);
        RefAkaKeys keys = RefAkaKeys.derive(IDENTITY.getBytes(StandardCharsets.UTF_8), v.ik(), v.ck());
        List<RefEapPacket.Attribute> attributes = new ArrayList<>();
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, v.rand()));
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_AUTN, v.autn()));
        attributes.addAll(extra);
        attributes.add(RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16]));
        byte[] wire = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, identifier, RefEapPacket.SUBTYPE_CHALLENGE,
                attributes).encodeWithMac(keys.kAut());
        if (breakMac) {
            wire[wire.length - 1] ^= 0x01;
        }
        return wire;
    }

    @Test
    @DisplayName("invalid AT_MAC on the challenge: client error, no RES on the wire")
    void invalidMacOnChallenge() {
        byte[] response = peer(0).respond(handBuiltChallenge(7, 0, List.of(), true));
        assertClientError(response);
        byte[] res = new Milenage(K, OPC).f2(RAND1);
        assertFalse(HEX.formatHex(response).contains(HEX.formatHex(res)));
    }

    @Test
    @DisplayName("a correct hand-built challenge is answered (control for the negative cases)")
    void handBuiltChallengeIsAccepted() {
        byte[] response = peer(0).respond(handBuiltChallenge(7, 0, List.of(), false));
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response));
    }

    @Test
    @DisplayName("unknown non-skippable attribute: client error; unknown skippable attribute: ignored")
    void unknownAttributes() {
        RefEapPacket.Attribute nonSkippable = new RefEapPacket.Attribute(99, new byte[2], -1);
        assertClientError(peer(0).respond(handBuiltChallenge(7, 0, List.of(nonSkippable), false)));

        RefEapPacket.Attribute skippable = new RefEapPacket.Attribute(200, new byte[6], -1);
        byte[] response = peer(0).respond(handBuiltChallenge(7, 0, List.of(skippable), false));
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(response));
    }

    @Test
    @DisplayName("duplicate, missing or misplaced attributes in the challenge: client error")
    void badChallengeAttributeSets() {
        RefEapPacket.Attribute secondRand = RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, RAND2);
        assertClientError(peer(0).respond(handBuiltChallenge(7, 0, List.of(secondRand), false)));

        RefEapPacket.Attribute res = RefEapPacket.res(new byte[8]); // AT_RES belongs in the response only
        assertClientError(peer(0).respond(handBuiltChallenge(7, 0, List.of(res), false)));

        // AT_IV without AT_ENCR_DATA (RFC 4187 10.1: both or neither)
        RefEapPacket.Attribute iv = new RefEapPacket.Attribute(RefEapPacket.AT_IV, new byte[18], -1);
        assertClientError(peer(0).respond(handBuiltChallenge(7, 0, List.of(iv), false)));

        // no AT_MAC / no AT_AUTN at all
        byte[] noMac = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 7, RefEapPacket.SUBTYPE_CHALLENGE, List.of(
                RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, RAND1),
                RefEapPacket.reservedPlus16(RefEapPacket.AT_AUTN, new byte[16]))).encode();
        assertClientError(peer(0).respond(noMac));
        byte[] noAutn = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 7, RefEapPacket.SUBTYPE_CHALLENGE, List.of(
                RefEapPacket.reservedPlus16(RefEapPacket.AT_RAND, RAND1),
                RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16]))).encode();
        assertClientError(peer(0).respond(noAutn));
    }

    @Test
    @DisplayName("malformed EAP-AKA request: client error; garbage that is not EAP: no answer at all")
    void malformedRequests() {
        assertClientError(peer(0).respond(hex("01 2a 000c 17 01 0000 01 00 0000")));
        assertNull(peer(0).respond(hex("01 2a 00")));
        assertNull(peer(0).respond(hex("01 2a 0040 17 01 0000")));
        assertNull(peer(0).respond(null));
        assertNull(peer(0).respond(hex("02 2a 0008 17 01 0000")), "a peer never answers a Response");
    }

    @Test
    @DisplayName("unexpected subtypes (re-authentication without state, unknown): client error")
    void unexpectedSubtypes() {
        assertClientError(peer(0).respond(hex("01 03 0008 17 0d 0000")));
        assertClientError(peer(0).respond(hex("01 03 0008 17 63 0000")));
    }

    @Test
    @DisplayName("a retransmitted request gets the original response and does not run the card again")
    void retransmission() {
        ReferenceEapAkaPeer peer = peer(0);
        byte[] challenge = handBuiltChallenge(7, 0, List.of(), false);
        byte[] first = peer.respond(challenge);
        byte[] again = peer.respond(challenge.clone());
        assertArrayEquals(first, again);
        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(again), "not a synchronisation failure");
    }

    @Test
    @DisplayName("EAP-Success before the challenge round is discarded; after a second challenge: client error")
    void successOnlyAfterTheChallenge() {
        ReferenceEapAkaPeer peer = peer(0);
        assertNull(peer.respond(hex("03 01 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.PENDING, peer.outcome());
        assertNull(peer.msk());

        assertEquals(RefEapPacket.SUBTYPE_CHALLENGE, subtype(peer.respond(handBuiltChallenge(7, 0, List.of(), false))));
        // a different, later challenge once the round is complete is unexpected
        assertClientError(peer.respond(handBuiltChallenge(8, 64, List.of(), false)));
        assertNull(peer.respond(hex("03 08 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.PENDING, peer.outcome(), "no Success after a client error");
    }

    @Test
    @DisplayName("EAP-Failure out of the blue is discarded (RFC 4187 6.3.3)")
    void unexpectedFailureDiscarded() {
        ReferenceEapAkaPeer peer = peer(0);
        assertNull(peer.respond(hex("04 01 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.PENDING, peer.outcome());
    }

    // ---- identity round rules (RFC 4187 4.1.5, 9.1) -----------------------------------------------

    private static byte[] identityRequest(int identifier, int... idRequestAttributes) {
        List<RefEapPacket.Attribute> attributes = new ArrayList<>();
        for (int type : idRequestAttributes) {
            attributes.add(RefEapPacket.reservedOnly(type));
        }
        return RefEapPacket.aka(RefEapPacket.CODE_REQUEST, identifier, RefEapPacket.SUBTYPE_IDENTITY, attributes)
                .encode();
    }

    @Test
    @DisplayName("identity rounds: ANY then FULLAUTH then PERMANENT is legal, a fourth round is not")
    void identityRoundSequence() {
        ReferenceEapAkaPeer peer = peer(0);
        assertEquals(RefEapPacket.SUBTYPE_IDENTITY, subtype(peer.respond(identityRequest(1, RefEapPacket.AT_ANY_ID_REQ))));
        assertEquals(RefEapPacket.SUBTYPE_IDENTITY,
                subtype(peer.respond(identityRequest(2, RefEapPacket.AT_FULLAUTH_ID_REQ))));
        assertEquals(RefEapPacket.SUBTYPE_IDENTITY,
                subtype(peer.respond(identityRequest(3, RefEapPacket.AT_PERMANENT_ID_REQ))));
        assertClientError(peer.respond(identityRequest(4, RefEapPacket.AT_PERMANENT_ID_REQ)));
    }

    @Test
    @DisplayName("identity rounds: out-of-order or ambiguous requests are client errors")
    void identityRoundViolations() {
        ReferenceEapAkaPeer anyTwice = peer(0);
        anyTwice.respond(identityRequest(1, RefEapPacket.AT_ANY_ID_REQ));
        assertClientError(anyTwice.respond(identityRequest(2, RefEapPacket.AT_ANY_ID_REQ)));

        ReferenceEapAkaPeer fullAfterPermanent = peer(0);
        fullAfterPermanent.respond(identityRequest(1, RefEapPacket.AT_PERMANENT_ID_REQ));
        assertClientError(fullAfterPermanent.respond(identityRequest(2, RefEapPacket.AT_FULLAUTH_ID_REQ)));

        assertClientError(peer(0).respond(
                identityRequest(1, RefEapPacket.AT_ANY_ID_REQ, RefEapPacket.AT_PERMANENT_ID_REQ)));
        assertClientError(peer(0).respond(identityRequest(1)));
        // AT_MAC must not appear in an identity request (RFC 4187 9.1)
        byte[] withMac = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 1, RefEapPacket.SUBTYPE_IDENTITY, List.of(
                RefEapPacket.reservedOnly(RefEapPacket.AT_ANY_ID_REQ),
                RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16]))).encode();
        assertClientError(peer(0).respond(withMac));
    }

    // ---- base EAP ------------------------------------------------------------------------------------

    @Test
    @DisplayName("another EAP method is refused with a legacy Nak proposing EAP-AKA (RFC 3748 5.3.1)")
    void nak() {
        // MD5-Challenge (type 4) request
        assertEquals("02090006" + "03" + "17", HEX.formatHex(peer(0).respond(hex("01 09 0006 04 00"))));
    }

    // ---- notifications (RFC 4187 6.1, 9.10, 9.11) ---------------------------------------------------------

    @Test
    @DisplayName("failure notification before authentication (P=1): acknowledged without AT_MAC, then EAP-Failure")
    void notificationBeforeAuthentication() {
        ReferenceEapAkaPeer peer = peer(0);
        byte[] notification = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 4, RefEapPacket.SUBTYPE_NOTIFICATION,
                List.of(RefEapPacket.code16(RefEapPacket.AT_NOTIFICATION, 16384))).encode();
        assertEquals("02040008" + "17" + "0c" + "0000", HEX.formatHex(peer.respond(notification)));
        assertNull(peer.respond(hex("04 04 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
    }

    @Test
    @DisplayName("failure notification after authentication (P=0) needs a valid AT_MAC and blocks EAP-Success")
    void notificationAfterAuthentication() throws Exception {
        ReferenceEapAkaServerStub server = server(0, IdRequest.NONE);
        ReferenceEapAkaPeer peer = peer(0);
        server.handle(peer.respond(server.start()));
        byte[] kAut = server.kAut();

        RefEapPacket unsigned = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 0x31, RefEapPacket.SUBTYPE_NOTIFICATION,
                List.of(RefEapPacket.code16(RefEapPacket.AT_NOTIFICATION, 0)));
        assertClientError(peer(0).respond(unsigned.encode())); // P=0 before any challenge round

        RefEapPacket signed = RefEapPacket.aka(RefEapPacket.CODE_REQUEST, 0x31, RefEapPacket.SUBTYPE_NOTIFICATION,
                List.of(RefEapPacket.code16(RefEapPacket.AT_NOTIFICATION, 0),
                        RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16])));
        byte[] ack = peer.respond(signed.encodeWithMac(kAut));
        assertEquals(RefEapPacket.SUBTYPE_NOTIFICATION, subtype(ack));
        assertTrue(RefEapPacket.macValid(kAut, ack), "RFC 4187 9.11: the acknowledgement carries AT_MAC");

        assertNull(peer.respond(hex("03 32 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.PENDING, peer.outcome(), "Success no longer accepted");
        assertNull(peer.respond(hex("04 32 0004")));
        assertEquals(ReferenceEapAkaPeer.Outcome.FAILURE, peer.outcome());
    }

    // ---- the stub server fails closed too ------------------------------------------------------------------

    @Test
    @DisplayName("server stub: a wrong RES or a wrong AT_MAC ends in a failure notification and EAP-Failure")
    void serverRejectsWrongResponse() throws Exception {
        for (boolean breakRes : new boolean[] {true, false}) {
            ReferenceEapAkaServerStub server = server(0, IdRequest.NONE);
            byte[] response = peer(0).respond(server.start());
            if (breakRes) {
                // re-sign a response with a wrong RES using the right key: only RES is at fault
                RefEapPacket parsed = RefEapPacket.parse(response);
                byte[] res = RefEapPacket.resOf(parsed.attributes().get(0));
                res[0] ^= 1;
                response = RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, parsed.identifier(),
                        RefEapPacket.SUBTYPE_CHALLENGE, List.of(RefEapPacket.res(res),
                                RefEapPacket.reservedPlus16(RefEapPacket.AT_MAC, new byte[16])))
                        .encodeWithMac(server.kAut());
            } else {
                response[response.length - 1] ^= 1;
            }
            byte[] notification = server.handle(response);
            assertEquals(RefEapPacket.SUBTYPE_NOTIFICATION, subtype(notification), "breakRes=" + breakRes);
            assertEquals("0c01" + "4000", HEX.formatHex(notification, 8, 12));
            byte[] failure = server.handle(RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, notification[1] & 0xff,
                    RefEapPacket.SUBTYPE_NOTIFICATION, List.of()).encode());
            assertEquals("04", HEX.formatHex(failure, 0, 1));
            assertEquals(ReferenceEapAkaServerStub.Outcome.FAILURE, server.outcome());
            assertNull(server.msk());
        }
    }

    @Test
    @DisplayName("server stub: a forged AUTS does not resynchronise and does not loop")
    void serverRejectsForgedAuts() {
        ReferenceEapAkaServerStub server = server(0, IdRequest.NONE);
        byte[] challenge = server.start();
        byte[] forged = RefEapPacket.aka(RefEapPacket.CODE_RESPONSE, challenge[1] & 0xff,
                RefEapPacket.SUBTYPE_SYNC_FAILURE, List.of(RefEapPacket.auts(hex("ffffffffffff 0102030405060708"))))
                .encode();
        byte[] answer = server.handle(forged);
        assertEquals(RefEapPacket.SUBTYPE_NOTIFICATION, subtype(answer));
        assertEquals(0, server.resyncs());
    }
}
