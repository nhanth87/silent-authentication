/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import com.microjainslee.api.OutboundCommand;
import com.microjainslee.api.RaCommandPort;

import et.restlink.sas.coordinator.EntitlementCoordinator;
import et.restlink.sas.coordinator.EntitlementSessions;
import et.restlink.sas.entitlement.eap.EapAkaAttributes;
import et.restlink.sas.entitlement.eap.EapAkaKeys;
import et.restlink.sas.entitlement.eap.EapAkaMessage;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.events.Ts43RequestEvent;
import et.restlink.sas.model.Ts43Result;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.command.FetchVectorCommand;
import et.restlink.sas.ras.authvector.command.ResyncVectorCommand;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The AKA legs of {@link EntitlementSbb}: what it asks the vector source for, which
 * identity keys the exchange, and what it does with a synchronization failure. The
 * vector source is a recording stand-in for the auth-vector RA; the peer is written
 * here from the vectors it serves, so no signalling and no card is involved.
 */
class EntitlementSbbAkaTest {

    private static final HexFormat HEX = HexFormat.of();

    private static final String IMSI = "655010000000001";
    /** RFC 4187 §4.1.1.6: "0" | IMSI, with a realm. */
    private static final String NAI = "0655010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org";

    private static final byte[] RAND1 = HEX.parseHex("101112131415161718191a1b1c1d1e1f");
    private static final byte[] AUTN1 = HEX.parseHex("202122232425262728292a2b2c2d2e2f");
    private static final byte[] XRES1 = HEX.parseHex("a0a1a2a3a4a5a6a7");
    private static final byte[] CK1 = HEX.parseHex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    private static final byte[] IK1 = HEX.parseHex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
    private static final byte[] RAND2 = HEX.parseHex("303132333435363738393a3b3c3d3e3f");
    private static final byte[] AUTN2 = HEX.parseHex("404142434445464748494a4b4c4d4e4f");
    private static final byte[] XRES2 = HEX.parseHex("5051525354555657");
    private static final byte[] CK2 = HEX.parseHex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
    private static final byte[] IK2 = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    /** 14 octets (RFC 4187 §10.9). */
    private static final byte[] AUTS = HEX.parseHex("e0e1e2e3e4e5e6e7e8e9eaebeced");

    private final EntitlementCoordinator coordinator = new EntitlementCoordinator();
    private final EntitlementSessions sessions = new EntitlementSessions();
    private final EntitlementSbb sbb = new EntitlementSbb(coordinator, sessions, null, null);
    /** Every command the SBB sent to the auth-vector RA, in order. */
    private final List<OutboundCommand> vectorCommands = new ArrayList<>();

    private static AuthVector vector1(String scheme) {
        return new AuthVector(RAND1, AUTN1, XRES1, CK1, IK1, scheme);
    }

    private static AuthVector vector2() {
        return new AuthVector(RAND2, AUTN2, XRES2, CK2, IK2, AuthVector.EAP_AKA);
    }

    /** Binds an auth-vector RA that answers a fetch with {@code first} and a resync with {@code second}. */
    private void bindVectorSource(AuthVector first, AuthVector second) throws Exception {
        RaCommandPort port = command -> {
            vectorCommands.add(command);
            if (command instanceof FetchVectorCommand fetch) {
                fetch.reply().complete(first);
            } else if (command instanceof ResyncVectorCommand resync) {
                if (second == null) {
                    resync.reply().completeExceptionally(new IllegalStateException("no vector"));
                } else {
                    resync.reply().complete(second);
                }
            }
        };
        Field field = EntitlementSbb.class.getDeclaredField("authVectorRa");
        field.setAccessible(true);
        field.set(sbb, port);
    }

    private Ts43Result challenge(String reqId, String identity) throws Exception {
        CompletableFuture<Ts43Result> answer = coordinator.register(reqId, Ts43RequestEvent.Phase.CHALLENGE);
        sbb.onEvent(Ts43RequestEvent.challenge(reqId, identity, null), null);
        return answer.get(1, TimeUnit.SECONDS);
    }

    private Ts43Result respond(String reqId, String identity, byte[] eapResponse) throws Exception {
        // complete() removed the previous future of this hop, so this is a new one.
        CompletableFuture<Ts43Result> answer = coordinator.register(reqId, Ts43RequestEvent.Phase.RESPOND);
        sbb.onEvent(Ts43RequestEvent.respond(reqId, identity, null,
                Base64.getEncoder().encodeToString(eapResponse)), null);
        return answer.get(1, TimeUnit.SECONDS);
    }

    private static EapAkaMessage message(String b64) {
        return EapAkaMessage.parse(EapPacket.parse(Base64.getDecoder().decode(b64), 0));
    }

    private static byte[] kAut(byte[] ck, byte[] ik, String identity) {
        return EapAkaKeys.deriveSessionKeys(ck, ik, identity.getBytes(StandardCharsets.UTF_8)).kAut();
    }

    /** EAP-Response/AKA-Challenge: AT_RES and AT_MAC (RFC 4187 §9.4). */
    private static byte[] challengeResponse(int identifier, byte[] res, byte[] kAut) {
        return EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier, EapAkaMessage.SUBTYPE_CHALLENGE,
                        List.of(EapAkaAttributes.res(res), EapAkaAttributes.mac(new byte[16])))
                .withMac(kAut, new byte[0]).encode();
    }

    /** EAP-Response/AKA-Synchronization-Failure: AT_AUTS only (RFC 4187 §9.6). */
    private static byte[] synchronizationFailure(int identifier) {
        return EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier,
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))).encode();
    }

    // ---- typed vector failures -----------------------------------------------------------

    /** Binds an auth-vector RA that fails every fetch with {@code failure}. */
    private void bindFailingVectorSource(Throwable failure) throws Exception {
        RaCommandPort port = command -> {
            vectorCommands.add(command);
            if (command instanceof FetchVectorCommand fetch) {
                fetch.reply().completeExceptionally(failure);
            }
        };
        Field field = EntitlementSbb.class.getDeclaredField("authVectorRa");
        field.setAccessible(true);
        field.set(sbb, port);
    }

    private EntitlementWire.VectorFetch fetchThroughTheSbb() throws Exception {
        java.lang.reflect.Method fetch = EntitlementSbb.class.getDeclaredMethod(
                "fetch", String.class, String.class, byte[].class, byte[].class);
        fetch.setAccessible(true);
        return (EntitlementWire.VectorFetch) fetch.invoke(sbb, "r-typed", "001010000000001", null, null);
    }

    @Test
    void theVectorFailureIsTakenFromItsTypeNotFromItsText() throws Exception {
        // A dialog the HLR aborted: no answer was had, whatever the message says
        // (GSMA TS.43 v13.0 clause 2.8.1, Table 7: a temporary error is answered 503).
        bindFailingVectorSource(new et.restlink.sas.ras.authvector.AuthVectorException(
                et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, "TC-U-ABORT from the HLR"));
        assertTrue(fetchThroughTheSbb().unreachable(), "a typed UNREACHABLE is temporary");
    }

    @Test
    void aTypedRefusalStaysARefusalEvenIfItsTextReadsLikeATimeout() throws Exception {
        bindFailingVectorSource(new et.restlink.sas.ras.authvector.AuthVectorException(
                et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED, "VERIFY_TIMEOUT in the text only"));
        EntitlementWire.VectorFetch fetch = fetchThroughTheSbb();
        assertFalse(fetch.unreachable(), "a typed REFUSED is the operator's answer");
        assertNull(fetch.vector());
    }

    // ---- resynchronisation ---------------------------------------------------------------

    @Test
    void resyncAsksWithTheChallengeRandAndAutsAndTheSessionGoesOn() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), vector2());
        Ts43Result first = challenge("r-sync", IMSI);
        assertEquals(Ts43Result.Outcome.CHALLENGE, first.outcome(), first.message());
        EapAkaMessage challenge1 = message(first.challengeB64());

        Ts43Result second = respond("r-sync", IMSI, synchronizationFailure(challenge1.identifier()));

        assertEquals(Ts43Result.Outcome.CHALLENGE, second.outcome(), second.message());
        assertEquals(2, vectorCommands.size());
        ResyncVectorCommand resync = (ResyncVectorCommand) vectorCommands.get(1);
        assertArrayEquals(RAND1, resync.rand(), "the RAND of the refused challenge, 16 octets");
        assertArrayEquals(AUTS, resync.auts(), "AUTS as the peer sent it, 14 octets");
        assertEquals(IMSI, resync.imsi());

        // The new Challenge is a new request (RFC 3748 §4.1) built from the new vector.
        EapAkaMessage challenge2 = message(second.challengeB64());
        assertNotEquals(challenge1.identifier(), challenge2.identifier());
        assertArrayEquals(RAND2, EapAkaAttributes.randOf(challenge2.attribute(EapAkaAttributes.AT_RAND)));
        assertArrayEquals(AUTN2, EapAkaAttributes.autnOf(challenge2.attribute(EapAkaAttributes.AT_AUTN)));
        assertTrue(challenge2.verifyMac(kAut(CK2, IK2, IMSI), new byte[0]),
                "keyed by the new vector (RFC 4187 §3 Figure 4)");

        // The session survived the resync: the answer to the second Challenge is verified.
        // No binding RA is bound, so the hop ends at the number check — after EAP succeeded.
        Ts43Result third = respond("r-sync", IMSI,
                challengeResponse(challenge2.identifier(), XRES2, kAut(CK2, IK2, IMSI)));
        assertEquals(Ts43Result.Outcome.FAILURE, third.outcome());
        assertEquals("network did not confirm the claimed number", third.message());
        assertEquals(0, sessions.size(), "the session is consumed");
    }

    @Test
    void aSecondSynchronizationFailureIsRefusedWithoutAnotherVectorRequest() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), vector2());
        EapAkaMessage challenge1 = message(challenge("r-twice", IMSI).challengeB64());
        EapAkaMessage challenge2 = message(
                respond("r-twice", IMSI, synchronizationFailure(challenge1.identifier())).challengeB64());

        Ts43Result again = respond("r-twice", IMSI, synchronizationFailure(challenge2.identifier()));

        assertEquals(Ts43Result.Outcome.FAILURE, again.outcome());
        assertEquals(2, vectorCommands.size(), "one fetch, one resync — the AuC is not asked again");
        assertEquals(0, sessions.size());
    }

    @Test
    void aRefusedResyncEndsTheSession() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), null);
        EapAkaMessage challenge1 = message(challenge("r-none", IMSI).challengeB64());

        Ts43Result result = respond("r-none", IMSI, synchronizationFailure(challenge1.identifier()));

        assertEquals(Ts43Result.Outcome.FAILURE, result.outcome());
        assertEquals(0, sessions.size());
    }

    // ---- EAP-AKA' ------------------------------------------------------------------------

    @Test
    void anAkaPrimeVectorIsRefusedBeforeAnyChallengeIsBuilt() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA_PRIME), null);

        // Must complete: an exception out of onEvent would leave the caller waiting.
        Ts43Result result = challenge("r-prime", IMSI);

        assertEquals(Ts43Result.Outcome.FAILURE, result.outcome());
        assertEquals("network vector is not an EAP-AKA vector", result.message());
        assertEquals(0, sessions.size(), "no session, no Challenge");
    }

    @Test
    void anAkaPrimeVectorAfterResyncIsRefusedToo() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA),
                new AuthVector(RAND2, AUTN2, XRES2, CK2, IK2, AuthVector.EAP_AKA_PRIME));
        EapAkaMessage challenge1 = message(challenge("r-prime2", IMSI).challengeB64());

        Ts43Result result = respond("r-prime2", IMSI, synchronizationFailure(challenge1.identifier()));

        assertEquals(Ts43Result.Outcome.FAILURE, result.outcome());
        assertEquals(0, sessions.size());
    }

    // ---- the identity (RFC 4187 §7) ------------------------------------------------------

    @Test
    void thePermanentIdentityKeysTheExchangeAndItsImsiFetchesTheVector() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), null);

        Ts43Result result = challenge("r-nai", NAI);

        assertEquals(Ts43Result.Outcome.CHALLENGE, result.outcome(), result.message());
        assertEquals(IMSI, ((FetchVectorCommand) vectorCommands.get(0)).imsi(),
                "the operator is asked for the IMSI, not for the NAI");
        EapAkaMessage challenge = message(result.challengeB64());
        assertTrue(challenge.verifyMac(kAut(CK1, IK1, NAI), new byte[0]),
                "the identity in the master key is the string the peer sent");
        assertTrue(!challenge.verifyMac(kAut(CK1, IK1, IMSI), new byte[0]),
                "not the bare IMSI");

        // The peer answers under the same identity; EAP verifies, then the number check fails closed.
        Ts43Result answer = respond("r-nai", NAI,
                challengeResponse(challenge.identifier(), XRES1, kAut(CK1, IK1, NAI)));
        assertEquals("network did not confirm the claimed number", answer.message());
    }

    @Test
    void aBareImsiIsStillTheIdentityWhenThatIsWhatThePeerSent() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), null);

        Ts43Result result = challenge("r-bare", IMSI);

        assertEquals(IMSI, ((FetchVectorCommand) vectorCommands.get(0)).imsi());
        assertTrue(message(result.challengeB64()).verifyMac(kAut(CK1, IK1, IMSI), new byte[0]));
    }

    @Test
    void anIdentityThatIsNotAPermanentOneIsRefusedBeforeAnyVectorIsFetched() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), null);

        // A pseudonym-like username, an EAP-AKA' permanent identity ("6" | IMSI,
        // RFC 5448 §3), and a username with something else than digits.
        for (String identity : new String[] {
                "2abcdef@nai.epc.mnc001.mcc655.3gppnetwork.org",
                "6655010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org",
                "0655010000000001x@nai.epc.mnc001.mcc655.3gppnetwork.org",
                "0@nai.epc.mnc001.mcc655.3gppnetwork.org"}) {
            Ts43Result result = challenge("r-" + identity.hashCode(), identity);
            assertEquals(Ts43Result.Outcome.FAILURE, result.outcome(), identity);
        }
        assertTrue(vectorCommands.isEmpty(), "no vector is spent on an identity that cannot be used");
    }

    @Test
    void theAnswerMustComeFromTheSubscriberOfTheChallenge() throws Exception {
        bindVectorSource(vector1(AuthVector.EAP_AKA), null);
        EapAkaMessage challenge = message(challenge("r-swap", NAI).challengeB64());

        Ts43Result result = respond("r-swap", "0655010000000002@nai.epc.mnc001.mcc655.3gppnetwork.org",
                challengeResponse(challenge.identifier(), XRES1, kAut(CK1, IK1, NAI)));

        assertEquals(Ts43Result.Outcome.FAILURE, result.outcome());
        assertEquals("IMSI does not match the challenge", result.message());
    }
}
