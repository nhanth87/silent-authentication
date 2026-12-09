/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.microjainslee.api.OutboundCommand;
import com.microjainslee.api.RaCommandPort;
import com.nimbusds.jose.jwk.KeyUse;

import et.restlink.sas.coordinator.EntitlementCoordinator;
import et.restlink.sas.coordinator.EntitlementSessions;
import et.restlink.sas.entitlement.EcsTokenKeys;
import et.restlink.sas.entitlement.EntitlementConfig;
import et.restlink.sas.entitlement.EntitlementTokenService;
import et.restlink.sas.entitlement.InMemoryOperatorTokenLedger;
import et.restlink.sas.entitlement.OperatorTokenRedemption;
import et.restlink.sas.entitlement.eap.EapAkaAttributes;
import et.restlink.sas.entitlement.eap.EapAkaKeys;
import et.restlink.sas.entitlement.eap.EapAkaMessage;
import et.restlink.sas.entitlement.eap.EapPacket;
import et.restlink.sas.entitlement.ts43.AuthTokens;
import et.restlink.sas.entitlement.ts43.EapIdentity;
import et.restlink.sas.entitlement.ts43.ServerCallers;
import et.restlink.sas.entitlement.ts43.Ts43Answer;
import et.restlink.sas.entitlement.ts43.Ts43Exchange;
import et.restlink.sas.entitlement.ts43.Ts43RateLimiter;
import et.restlink.sas.entitlement.ts43.Ts43Request;
import et.restlink.sas.entitlement.ts43.Ts43Settings;
import et.restlink.sas.ras.authvector.AuthVector;
import et.restlink.sas.ras.authvector.command.FetchVectorCommand;
import et.restlink.sas.ras.authvector.command.ResyncVectorCommand;
import et.restlink.sas.ras.binding.SubscriberBinding;
import et.restlink.sas.ras.binding.command.LookupBindingCommand;
import et.restlink.sas.token.Es256Keys;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link EntitlementSbb} on the GSMA TS.43 v13.0 wire: the requests Android Telephony and
 * an application server send (Google carrier onboarding guide v2.0, Annex A) go in as
 * {@link Ts43Exchange} events and the {@link Ts43Answer} is what the HTTP layer writes.
 * The vector source and the number source are recording stand-ins for the two RAs; the
 * peer is written here from the vectors they serve, so no signalling is involved.
 */
class EntitlementWireTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper JSON = new ObjectMapper();

    private static final String IMSI = "636010000000001";
    private static final String NAI = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";
    private static final String MSISDN = "+251911111111";
    private static final String TERMINAL = "356938035643809";
    private static final String FIREBASE = "191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19";
    private static final String API_KEY = "lab-server-key";
    private static final String ECS = "https://ecs.lab.restlink.et";

    private static final byte[] RAND1 = HEX.parseHex("101112131415161718191a1b1c1d1e1f");
    private static final byte[] AUTN1 = HEX.parseHex("2021222324258000a8a9aaabacadaeaf");
    private static final byte[] XRES1 = HEX.parseHex("a0a1a2a3a4a5a6a7");
    private static final byte[] CK1 = HEX.parseHex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    private static final byte[] IK1 = HEX.parseHex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
    private static final byte[] RAND2 = HEX.parseHex("303132333435363738393a3b3c3d3e3f");
    private static final byte[] AUTN2 = HEX.parseHex("4041424344458000c8c9cacbcccdcecf");
    private static final byte[] XRES2 = HEX.parseHex("5051525354555657");
    private static final byte[] CK2 = HEX.parseHex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf");
    private static final byte[] IK2 = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    /** 14 octets (RFC 4187 §10.9). */
    private static final byte[] AUTS = HEX.parseHex("e0e1e2e3e4e5e6e7e8e9eaebeced");

    private final AtomicLong nowMs = new AtomicLong(Instant.parse("2026-12-09T10:00:00Z").toEpochMilli());
    private final Clock clock = new Clock() {
        @Override
        public java.time.ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(nowMs.get());
        }
    };

    private final EntitlementCoordinator coordinator = new EntitlementCoordinator();
    private final EntitlementSessions sessions = new EntitlementSessions();
    private final List<OutboundCommand> vectorCommands = new ArrayList<>();
    private final List<OutboundCommand> bindingCommands = new ArrayList<>();
    private final AuthTokens authTokens = new AuthTokens(3600, clock);

    private EntitlementTokenService tokens;
    private OperatorTokenRedemption redemption;
    private EntitlementSbb sbb;
    private int sequence;

    /** What the vector source answers a fetch with; null = it refuses (unknown subscriber). */
    private AuthVector firstVector = new AuthVector(RAND1, AUTN1, XRES1, CK1, IK1, AuthVector.EAP_AKA);
    private AuthVector resyncVector = new AuthVector(RAND2, AUTN2, XRES2, CK2, IK2, AuthVector.EAP_AKA);
    private String vectorRefusal = "auth vector refused: MAP dialog ended without a vector (VERIFY_ERROR)";
    /** How the RA types {@link #vectorRefusal} (AuthVectorFailure); the SBB reads the type, not the text. */
    private et.restlink.sas.ras.authvector.AuthVectorFailure vectorFailure =
            et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED;
    /** The number the network binds to the IMSI; null = unresolved. */
    private String boundNumber = MSISDN;

    @BeforeEach
    void setUp() throws Exception {
        EntitlementConfig config = new EntitlementConfig();
        set(config, "enabled", true);
        set(config, "tokenTtlSeconds", 300L);
        set(config, "requireSigned", true);
        set(config, "hmacSecret", Optional.empty());
        set(config, "tokenFormat", "operator-jwe");
        set(config, "ecsIssuer", Optional.of(ECS));
        set(config, "tokenAudience", Optional.empty());
        set(config, "redeemAtEcs", true);
        EcsTokenKeys keys = new EcsTokenKeys();
        set(keys, "config", config);
        Method use = EcsTokenKeys.class.getDeclaredMethod("use", com.nimbusds.jose.jwk.ECKey.class,
                com.nimbusds.jose.jwk.ECKey.class, com.nimbusds.jose.jwk.ECKey.class);
        use.setAccessible(true);
        use.invoke(keys, Es256Keys.generate(KeyUse.SIGNATURE), null, Es256Keys.generate(KeyUse.ENCRYPTION));
        tokens = new EntitlementTokenService();
        set(tokens, "config", config);
        set(tokens, "ecsKeys", keys);
        redemption = new OperatorTokenRedemption();
        set(redemption, "config", config);
        set(redemption, "keys", keys);
        set(redemption, "tokens", tokens);
        Method useLedger = OperatorTokenRedemption.class.getDeclaredMethod("use",
                et.restlink.sas.entitlement.OperatorTokenLedger.class, Clock.class);
        useLedger.setAccessible(true);
        useLedger.invoke(redemption, new InMemoryOperatorTokenLedger(), Clock.systemUTC());
        build(new Ts43RateLimiter(5, 30, 60, nowMs::get), EapIdentity.Plmn.parseList("636-01"));
    }

    private void build(Ts43RateLimiter limiter, java.util.Set<EapIdentity.Plmn> home) throws Exception {
        String keyHash = HEX.formatHex(MessageDigest.getInstance("SHA-256")
                .digest(API_KEY.getBytes(StandardCharsets.UTF_8)));
        ServerCallers callers = ServerCallers.parse("[{\"requestorId\":\"" + FIREBASE
                + "\",\"appNames\":[\"firebase\"],\"apiKeySha256\":\"" + keyHash + "\"}]", null);
        EntitlementConfig config = (EntitlementConfig) get(tokens, "config");
        sbb = new EntitlementSbb(coordinator, sessions, tokens, config,
                new EntitlementWire.Deps(new Ts43Settings(1, 3600, home, 30), authTokens, limiter,
                        callers, redemption));
        RaCommandPort vectors = command -> {
            vectorCommands.add(command);
            if (command instanceof FetchVectorCommand fetch) {
                answer(fetch.reply(), firstVector);
            } else if (command instanceof ResyncVectorCommand resync) {
                answer(resync.reply(), resyncVector);
            }
        };
        RaCommandPort bindings = command -> {
            bindingCommands.add(command);
            if (command instanceof LookupBindingCommand lookup) {
                lookup.reply().complete(boundNumber == null
                        ? SubscriberBinding.unresolved(lookup.imsi(), null)
                        : SubscriberBinding.resolved(lookup.imsi(), boundNumber, "db"));
            }
        };
        set(sbb, "authVectorRa", vectors);
        set(sbb, "bindingRa", bindings);
    }

    private void answer(CompletableFuture<AuthVector> reply, AuthVector vector) {
        if (vector == null) {
            reply.completeExceptionally(
                    new et.restlink.sas.ras.authvector.AuthVectorException(vectorFailure, vectorRefusal));
        } else {
            reply.complete(vector);
        }
    }

    // ---- driving the SBB -------------------------------------------------------------------

    private Ts43Answer submit(Ts43Exchange exchange) throws Exception {
        CompletableFuture<Ts43Answer> future = coordinator.registerWire(exchange.id());
        sbb.onEvent(exchange, null);
        return future.get(1, TimeUnit.SECONDS);
    }

    private static Map<String, List<String>> params(String... pairs) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put(pairs[i], List.of(pairs[i + 1]));
        }
        return out;
    }

    /** Annex A, "EAP-AKA Round 1". */
    private static Map<String, List<String>> round1(String nai) {
        return params("EAP_ID", nai, "terminal_id", TERMINAL, "app_name", "Google-OGI", "app", "ap2014",
                "terminal_vendor", "v", "terminal_model", "m", "terminal_sw_version", "s", "vers", "1",
                "entitlement_version", "12.0");
    }

    /** Annex A, "Step 2 - AcquireTemporaryToken". */
    private static Map<String, List<String>> acquire(String token) {
        return params("IMSI", IMSI, "token", token, "terminal_id", TERMINAL, "app_name", "Google-OGI",
                "app", "ap2014", "terminal_vendor", "v", "terminal_model", "m", "terminal_sw_version", "s",
                "vers", "1", "entitlement_version", "12.0", "operation", "AcquireTemporaryToken",
                "operation_targets", "GetPhoneNumber");
    }

    private Ts43Answer device(Map<String, List<String>> query, String session) throws Exception {
        return submit(Ts43Exchange.device("x-" + (++sequence), Ts43Request.ofQuery(query), session,
                "203.0.113.7", true, Ts43Exchange.Format.XML));
    }

    private Ts43Answer eap(String session, byte[] packet) throws Exception {
        return submit(Ts43Exchange.eapResponse("x-" + (++sequence), session, packet, "203.0.113.7",
                Ts43Exchange.Format.XML));
    }

    private Ts43Answer server(Map<String, List<String>> query, String apiKey) throws Exception {
        return submit(Ts43Exchange.server("x-" + (++sequence), Ts43Request.ofQuery(query), "198.51.100.1",
                Ts43Exchange.Format.JSON, apiKey));
    }

    private static Map<String, List<String>> getPhoneNumber(String temporaryToken) {
        return params("requestor_id", FIREBASE, "temporary_token", temporaryToken, "app_name", "firebase",
                "app", "ap2014", "entitlement_version", "12.0", "operation", "GetPhoneNumber", "vers", "1");
    }

    // ---- the peer --------------------------------------------------------------------------

    private static EapAkaMessage message(byte[] packet) {
        return EapAkaMessage.parse(EapPacket.parse(packet, 0));
    }

    private static byte[] kAut(byte[] ck, byte[] ik) {
        return EapAkaKeys.deriveSessionKeys(ck, ik, NAI.getBytes(StandardCharsets.UTF_8)).kAut();
    }

    /** EAP-Response/AKA-Challenge: AT_RES and AT_MAC (RFC 4187 §9.4). */
    private static byte[] challengeResponse(int identifier, byte[] res, byte[] kAut) {
        return EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier, EapAkaMessage.SUBTYPE_CHALLENGE,
                        List.of(EapAkaAttributes.res(res), EapAkaAttributes.mac(new byte[16])))
                .withMac(kAut, new byte[0]).encode();
    }

    private static byte[] response(int identifier, int subtype, List<EapAkaAttributes.Attribute> attributes) {
        return EapAkaMessage.of(EapPacket.Code.RESPONSE, identifier, subtype, attributes).encode();
    }

    /** Runs both EAP rounds for the subscriber and returns the AuthToken of the document. */
    private String authenticate() throws Exception {
        String session = "sess-auth-" + (++sequence);
        Ts43Answer challenge = device(round1(NAI), session);
        assertEquals(Ts43Answer.Body.EAP_RELAY, challenge.body(), String.valueOf(challenge.reason()));
        Ts43Answer done = eap(session, challengeResponse(message(challenge.eapPacket()).identifier(),
                XRES1, kAut(CK1, IK1)));
        assertEquals(Ts43Answer.Body.DOCUMENT, done.body(), String.valueOf(done.reason()));
        return json(done).get("Token").get("token").asText();
    }

    private static JsonNode json(Ts43Answer answer) throws Exception {
        return JSON.readTree(answer.document().toJson());
    }

    // ---- EAP-AKA over the relay (clause 2.8.1, Figure 2) -----------------------------------

    @Test
    void theChallengeAnswersTheGetAndTheDocumentAnswersThePost() throws Exception {
        Ts43Answer challenge = device(round1(NAI), "sess-a");

        assertEquals(200, challenge.status());
        assertEquals(Ts43Answer.Body.EAP_RELAY, challenge.body());
        assertEquals(Ts43Answer.Session.OPENED, challenge.session());
        EapAkaMessage request = message(challenge.eapPacket());
        assertEquals(EapAkaMessage.SUBTYPE_CHALLENGE, request.subtype());
        assertArrayEquals(RAND1, EapAkaAttributes.randOf(request.attribute(EapAkaAttributes.AT_RAND)));
        assertArrayEquals(AUTN1, EapAkaAttributes.autnOf(request.attribute(EapAkaAttributes.AT_AUTN)),
                "the AUTN of the operator's vector");
        assertTrue(request.verifyMac(kAut(CK1, IK1), new byte[0]),
                "keyed with EAP_ID exactly as sent (RFC 4187 §7)");
        assertEquals(IMSI, ((FetchVectorCommand) vectorCommands.get(0)).imsi(), "the operator is asked for the IMSI");

        Ts43Answer done = eap("sess-a", challengeResponse(request.identifier(), XRES1, kAut(CK1, IK1)));

        assertEquals(200, done.status());
        assertEquals(Ts43Answer.Body.DOCUMENT, done.body());
        assertEquals(Ts43Answer.Session.CLOSED, done.session());
        JsonNode document = json(done);
        assertEquals("1", document.get("Vers").get("version").asText());
        assertEquals("3600", document.get("Vers").get("validity").asText());
        String token = document.get("Token").get("token").asText();
        assertEquals("3600", document.get("Token").get("validity").asText());
        assertTrue(document.has("ap2014"), "the requested application (clause 2.9.2)");
        assertEquals(0, document.get("ap2014").size(), "ap2014 has no entitlement status of its own (13.1.1)");
        assertEquals(IMSI, authTokens.validate(token, TERMINAL, "ap2014", "Google-OGI").orElseThrow().imsi());
        assertEquals(0, sessions.size(), "the session is consumed and its keys wiped");
        assertTrue(bindingCommands.isEmpty(), "authentication alone asks nobody for the number");
        assertFalse(done.toString().contains(token));
    }

    @Test
    void aSynchronizationFailureIsAnsweredWithANewChallengeInTheSameSession() throws Exception {
        EapAkaMessage first = message(device(round1(NAI), "sess-s").eapPacket());

        Ts43Answer second = eap("sess-s", response(first.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))));

        assertEquals(200, second.status());
        assertEquals(Ts43Answer.Body.EAP_RELAY, second.body());
        assertEquals(Ts43Answer.Session.CONTINUED, second.session());
        EapAkaMessage again = message(second.eapPacket());
        assertEquals(EapAkaMessage.SUBTYPE_CHALLENGE, again.subtype());
        assertNotEquals(first.identifier(), again.identifier(), "a new request (RFC 3748 §4.1)");
        assertArrayEquals(RAND2, EapAkaAttributes.randOf(again.attribute(EapAkaAttributes.AT_RAND)));
        assertTrue(again.verifyMac(kAut(CK2, IK2), new byte[0]), "keyed by the new vector");
        ResyncVectorCommand resync = (ResyncVectorCommand) vectorCommands.get(1);
        assertArrayEquals(RAND1, resync.rand());
        assertArrayEquals(AUTS, resync.auts());
        assertEquals(((FetchVectorCommand) vectorCommands.get(0)).reqId(), resync.reqId(),
                "one exchange towards the vector RA, so its one-resync budget applies");

        // The answer to the second Challenge is processed — not replayed from a recorded one.
        Ts43Answer done = eap("sess-s", challengeResponse(again.identifier(), XRES2, kAut(CK2, IK2)));
        assertEquals(Ts43Answer.Body.DOCUMENT, done.body(), String.valueOf(done.reason()));
        assertNotNull(json(done).get("Token"));
    }

    @Test
    void aSecondSynchronizationFailureEndsTheExchange() throws Exception {
        EapAkaMessage first = message(device(round1(NAI), "sess-2").eapPacket());
        EapAkaMessage again = message(eap("sess-2", response(first.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS)))).eapPacket());

        Ts43Answer refused = eap("sess-2", response(again.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))));

        assertNotEquals(Ts43Answer.Body.DOCUMENT, refused.body());
        assertEquals(2, vectorCommands.size(), "the AuC is not asked a third time");
    }

    @Test
    void aWrongResponseGetsTheNotificationOfRfc4187AndThenForbidden() throws Exception {
        EapAkaMessage challenge = message(device(round1(NAI), "sess-m").eapPacket());

        // The SIM of another subscriber: its keys are not those of the vector.
        Ts43Answer notified = eap("sess-m", challengeResponse(challenge.identifier(), XRES1, kAut(CK2, IK2)));

        // RFC 4187 §6.3.2: an EAP-Request/AKA-Notification; over HTTP one more relay round.
        assertEquals(200, notified.status());
        assertEquals(Ts43Answer.Body.EAP_RELAY, notified.body());
        assertEquals(Ts43Answer.Session.CONTINUED, notified.session());
        EapAkaMessage notification = message(notified.eapPacket());
        assertEquals(EapAkaMessage.SUBTYPE_NOTIFICATION, notification.subtype());

        Ts43Answer failed = eap("sess-m", response(notification.identifier(),
                EapAkaMessage.SUBTYPE_NOTIFICATION, List.of()));

        // TS.43 clause 2.8.1, Table 7: the authentication was rejected — 403.
        assertEquals(403, failed.status());
        assertEquals(Ts43Answer.Body.NONE, failed.body());
        assertEquals(Ts43Answer.Session.CLOSED, failed.session());
        assertEquals(0, authTokens.size(), "no token for a failed authentication");
        assertEquals(0, sessions.size());
    }

    @Test
    void authenticationRejectAndClientErrorAreForbidden() throws Exception {
        // RFC 4187 §9.5: the peer does not accept AUTN. §9.9: the peer reports an error.
        EapAkaMessage a = message(device(round1(NAI), "sess-r").eapPacket());
        Ts43Answer reject = eap("sess-r", response(a.identifier(),
                EapAkaMessage.SUBTYPE_AUTHENTICATION_REJECT, List.of()));
        assertEquals(403, reject.status());
        assertEquals(Ts43Answer.Session.CLOSED, reject.session());

        EapAkaMessage b = message(device(round1(NAI), "sess-c").eapPacket());
        Ts43Answer clientError = eap("sess-c", response(b.identifier(),
                EapAkaMessage.SUBTYPE_CLIENT_ERROR, List.of(EapAkaAttributes.clientErrorCode(0))));
        assertEquals(403, clientError.status());
        assertEquals(0, authTokens.size());
        assertEquals(0, sessions.size());
    }

    @Test
    void anAnswerWithoutALiveSessionAsksForAuthenticationAgain() throws Exception {
        EapAkaMessage challenge = message(device(round1(NAI), "sess-x").eapPacket());
        byte[] good = challengeResponse(challenge.identifier(), XRES1, kAut(CK1, IK1));

        // Clause 2.10, Table 13: 511 when there is nothing the request authenticates with.
        assertEquals(511, eap("no-such-session", good).status());
        assertEquals(Ts43Answer.Body.DOCUMENT, eap("sess-x", good).body());
        assertEquals(511, eap("sess-x", good).status(), "a replayed answer finds no session");

        Ts43Answer late = device(round1(NAI), "sess-late");
        EapAkaMessage lateChallenge = message(late.eapPacket());
        // The session store reads the wall clock: an entry created 46 s ago has expired.
        Field createdAt = sessions.getClass().getDeclaredField("sessions");
        createdAt.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, EntitlementSessions.Session> live = (Map<String, EntitlementSessions.Session>) createdAt.get(sessions);
        EntitlementSessions.Session s = live.get("sess-late");
        live.put("sess-late", new EntitlementSessions.Session(s.reqId(), s.imsi(), s.claimedMsisdn(), s.server(),
                s.akaPrime(), s.createdAtMs() - 46_000L, s.wire()));
        assertEquals(511, eap("sess-late", challengeResponse(lateChallenge.identifier(), XRES1, kAut(CK1, IK1))).status(),
                "an expired Challenge is never answered late");
    }

    @Test
    void aPacketThatIsNotEapEndsTheSession() throws Exception {
        device(round1(NAI), "sess-g");
        Ts43Answer answer = eap("sess-g", new byte[] {9, 9, 9});
        assertEquals(400, answer.status());
        assertEquals(Ts43Answer.Session.CLOSED, answer.session());
        assertEquals(0, sessions.size());
    }

    // ---- no IMSI-existence oracle, limits before the vector fetch -----------------------------

    @Test
    void anUnknownSubscriberGetsAChallengeLikeAnyOtherAndFailsLikeAWrongSim() throws Exception {
        firstVector = null; // the HLR refuses: unknown subscriber
        Ts43Answer challenge = device(round1(NAI), "sess-u");

        assertEquals(200, challenge.status());
        assertEquals(Ts43Answer.Body.EAP_RELAY, challenge.body());
        assertEquals(Ts43Answer.Session.OPENED, challenge.session());
        EapAkaMessage request = message(challenge.eapPacket());
        assertEquals(EapAkaMessage.SUBTYPE_CHALLENGE, request.subtype());
        assertEquals(16, EapAkaAttributes.randOf(request.attribute(EapAkaAttributes.AT_RAND)).length);
        assertEquals(16, EapAkaAttributes.autnOf(request.attribute(EapAkaAttributes.AT_AUTN)).length);
        assertNotNull(request.attribute(EapAkaAttributes.AT_MAC));

        // Whatever comes back, the path is the one a wrong SIM takes: notification, then 403.
        Ts43Answer notified = eap("sess-u", challengeResponse(request.identifier(), XRES1, kAut(CK1, IK1)));
        assertEquals(200, notified.status());
        assertEquals(EapAkaMessage.SUBTYPE_NOTIFICATION, message(notified.eapPacket()).subtype());
        Ts43Answer failed = eap("sess-u", response(message(notified.eapPacket()).identifier(),
                EapAkaMessage.SUBTYPE_NOTIFICATION, List.of()));
        assertEquals(403, failed.status());
        assertEquals(0, authTokens.size());
    }

    @Test
    void theDecoyChallengeCarriesTheAmfOfTheLastRealVector() throws Exception {
        // AUTN = (SQN xor AK) || AMF || MAC: octets 6 and 7 are a constant of the operator's
        // AuC (read at that offset by lab/LabSimAkaCard), so random octets there would give
        // an invented subscriber away.
        device(round1(NAI), "sess-real");
        firstVector = null;
        Ts43Answer decoy = device(round1("0636010000000002@nai.epc.mnc001.mcc636.3gppnetwork.org"), "sess-decoy");
        byte[] autn = EapAkaAttributes.autnOf(message(decoy.eapPacket()).attribute(EapAkaAttributes.AT_AUTN));
        assertEquals("8000", HEX.formatHex(autn, 6, 8));
    }

    @Test
    void aSynchronizationFailureOnADecoyIsRefusedLikeARefusedResync() throws Exception {
        firstVector = null;
        EapAkaMessage challenge = message(device(round1(NAI), "sess-d").eapPacket());
        Ts43Answer decoy = eap("sess-d", response(challenge.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))));

        firstVector = new AuthVector(RAND1, AUTN1, XRES1, CK1, IK1, AuthVector.EAP_AKA);
        resyncVector = null; // the AuC does not accept AUTS
        EapAkaMessage real = message(device(round1(NAI), "sess-e").eapPacket());
        Ts43Answer refused = eap("sess-e", response(real.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))));

        assertEquals(403, refused.status());
        assertEquals(refused.status(), decoy.status());
        assertEquals(refused.body(), decoy.body());
        assertEquals(refused.session(), decoy.session());
    }

    @Test
    void aVectorSourceThatDoesNotAnswerIsTemporary() throws Exception {
        // Clause 2.8.1, Table 7: connectivity errors → 503 (no alternate authentication here).
        firstVector = null;
        vectorRefusal = "auth vector refused: MAP dialog ended without a vector (VERIFY_TIMEOUT)";
        vectorFailure = et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE; // as the MAP backend types it
        Ts43Answer answer = device(round1(NAI), "sess-t");
        assertEquals(503, answer.status());
        assertEquals(30, answer.retryAfterSeconds());
        assertEquals(Ts43Answer.Session.UNTOUCHED, answer.session());
        assertEquals(0, sessions.size());
    }

    @Test
    void theLimitsApplyBeforeAnyVectorIsFetched() throws Exception {
        build(new Ts43RateLimiter(2, 30, 60, nowMs::get), java.util.Set.of());
        assertEquals(200, device(round1(NAI), "l-1").status());
        assertEquals(200, device(round1(NAI), "l-2").status());

        Ts43Answer limited = device(round1(NAI), "l-3");

        assertEquals(503, limited.status());
        assertEquals(60, limited.retryAfterSeconds(), "Retry-After is the rest of the window");
        assertEquals(2, vectorCommands.size(), "the third request never reached the vector source");
        // An invented subscriber is limited the same way: the limit is not an oracle.
        firstVector = null;
        String other = "0636019999999999@nai.epc.mnc001.mcc636.3gppnetwork.org";
        assertEquals(200, device(round1(other), "l-4").status());
        assertEquals(200, device(round1(other), "l-5").status());
        assertEquals(503, device(round1(other), "l-6").status());
    }

    @Test
    void aResyncCountsAgainstTheLimitToo() throws Exception {
        build(new Ts43RateLimiter(1, 30, 60, nowMs::get), java.util.Set.of());
        EapAkaMessage first = message(device(round1(NAI), "l-r").eapPacket());
        Ts43Answer answer = eap("l-r", response(first.identifier(),
                EapAkaMessage.SUBTYPE_SYNCHRONIZATION_FAILURE, List.of(EapAkaAttributes.auts(AUTS))));
        assertEquals(503, answer.status());
        assertEquals(1, vectorCommands.size());
        assertEquals(0, sessions.size());
    }

    // ---- what is refused before authentication (clause 2.10, Table 13) -----------------------

    @Test
    void requestsThatCannotBeServedAreRefusedWithoutAVector() throws Exception {
        Map<String, List<String>> noApp = round1(NAI);
        noApp.remove("app");
        assertEquals(400, device(noApp, "p-1").status());

        Map<String, List<String>> otherApp = round1(NAI);
        otherApp.put("app", List.of("ap2004"));
        assertEquals(400, device(otherApp, "p-2").status(), "an application this server does not offer");

        Map<String, List<String>> oldVersion = round1(NAI);
        oldVersion.put("entitlement_version", List.of("2.0"));
        Ts43Answer notAcceptable = device(oldVersion, "p-3");
        assertEquals(406, notAcceptable.status());
        assertEquals("protocol not supported", notAcceptable.reason());

        assertEquals(400, device(round1("2pseudonym@nai.epc.mnc001.mcc636.3gppnetwork.org"), "p-4").status(),
                "not a permanent EAP-AKA identity");
        assertEquals(403, device(round1("0655010000000001@nai.epc.mnc001.mcc655.3gppnetwork.org"), "p-5").status(),
                "a subscriber of another network (Table 13: invalid identities)");

        Map<String, List<String>> otherImsi = round1(NAI);
        otherImsi.put("IMSI", List.of("636010000000009"));
        assertEquals(400, device(otherImsi, "p-6").status(), "IMSI and EAP_ID disagree");

        Map<String, List<String>> nothing = round1(NAI);
        nothing.remove("EAP_ID");
        assertEquals(511, device(nothing, "p-7").status(), "neither EAP_ID nor a token");

        Ts43Answer noRelay = submit(Ts43Exchange.device("x-nr", Ts43Request.ofQuery(round1(NAI)), "p-8",
                "203.0.113.7", false, Ts43Exchange.Format.XML));
        assertEquals(400, noRelay.status(), "the client cannot take an EAP request");

        assertTrue(vectorCommands.isEmpty());
        assertEquals(0, sessions.size());
    }

    @Test
    void severalAppIdsAreServedForTheOneThatIsOffered() throws Exception {
        Map<String, List<String>> query = round1(NAI);
        query.put("app", List.of("ap2004", "ap2014"));
        assertEquals(200, device(query, "p-9").status());
    }

    // ---- fast authentication (clause 2.8.5) -------------------------------------------------

    @Test
    void aValidTokenIsAcceptedInsteadOfEapAka() throws Exception {
        String token = authenticate();
        vectorCommands.clear();
        Map<String, List<String>> query = params("token", token, "terminal_id", TERMINAL, "app_name", "Google-OGI",
                "app", "ap2014", "vers", "1", "entitlement_version", "12.0");

        Ts43Answer answer = device(query, "unused");

        assertEquals(200, answer.status());
        assertEquals(Ts43Answer.Body.DOCUMENT, answer.body());
        assertEquals(Ts43Answer.Session.UNTOUCHED, answer.session());
        assertEquals(token, json(answer).get("Token").get("token").asText());
        assertTrue(vectorCommands.isEmpty(), "no vector for a request served from its token");

        // Clause 2.8.1, last paragraph: EAP_ID and a valid token together — the token is enough.
        query.put("EAP_ID", List.of(NAI));
        assertEquals(Ts43Answer.Body.DOCUMENT, device(query, "unused").body());
        assertTrue(vectorCommands.isEmpty());
    }

    @Test
    void anExpiredOrForeignTokenLeadsToAuthenticationAgain() throws Exception {
        String token = authenticate();
        vectorCommands.clear();
        Map<String, List<String>> query = params("token", token, "terminal_id", TERMINAL, "app_name", "Google-OGI",
                "app", "ap2014", "vers", "1", "entitlement_version", "12.0");

        Map<String, List<String>> otherTerminal = new LinkedHashMap<>(query);
        otherTerminal.put("terminal_id", List.of("490154203237518"));
        assertEquals(511, device(otherTerminal, "unused").status(), "the token of another client");

        nowMs.addAndGet(3_600_000L);
        // Clause 2.10, Table 13: 511 when the token of a previous authentication expired.
        assertEquals(511, device(query, "unused").status());
        assertEquals(511, device(params("token", "never-issued", "terminal_id", TERMINAL, "app", "ap2014",
                "entitlement_version", "12.0"), "unused").status());

        // With EAP_ID next to the dead token the server authenticates in full (clause 2.8.1).
        query.put("EAP_ID", List.of(NAI));
        Ts43Answer challenge = device(query, "sess-re");
        assertEquals(Ts43Answer.Body.EAP_RELAY, challenge.body());
        assertEquals(1, vectorCommands.size());
    }

    @Test
    void aTokenDoesNotSpeakForAnotherSubscriber() throws Exception {
        String token = authenticate();
        vectorCommands.clear();
        Map<String, List<String>> query = acquire(token);
        query.put("IMSI", List.of("636010000000002"));
        assertEquals(403, device(query, "unused").status(), "IMSI is not the subscriber of the token");
        assertTrue(bindingCommands.isEmpty());

        // Another SIM in the same device: EAP_ID names a subscriber the token is not for,
        // so the token is set aside and that SIM is authenticated.
        Map<String, List<String>> otherSim = params("token", token, "EAP_ID",
                "0636010000000002@nai.epc.mnc001.mcc636.3gppnetwork.org", "terminal_id", TERMINAL,
                "app_name", "Google-OGI", "app", "ap2014", "entitlement_version", "12.0");
        assertEquals(Ts43Answer.Body.EAP_RELAY, device(otherSim, "sess-o").body());
        assertEquals("636010000000002", ((FetchVectorCommand) vectorCommands.get(0)).imsi());
    }

    // ---- AcquireTemporaryToken (clauses 6.4.6, 6.5.7, 13.1.2) --------------------------------

    @Test
    void acquireTemporaryTokenAnswersATokenForGetPhoneNumberThatTheGatewayRedeemsOnce() throws Exception {
        String token = authenticate();

        Ts43Answer answer = device(acquire(token), "unused");

        assertEquals(200, answer.status());
        JsonNode app = json(answer).get("ap2014");
        assertEquals("1", app.get("OperationResult").asText());
        assertEquals("GetPhoneNumber", app.get("OperationTargets").asText());
        String temporary = app.get("TemporaryToken").asText();
        Instant expiry = OffsetDateTime.parse(app.get("TemporaryTokenExpiry").asText()).toInstant();
        long seconds = expiry.getEpochSecond() - Instant.now().getEpochSecond();
        assertTrue(seconds > 290 && seconds <= 300, "expires within five minutes: " + seconds);
        assertEquals(token, json(answer).get("Token").get("token").asText(), "TOKEN is repeated (6.6.6)");
        assertTrue(temporary.getBytes(StandardCharsets.US_ASCII).length < 4096);
        assertFalse(temporary.contains("251911111111"), "the number is not readable in the token");
        assertEquals(IMSI, ((LookupBindingCommand) bindingCommands.get(0)).imsi());
        assertNull(((LookupBindingCommand) bindingCommands.get(0)).claimedMsisdn(), "the device claims no number");

        // The route of the Google guide's CAMARA integration: the gateway redeems it.
        assertEquals("251911111111", redemption.redeem(temporary, "gw-1").orElseThrow().msisdn());
        assertTrue(redemption.redeem(temporary, "gw-2").isEmpty(), "single use");
    }

    @Test
    void theOperationOfTheFirstRequestIsServedRightAfterAuthentication() throws Exception {
        Map<String, List<String>> query = round1(NAI);
        query.put("operation", List.of("AcquireTemporaryToken"));
        query.put("operation_targets", List.of("GetPhoneNumber"));
        EapAkaMessage challenge = message(device(query, "sess-op").eapPacket());
        Ts43Answer done = eap("sess-op", challengeResponse(challenge.identifier(), XRES1, kAut(CK1, IK1)));
        assertNotNull(json(done).get("ap2014").get("TemporaryToken"));
        assertNotNull(json(done).get("Token"));
    }

    @Test
    void operationErrorsAreDocumentsWithAResultCode() throws Exception {
        String token = authenticate();

        // Clause 6.5.1, Table 38.
        Map<String, List<String>> noTargets = acquire(token);
        noTargets.remove("operation_targets");
        assertEquals("102", json(device(noTargets, "u")).get("ap2014").get("OperationResult").asText());

        Map<String, List<String>> foreignTarget = acquire(token);
        foreignTarget.put("operation_targets", List.of("ManageSubscription"));
        JsonNode refused = json(device(foreignTarget, "u")).get("ap2014");
        assertEquals("102", refused.get("OperationResult").asText());
        assertFalse(refused.has("TemporaryToken"));

        Map<String, List<String>> unknown = acquire(token);
        unknown.put("operation", List.of("MakeCoffee"));
        assertEquals("101", json(device(unknown, "u")).get("ap2014").get("OperationResult").asText());

        boundNumber = null; // the network binds no number to the subscriber
        JsonNode noNumber = json(device(acquire(token), "u")).get("ap2014");
        assertEquals("100", noNumber.get("OperationResult").asText());
        assertFalse(noNumber.has("TemporaryToken"));
    }

    @Test
    void onlyTheTargetsThisServerGrantsAreInTheToken() throws Exception {
        String token = authenticate();
        Map<String, List<String>> query = acquire(token);
        // Clause 2.8.7: a server that does not renew temporary tokens leaves the target out.
        query.put("operation_targets", List.of("GetPhoneNumber,AcquireTemporaryToken"));
        assertEquals("GetPhoneNumber", json(device(query, "u")).get("ap2014").get("OperationTargets").asText());
    }

    @Test
    void theDeviceNeverGetsTheNumber() throws Exception {
        String token = authenticate();
        Map<String, List<String>> query = acquire(token);
        query.put("operation", List.of("GetPhoneNumber"));
        query.remove("operation_targets");

        Ts43Answer answer = device(query, "u");

        // Clause 13.1.1 step 3: an ECS that does not answer GetPhoneNumber from the device
        // replies 405 (Table 13: known, not supported). Deviation from Annex A.11, on purpose.
        assertEquals(405, answer.status());
        assertEquals(Ts43Answer.Body.NONE, answer.body());
        assertTrue(bindingCommands.isEmpty());
        for (String known : new String[] {"GetSubscriberInfo", "VerifyPhoneNumber", "CheckEligibility"}) {
            query.put("operation", List.of(known));
            assertEquals(405, device(query, "u").status(), known);
        }
        // Refused before authentication too: no vector is spent on an operation that cannot be served.
        Map<String, List<String>> unauthenticated = round1(NAI);
        unauthenticated.put("operation", List.of("GetPhoneNumber"));
        vectorCommands.clear();
        assertEquals(405, device(unauthenticated, "u").status());
        assertTrue(vectorCommands.isEmpty());
    }

    // ---- GetPhoneNumber from an application server (clause 13.1.2; errors: 2.8.6, Table 8) ----

    private String temporaryToken() throws Exception {
        return json(device(acquire(authenticate()), "unused")).get("ap2014").get("TemporaryToken").asText();
    }

    @Test
    void aRegisteredServerGetsTheNumberForATemporaryTokenOnce() throws Exception {
        String temporary = temporaryToken();

        Ts43Answer answer = server(getPhoneNumber(temporary), API_KEY);

        assertEquals(200, answer.status());
        JsonNode document = json(answer);
        assertEquals(MSISDN, document.get("ap2014").get("MSISDN").asText());
        assertFalse(document.has("Token"), "an application server gets no AuthToken");
        assertFalse(answer.toString().contains("251911111111"));

        assertEquals(401, server(getPhoneNumber(temporary), API_KEY).status(), "Table 8: an invalid token");
        assertTrue(redemption.redeem(temporary, "gw-3").isEmpty(), "and the gateway cannot spend it either");
    }

    @Test
    void aCallerThatIsNotARegisteredServerIsForbiddenAndBurnsNothing() throws Exception {
        String temporary = temporaryToken();

        // A device holds the temporary token and knows the requestor_id; it has no credential.
        assertEquals(403, server(getPhoneNumber(temporary), null).status());
        assertEquals(403, server(getPhoneNumber(temporary), "guess").status());
        Map<String, List<String>> unknown = getPhoneNumber(temporary);
        unknown.put("requestor_id", List.of("9ce40bea-4c28-4788-bd13-379d5ddc5eac"));
        assertEquals(403, server(unknown, API_KEY).status());
        Map<String, List<String>> otherAppName = getPhoneNumber(temporary);
        otherAppName.put("app_name", List.of("google-pnv"));
        assertEquals(403, server(otherAppName, API_KEY).status());

        assertEquals(200, server(getPhoneNumber(temporary), API_KEY).status(),
                "none of the refused attempts spent the token");
    }

    @Test
    void serverRequestErrorsFollowTable8() throws Exception {
        String temporary = temporaryToken();

        Map<String, List<String>> noRequestor = getPhoneNumber(temporary);
        noRequestor.remove("requestor_id");
        assertEquals(400, server(noRequestor, API_KEY).status(), "missing parameter");

        Map<String, List<String>> otherOperation = getPhoneNumber(temporary);
        otherOperation.put("operation", List.of("GetSubscriberInfo"));
        assertEquals(403, server(otherOperation, API_KEY).status(), "invalid operation with a temporary token");

        Map<String, List<String>> noOperation = getPhoneNumber(temporary);
        noOperation.remove("operation");
        assertEquals(400, server(noOperation, API_KEY).status());

        // Clause 2.8.7: renewal with a temporary token is not offered — rejected.
        Map<String, List<String>> renewal = getPhoneNumber(temporary);
        renewal.put("operation", List.of("AcquireTemporaryToken"));
        assertEquals(403, server(renewal, API_KEY).status());

        assertEquals(401, server(getPhoneNumber("garbage"), API_KEY).status());
        assertEquals(200, server(getPhoneNumber(temporary), API_KEY).status(), "still unspent");
    }

    // ---- helpers ---------------------------------------------------------------------------

    private static void set(Object obj, String name, Object value) throws Exception {
        Field field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(obj, value);
    }

    private static Object get(Object obj, String name) throws Exception {
        Field field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(obj);
    }

    // ---- the vector source's typed failure cause ---------------------------------------

    @Test
    void aFailedFetchIsReadByItsTypedCauseNotItsText() {
        EntitlementWire.VectorFetch unreachable = EntitlementWire.VectorFetch.failed(
                new java.util.concurrent.ExecutionException(new et.restlink.sas.ras.authvector.AuthVectorException(
                        et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE, "auth vector refused: no association")));
        assertTrue(unreachable.unreachable(), "a typed UNREACHABLE is temporary whatever its text says");
        assertNull(unreachable.vector());

        EntitlementWire.VectorFetch refused = EntitlementWire.VectorFetch.failed(
                new et.restlink.sas.ras.authvector.AuthVectorException(
                        et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED, "VERIFY_TIMEOUT"));
        assertFalse(refused.unreachable(), "a typed REFUSED is permanent whatever its text says");
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.REFUSED, refused.failure());

        EntitlementWire.VectorFetch invalid = EntitlementWire.VectorFetch.failed(
                new et.restlink.sas.ras.authvector.AuthVectorException(
                        et.restlink.sas.ras.authvector.AuthVectorFailure.INVALID, "AUTN is not 16 octets"));
        assertFalse(invalid.unreachable(), "a malformed answer ends in a refusal, never a retry");
        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.INVALID, invalid.failure());
        assertNull(invalid.vector());

        assertEquals(et.restlink.sas.ras.authvector.AuthVectorFailure.UNREACHABLE,
                EntitlementWire.VectorFetch.failed(new java.util.concurrent.TimeoutException()).failure());
    }
}
