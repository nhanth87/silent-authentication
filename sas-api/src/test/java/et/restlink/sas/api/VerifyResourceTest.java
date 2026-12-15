/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import et.restlink.sas.api.dto.VerifyRequestDto;
import et.restlink.sas.events.VerifyRequestEvent;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.AssuranceLevel;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerifyResult;
import et.restlink.sas.oauth.IdentityAnchor;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.RequestValidator;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;

import jakarta.ws.rs.core.Response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;

/**
 * CAMARA NV v2 northbound surface tests: alias parity (F1/F7), opt-in
 * assurance enrichment (F2), ErrorInfo contract (F3), user-bound token
 * compare matrix (F4), normalization-driven compares (F6) and the rule that the
 * subscriber of a validated call is the one the access token is bound to — never
 * the one a caller-supplied tuple resolves to.
 */
class VerifyResourceTest {

    private static final String MSISDN_A = "+251911111111";
    private static final String MSISDN_B = "+251922222222";
    private static final String HASH_A = RequestValidator.sha256Hex(MSISDN_A);

    private final ObjectMapper mapper = new ObjectMapper();

    private StubBootstrap stub;
    private SasSecurityConfig config;
    private ApiTogglesConfig toggles;
    private VerifyResource resource;
    private int jtiCounter;

    /** Deterministic SAS core: returns the canned result, captures events. */
    static class StubBootstrap implements SasVerifyEngine {
        VerifyResult result;
        VerifyRequestEvent lastEvent;

        @Override
        public CompletableFuture<VerifyResult> submit(VerifyRequestEvent evt) {
            lastEvent = evt;
            return CompletableFuture.completedFuture(result);
        }

        @Override
        public void release(String reqId) {
            // no container to release in unit tests
        }

        @Override
        public et.restlink.sas.subscriber.SubscriberService subscribers() {
            return null;
        }

        @Override
        public String afId() {
            return "sas-camara";
        }
    }

    /**
     * Engine that answers like the verification SBB: the subscriber is the token
     * anchor when the event carries one, otherwise whoever holds the tuple; a claim of
     * another number falls back.
     */
    static final class SbbLikeEngine extends StubBootstrap {
        final java.util.Map<String, String> tupleBindings = new java.util.HashMap<>();
        FallbackReason evidenceFailure;
        String forcedSubscriber;

        @Override
        public CompletableFuture<VerifyResult> submit(VerifyRequestEvent evt) {
            lastEvent = evt;
            String subscriber = evt.anchor() == VerifyRequestEvent.Anchor.ACCESS_TOKEN
                    ? evt.anchoredMsisdn()
                    : tupleBindings.get(evt.srcIp() + ":" + evt.srcPort());
            if (forcedSubscriber != null) {
                subscriber = forcedSubscriber;
            }
            VerifyResult answer;
            if (subscriber == null) {
                answer = VerifyResult.fallback(evt.reqId(), FallbackReason.NO_BINDING);
            } else if (evidenceFailure != null) {
                answer = VerifyResult.fallback(evt.reqId(), evidenceFailure);
            } else if (evt.claimedMsisdn() != null && !evt.claimedMsisdn().equals(subscriber)) {
                answer = VerifyResult.fallback(evt.reqId(), FallbackReason.MSISDN_MISMATCH);
            } else {
                answer = VerifyResult.approved(evt.reqId(), subscriber, AssuranceLevel.HIGH);
            }
            return CompletableFuture.completedFuture(answer);
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        stub = new StubBootstrap();
        config = new SasSecurityConfig();
        setField(config, "tokenValidationEnabled", false);
        setField(config, "hmacSecret", "test-secret");
        setField(config, "expectedIssuer", "iss1");
        setField(config, "expectedAudience", "aud1");
        setField(config, "requiredScopesRaw", "");
        setField(config, "clockSkewSeconds", 30L);
        setField(config, "replayWindowSeconds", 300L);

        toggles = new ApiTogglesConfig();
        setField(toggles, "assuranceDetailEnabledRaw", null);

        resource = new VerifyResource();
        resource.bootstrap = stub;
        resource.tokenValidator = tokenValidatorWith(config);
        resource.replayGuard = replayGuardWith(config);
        resource.accessTokens = new et.restlink.sas.oauth.AccessTokenService();
        resource.securityConfig = config;
        resource.apiToggles = toggles;
        resource.identityAnchor = failClosedAnchor();
    }

    // ---- F1/F7 — alias parity ----

    @Test
    void verifyAlias_parity_sameHandlerResult() {
        stub.result = VerifyResult.approved("req-alias", MSISDN_A, AssuranceLevel.HIGH);
        VerifyRequestDto body = new VerifyRequestDto(MSISDN_A, null);

        Response legacy = resource.verify(body, "corr-parity", "Bearer lab",
                "mobile", null, null, null, null, null, null);
        Response v2 = resource.verifyV2(body, "corr-parity", "Bearer lab",
                "mobile", null, null, null, null, null, null);

        assertEquals(200, legacy.getStatus());
        assertEquals(200, v2.getStatus());
        assertEquals(v2.getEntity(), legacy.getEntity());
        assertEquals(legacy.getHeaders().get("x-correlator"),
                v2.getHeaders().get("x-correlator"));
    }

    @Test
    void shareAlias_parity_sameHandlerResult() {
        stub.result = VerifyResult.approved("req-share", MSISDN_A, AssuranceLevel.HIGH);

        Response legacy = resource.retrievePhoneNumber(
                "corr-share", "Bearer lab", "mobile", null, null, null);
        Response v2 = resource.devicePhoneNumber(
                "corr-share", "Bearer lab", "mobile", null, null, null);

        assertEquals(200, legacy.getStatus());
        assertEquals(v2.getEntity(), legacy.getEntity());
        assertEquals(MSISDN_A,
                toJsonNode(legacy.getEntity()).get("devicePhoneNumber").asText());
    }

    // ---- F2 — opt-in enrichment gating ----

    @Test
    void verify_default_bodyIsPureCamaraBoolean() throws Exception {
        stub.result = approveWithAssurance();
        JsonNode n = verifyToJson(new VerifyRequestDto(MSISDN_A, null),
                null, null);
        assertTrue(n.get("devicePhoneNumberVerified").asBoolean());
        assertEquals("{\"devicePhoneNumberVerified\":true}", mapper.writeValueAsString(
                n));
        assertFalse(n.has("reqId"));
        assertFalse(n.has("decision"));
        assertFalse(n.has("assurance"));
        assertFalse(n.has("fallbackReason"));
    }

    @Test
    void verify_headerOptIn_enrichesWithAssuranceSnapshot() throws Exception {
        stub.result = approveWithAssurance();
        JsonNode n = verifyToJson(new VerifyRequestDto(MSISDN_A, null),
                "true", null);
        assertEquals("APPROVE", n.get("decision").asText());
        assertEquals(85, n.get("assurance").get("score").asInt());
        assertEquals("LOGIN", n.get("assurance").get("riskClass").asText());
    }

    @Test
    void verify_configToggleOn_enrichesWithoutHeader() throws Exception {
        setField(toggles, "assuranceDetailEnabledRaw", "true");
        stub.result = approveWithAssurance();
        JsonNode n = verifyToJson(new VerifyRequestDto(MSISDN_A, null),
                null, null);
        assertEquals("APPROVE", n.get("decision").asText());

        setField(toggles, "assuranceDetailEnabledRaw", "false");
        JsonNode pure = verifyToJson(new VerifyRequestDto(MSISDN_A, null),
                null, null);
        assertFalse(pure.has("decision"));
    }

    @Test
    void verify_fallback_failClosed_pureByDefault_reasonOptIn() throws Exception {
        stub.result = VerifyResult.fallback("req-fb", FallbackReason.LOW_ASSURANCE,
                60, 70, "LOGIN",
                new VerifyResult.Factor(0.0, 0.25), new VerifyResult.Factor(1.0, 0.30),
                new VerifyResult.Factor(1.0, 0.30), new VerifyResult.Factor(0.0, 0.15));

        JsonNode pure = verifyToJson(new VerifyRequestDto(MSISDN_A, null), null, null);
        assertFalse(pure.get("devicePhoneNumberVerified").asBoolean());
        assertFalse(pure.has("fallbackReason"));

        JsonNode detailed = verifyToJson(new VerifyRequestDto(MSISDN_A, null),
                "true", null);
        assertEquals("LOW_ASSURANCE", detailed.get("fallbackReason").asText());
    }

    // ---- F3 — ErrorInfo contract {status,code,message} ----

    @Test
    void xorViolation_400_INVALID_ARGUMENT_withStatusField() throws Exception {
        Response r = resource.verifyV2(new VerifyRequestDto(null, null),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null);
        assertError(r, 400, "INVALID_ARGUMENT");

        Response both = resource.verifyV2(new VerifyRequestDto(MSISDN_A, HASH_A),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null);
        assertError(both, 400, "INVALID_ARGUMENT");
    }

    @Test
    void malformedInputs_400_INVALID_ARGUMENT() {
        Response badPhone = resource.verifyV2(new VerifyRequestDto("+0123", null),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null);
        assertError(badPhone, 400, "INVALID_ARGUMENT");

        Response badHash = resource.verifyV2(new VerifyRequestDto(null, "xyz"),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null);
        assertError(badHash, 400, "INVALID_ARGUMENT");
    }

    @Test
    void authFailures_exactCodes() throws Exception {
        enableValidation();
        // Missing Authorization entirely.
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", null, null, null, null, null, null, null, null),
                401, "UNAUTHENTICATED");
        // Signature failure.
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer " + makeJwt("wrong-secret", "j1", null, "mobile", null),
                null, null, null, null, null, null, null),
                401, "UNAUTHENTICATED");
        // Scope insufficient → PERMISSION_DENIED.
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer " + makeJwt("test-secret", "j2", "sms:send", "mobile", null),
                null, null, null, null, null, null, null),
                403, "PERMISSION_DENIED");
        // No amr evidence → NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK.
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer " + makeJwt("test-secret", "j3", "number-verification:verify", null, null),
                null, null, null, null, null, null, null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
    }

    /**
     * CAMARA Number Verification r4.2 test plan, {@code phone_number_verify_C02.01}: a body
     * that is not a NumberVerificationRequestBody answers {@code 400 INVALID_ARGUMENT}
     * whatever kind of token carries the scope — a 2-legged one here (no amr, no bound
     * number). 401 and the scope check still come first, and a well-formed body with such
     * a token is still the 403 of a subscriber the mobile network did not authenticate.
     */
    @Test
    void malformedBody_400_beforeTheAmrAndBoundNumberChecks() {
        enableValidation();
        String scope = "number-verification:verify";
        VerifyRequestDto[] malformed = {
                new VerifyRequestDto("0911111111", null),       // not E.164
                new VerifyRequestDto("+0123", null),
                new VerifyRequestDto(null, "xyz"),              // not a SHA-256 hex digest
                new VerifyRequestDto(null, null),               // neither
                new VerifyRequestDto(MSISDN_A, HASH_A),         // both
                null,                                           // no body
        };
        for (VerifyRequestDto body : malformed) {
            // 2-legged: the scope, no amr, no bound number
            assertError(verifyWith(body, makeJwt("test-secret", "mb", scope, null, null)),
                    400, "INVALID_ARGUMENT");
            // amr, no bound number
            assertError(verifyWith(body, makeJwt("test-secret", "mb", scope, "mno", null)),
                    400, "INVALID_ARGUMENT");
        }

        // unchanged: authentication, then the scope, come before the body
        assertError(verifyWith(malformed[0], makeJwt("wrong-secret", "mb", scope, null, null)),
                401, "UNAUTHENTICATED");
        assertError(verifyWith(malformed[0], makeJwt("test-secret", "mb", "sms:send", null, null)),
                403, "PERMISSION_DENIED");
        // unchanged: a well-formed body does not make an unauthenticated subscriber acceptable
        assertError(verifyWith(new VerifyRequestDto(MSISDN_A, null), makeJwt("test-secret", "mb", scope, null, null)),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
        assertError(verifyWith(new VerifyRequestDto(null, HASH_A), makeJwt("test-secret", "mb", scope, "mno", null)),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
    }

    private Response verifyWith(VerifyRequestDto body, String token) {
        return resource.verifyV2(body, "corr", "Bearer " + token, null, null, null, null, null, null, null);
    }

    @Test
    void operatorTokenFailure_401_UNAUTHENTICATED_code() {
        resource.identityAnchor = new IdentityAnchor() {
            @Override
            public OperatorBinding resolveOperatorToken(String candidate) {
                return null;
            }

            @Override
            public String extractCandidate(String a, String h, String t) {
                return "broken-token";
            }
        };
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                        "corr", "Bearer operatortoken:broken-token",
                        null, null, null, null, null, null, null),
                401, "UNAUTHENTICATED");
    }

    @Test
    void operatorTokenSuccess_threadsEntitlementImsiIntoEvent() {
        // B2 regression: the TS.43 entitlement-token IMSI must reach the SWx
        // verifier so an identity mismatch is detected fail-closed instead of
        // silently downgrading to the MSISDN-only anchor.
        resource.identityAnchor = new IdentityAnchor() {
            @Override
            public OperatorBinding resolveOperatorToken(String candidate) {
                return new OperatorBinding(MSISDN_A, "655010000000001", "EAP-AKA");
            }

            @Override
            public String extractCandidate(String authorization, String loginHint,
                                           String operatorTokenHeader) {
                return "entitlement-token";
            }
        };
        stub.result = resolved(MSISDN_A);

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer operatortoken:entitlement-token",
                null, null, null, null, null, null, null);

        assertEquals(200, r.getStatus());
        assertNotNull(stub.lastEvent);
        assertEquals(AccessTech.WIFI, stub.lastEvent.accessTech());
        assertEquals("655010000000001", stub.lastEvent.claimedImsi());
    }

    /** An anchor that redeems any {@code operatortoken:} bearer to subscriber A. */
    private void operatorTokenAnchor() {
        resource.identityAnchor = new IdentityAnchor() {
            @Override
            public OperatorBinding resolveOperatorToken(String candidate) {
                return new OperatorBinding(MSISDN_A, "655010000000001", "EAP-AKA");
            }

            @Override
            public String extractCandidate(String authorization, String loginHint,
                                           String operatorTokenHeader) {
                return "entitlement-token";
            }
        };
    }

    @Test
    void operatorTokenOutsideLabModeCarriesNoCallerTuple() {
        // The token is the proof on this path; a tuple the caller typed is not
        // evidence and must not ride along on the event or into the verify log.
        enableValidation();
        operatorTokenAnchor();
        stub.result = resolved(MSISDN_A);

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer operatortoken:entitlement-token",
                null, "6.6.6.6", "7777", null, null, null, null);

        assertEquals(200, r.getStatus());
        assertEquals(VerifyRequestEvent.Anchor.OPERATOR_TOKEN, stub.lastEvent.anchor());
        assertNull(stub.lastEvent.srcIp(), "the caller's X-Sas-Src-Ip is not attached");
        assertEquals(0, stub.lastEvent.srcPort(), "the caller's X-Sas-Src-Port is not attached");
    }

    @Test
    void operatorTokenOutsideLabModeDoesNotBorrowTheLabTuple() {
        enableValidation();
        operatorTokenAnchor();
        stub.result = resolved(MSISDN_A);

        resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer operatortoken:entitlement-token",
                null, null, null, null, null, null, null);

        assertNull(stub.lastEvent.srcIp(), "no lab default outside lab mode");
        assertEquals(0, stub.lastEvent.srcPort());
    }

    @Test
    void operatorTokenInLabModeKeepsTheHeaderTuple() {
        // Guards unchanged lab behaviour (passes before and after the change).
        operatorTokenAnchor();
        stub.result = resolved(MSISDN_A);

        resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer operatortoken:entitlement-token",
                null, "10.20.30.40", "55555", null, null, null, null);

        assertEquals("10.20.30.40", stub.lastEvent.srcIp());
        assertEquals(55555, stub.lastEvent.srcPort());
    }

    // ---- F4 — user-bound token compare matrix ----

    @Test
    void bindingMatch_e164_verifiedTrue() throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_A);
        String token = makeJwt("test-secret", "b1", "number-verification:verify",
                "mobile", "\"phone_number\":\"" + MSISDN_A + "\"");
        JsonNode n = verifyToJsonAuthz(new VerifyRequestDto(MSISDN_A, null), token);
        assertTrue(n.get("devicePhoneNumberVerified").asBoolean(),
                mapper.writeValueAsString(n));
    }

    @Test
    void bindingMismatch_e164_verifiedFalse() throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_A); // network resolves A…
        String token = makeJwt("test-secret", "b2", "number-verification:verify",
                "mobile", "\"phone_number\":\"" + MSISDN_B + "\""); // …token bound to B
        JsonNode n = verifyToJsonAuthz(new VerifyRequestDto(MSISDN_A, null), token);
        assertFalse(n.get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void resolverDisagreesClaim_verifiedFalse_evenWhenBindingMatches()
            throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_B); // live device is B…
        String token = makeJwt("test-secret", "b3", "number-verification:verify",
                "mobile", "\"phone_number\":\"" + MSISDN_A + "\""); // …claim+bound say A
        JsonNode n = verifyToJsonAuthz(new VerifyRequestDto(MSISDN_A, null), token);
        assertFalse(n.get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void noBindingClaim_403_failClosed() {
        enableValidation();
        stub.result = resolved(MSISDN_A);
        String token = makeJwt("test-secret", "b4", "number-verification:verify",
                "mobile", null);
        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                        "corr", "Bearer " + token, null,
                        null, null, null, null, null, null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
    }

    @Test
    void bindingHashed_match_verifiedTrue_mismatchFalse() throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_A);

        // Bound A, hash of A → verified.
        String match = makeJwt("test-secret", "b5", "number-verification:verify",
                "mobile", "\"phone_number\":\"" + MSISDN_A + "\"");
        JsonNode ok = verifyToJsonAuthz(new VerifyRequestDto(null, HASH_A), match);
        assertTrue(ok.get("devicePhoneNumberVerified").asBoolean());

        // Bound B, hash of A → mismatch → false.
        String other = makeJwt("test-secret", "b6", "number-verification:verify",
                "mobile", "\"phone_number\":\"" + MSISDN_B + "\"");
        JsonNode no = verifyToJsonAuthz(new VerifyRequestDto(null, HASH_A), other);
        assertFalse(no.get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void hashedPath_unnormalizedHashInput_matchesViaNormalization()
            throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_A);
        // Token bound to the unprefixed form of A — normalized at extraction.
        String token = makeJwt("test-secret", "b7", "number-verification:verify",
                "mobile", "\"msisdn\":\"251911111111\"");
        JsonNode n = verifyToJsonAuthz(new VerifyRequestDto(null, HASH_A), token);
        assertTrue(n.get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void labMode_keepsP0Behaviour_noBindingRequired_butNormalized()
            throws Exception {
        // Validation disabled: no binding claim needed; unprefixed claim still
        // compares equal through the single normalization point (F6).
        stub.result = resolved(MSISDN_A);
        JsonNode n = verifyToJson(new VerifyRequestDto("251911111111", null),
                null, null);
        assertTrue(n.get("devicePhoneNumberVerified").asBoolean());

        JsonNode hashed = verifyToJson(new VerifyRequestDto(null, HASH_A),
                null, null);
        assertTrue(hashed.get("devicePhoneNumberVerified").asBoolean());
    }

    // ---- identity comes from the access token, not from a caller-supplied tuple ----

    /** A tuple the network binds to subscriber B — sent by a caller whose token is A's. */
    private static final String TUPLE_B_IP = "10.20.30.41";
    private static final String TUPLE_B_PORT = "40000";
    private static final String SCOPE_VERIFY = "number-verification:verify";
    private static final String SCOPE_SHARE = "number-verification:device-phone-number:read";

    private SbbLikeEngine validatedEngineWithTupleOfB() {
        enableValidation();
        SbbLikeEngine engine = new SbbLikeEngine();
        engine.tupleBindings.put(TUPLE_B_IP + ":" + TUPLE_B_PORT, MSISDN_B);
        resource.bootstrap = engine;
        return engine;
    }

    private String tokenOfA(String jtiSeed, String scope) {
        return makeJwt("test-secret", jtiSeed, scope, "mno",
                "\"phone_number\":\"" + MSISDN_A + "\"");
    }

    private static void assertTokenAnchoredToA(VerifyRequestEvent evt) {
        assertNotNull(evt, "no event reached the engine");
        assertEquals(VerifyRequestEvent.Anchor.ACCESS_TOKEN, evt.anchor());
        assertEquals(MSISDN_A, evt.anchoredMsisdn());
        assertNull(evt.srcIp(), "a validated call carries no tuple");
        assertEquals(0, evt.srcPort());
        assertFalse(evt.operatorAnchored());
    }

    @Test
    void tokenIdentity_verify_callerTupleOfAnotherSubscriber_isIgnored_tokenNumberIsTrue() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "corr",
                "Bearer " + tokenOfA("ti1", SCOPE_VERIFY), null,
                TUPLE_B_IP, TUPLE_B_PORT, "LTE", null, null, null);

        assertEquals(200, r.getStatus());
        assertTrue(toJsonNode(r.getEntity()).get("devicePhoneNumberVerified").asBoolean(),
                "the token is bound to the requested number; the header tuple must not decide");
        assertTokenAnchoredToA(engine.lastEvent);
        assertEquals(MSISDN_A, engine.lastEvent.claimedMsisdn());
        assertEquals(AccessTech.LTE, engine.lastEvent.accessTech(), "declared bearer stays advisory");
    }

    @Test
    void tokenIdentity_verify_numberOfTheTupleSubscriber_isFalse() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_B, null), "corr",
                "Bearer " + tokenOfA("ti2", SCOPE_VERIFY), null,
                TUPLE_B_IP, TUPLE_B_PORT, null, null, null, null);

        assertEquals(200, r.getStatus());
        assertFalse(toJsonNode(r.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertTokenAnchoredToA(engine.lastEvent);
        assertEquals(MSISDN_B, engine.lastEvent.claimedMsisdn());
    }

    @Test
    void tokenIdentity_verifyHashed_callerTupleIsIgnored() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();

        Response own = resource.verifyV2(new VerifyRequestDto(null, HASH_A), "corr",
                "Bearer " + tokenOfA("ti3", SCOPE_VERIFY), null,
                TUPLE_B_IP, TUPLE_B_PORT, null, null, null, null);
        assertTrue(toJsonNode(own.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertTokenAnchoredToA(engine.lastEvent);

        Response other = resource.verifyV2(
                new VerifyRequestDto(null, RequestValidator.sha256Hex(MSISDN_B)), "corr",
                "Bearer " + tokenOfA("ti4", SCOPE_VERIFY), null,
                TUPLE_B_IP, TUPLE_B_PORT, null, null, null, null);
        assertFalse(toJsonNode(other.getEntity()).get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void tokenIdentity_share_answersTheTokenNumber_neverTheTupleSubscriber() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();

        Response v2 = resource.devicePhoneNumber("corr", "Bearer " + tokenOfA("ti5", SCOPE_SHARE),
                null, TUPLE_B_IP, TUPLE_B_PORT, null);
        assertEquals(200, v2.getStatus());
        assertEquals(MSISDN_A, toJsonNode(v2.getEntity()).get("devicePhoneNumber").asText(),
                "a caller must not read another subscriber's number by naming that subscriber's tuple");
        assertTokenAnchoredToA(engine.lastEvent);
        assertNull(engine.lastEvent.claimedMsisdn(), "number discovery carries no claim");

        Response legacy = resource.retrievePhoneNumber("corr", "Bearer " + tokenOfA("ti6", SCOPE_SHARE),
                null, TUPLE_B_IP, TUPLE_B_PORT, null);
        assertEquals(MSISDN_A, toJsonNode(legacy.getEntity()).get("devicePhoneNumber").asText());
    }

    @Test
    void tokenIdentity_simBasedToken_noTupleAtAll_verifiesOnWifi() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();
        // SIM-based authentication (TS.43): amr [hwk, mno], no cellular bearer, no header.
        String simToken = makeJwt("test-secret", "ti7", SCOPE_VERIFY, null,
                "\"phone_number\":\"" + MSISDN_A + "\",\"amr\":[\"hwk\",\"mno\"]");

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "corr",
                "Bearer " + simToken, null, null, null, null, null, null, null);

        assertEquals(200, r.getStatus());
        assertTrue(toJsonNode(r.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertTokenAnchoredToA(engine.lastEvent);
        assertEquals(AccessTech.WIFI, engine.lastEvent.accessTech());

        // The declared bearer cannot turn a SIM-based token into a cellular one.
        String simToken2 = makeJwt("test-secret", "ti8", SCOPE_SHARE, null,
                "\"phone_number\":\"" + MSISDN_A + "\",\"amr\":[\"hwk\",\"mno\"]");
        Response share = resource.devicePhoneNumber("corr", "Bearer " + simToken2,
                null, null, null, "LTE");
        assertEquals(MSISDN_A, toJsonNode(share.getEntity()).get("devicePhoneNumber").asText());
        assertEquals(AccessTech.WIFI, engine.lastEvent.accessTech());
    }

    @Test
    void tokenIdentity_share_tokenWithoutABoundNumber_403_nothingSubmitted() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();
        String unbound = makeJwt("test-secret", "ti9", SCOPE_SHARE, "mno", null);

        Response r = resource.devicePhoneNumber("corr", "Bearer " + unbound,
                null, TUPLE_B_IP, TUPLE_B_PORT, null);

        assertError(r, 403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
        assertNull(engine.lastEvent, "no subscriber, no network work");
    }

    @Test
    void tokenIdentity_share_failsClosed_onFallbackAndOnAnyOtherNumber() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();
        engine.evidenceFailure = FallbackReason.SIM_SWAP_SUSPECT;
        assertError(resource.devicePhoneNumber("corr", "Bearer " + tokenOfA("ti10", SCOPE_SHARE),
                        null, null, null, null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");

        // An engine answer that is not the token's number is never passed on.
        engine.evidenceFailure = null;
        engine.forcedSubscriber = MSISDN_B;
        assertError(resource.devicePhoneNumber("corr", "Bearer " + tokenOfA("ti11", SCOPE_SHARE),
                        null, null, null, null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
    }

    @Test
    void labMode_stillResolvesTheHeaderTuple_andDefaultsToTheLabBinding() {
        // Validation off: no token to take a subscriber from; the tuple is the lab input.
        SbbLikeEngine engine = new SbbLikeEngine();
        engine.tupleBindings.put(TUPLE_B_IP + ":" + TUPLE_B_PORT, MSISDN_B);
        engine.tupleBindings.put("10.20.30.40:55555", MSISDN_A);
        resource.bootstrap = engine;

        Response header = resource.verifyV2(new VerifyRequestDto(MSISDN_B, null), "lab-1",
                "Bearer lab", "mobile", TUPLE_B_IP, TUPLE_B_PORT, null, null, null, null);
        assertTrue(toJsonNode(header.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertEquals(VerifyRequestEvent.Anchor.NONE, engine.lastEvent.anchor());
        assertNull(engine.lastEvent.anchoredMsisdn());
        assertEquals(TUPLE_B_IP, engine.lastEvent.srcIp());
        assertEquals(40000, engine.lastEvent.srcPort());

        Response dflt = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "lab-2",
                "Bearer lab", "mobile", null, null, null, null, null, null);
        assertTrue(toJsonNode(dflt.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertEquals("10.20.30.40", engine.lastEvent.srcIp());
        assertEquals(55555, engine.lastEvent.srcPort());

        Response share = resource.devicePhoneNumber("lab-3", "Bearer lab", "mobile",
                TUPLE_B_IP, TUPLE_B_PORT, null);
        assertEquals(MSISDN_B, toJsonNode(share.getEntity()).get("devicePhoneNumber").asText());
        assertEquals(VerifyRequestEvent.Anchor.NONE, engine.lastEvent.anchor());
        assertEquals(TUPLE_B_IP, engine.lastEvent.srcIp());
    }

    @Test
    void operatorTokenPath_keepsItsOwnAnchor() {
        enableValidation();
        resource.identityAnchor = new IdentityAnchor() {
            @Override
            public OperatorBinding resolveOperatorToken(String candidate) {
                return new OperatorBinding(MSISDN_A, "655010000000001", "EAP-AKA");
            }

            @Override
            public String extractCandidate(String authorization, String loginHint,
                                           String operatorTokenHeader) {
                return "entitlement-token";
            }
        };
        stub.result = resolved(MSISDN_A);

        Response r = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "corr",
                "Bearer operatortoken:entitlement-token", null, null, null, null, null, null, null);

        assertEquals(200, r.getStatus());
        assertEquals(VerifyRequestEvent.Anchor.OPERATOR_TOKEN, stub.lastEvent.anchor());
        assertEquals(MSISDN_A, stub.lastEvent.anchoredMsisdn());
        assertTrue(stub.lastEvent.operatorAnchored());
        assertEquals(AccessTech.WIFI, stub.lastEvent.accessTech());
    }

    // ---- X-Sas-Risk-Class propagation (F2) ----

    @Test
    void riskClassHeader_flowsIntoEvent_garbageIgnored() {
        stub.result = resolved(MSISDN_A);

        resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "c1", "Bearer lab",
                "mobile", null, null, null, null, "transfer", null);
        assertEquals(et.restlink.sas.fsm.AssurancePolicy.RiskClass.TRANSFER,
                stub.lastEvent.riskClass());

        resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "c2", "Bearer lab",
                "mobile", null, null, null, null, "NOT_A_CLASS", null);
        assertNull(stub.lastEvent.riskClass());

        resource.verifyV2(new VerifyRequestDto(MSISDN_A, null), "c3", "Bearer lab",
                "mobile", null, null, null, null, null, null);
        assertNull(stub.lastEvent.riskClass());
    }

    // ---- F6 on the share surface ----

    @Test
    void share_responseNormalizedE164_andUnresolvableFailsClosed() {
        stub.result = VerifyResult.approved("req-norm", "251911222222",
                AssuranceLevel.HIGH);
        Response r = resource.devicePhoneNumber(
                "corr", "Bearer lab", "mobile", null, null, null);
        JsonNode n = toJsonNode(r.getEntity());
        assertEquals("+251911222222", n.get("devicePhoneNumber").asText());

        stub.result = VerifyResult.fallback("req-none", FallbackReason.NO_BINDING);
        Response err = resource.devicePhoneNumber(
                "corr", "Bearer lab", "mobile", null, null, null);
        assertError(err, 403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK");
    }

    // ---- tenant gate (billing hooks) ----

    @Test
    void unknownApiKey_enforced_answers401OnPrimaryAndAlias() throws Exception {
        stub.result = approveWithAssurance();
        TenantRegistry registry = new TenantRegistry();
        setField(registry, "enforceApiKeys", true);
        setField(registry, "apiKeysRaw", "bankA=key-ok");
        resource.tenants = registry;
        resource.httpHeaders = fixedHeaders("X-Api-Key", "wrong");

        assertError(resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null),
                401, "UNAUTHENTICATED");
        assertError(resource.verify(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null),
                401, "UNAUTHENTICATED");
        assertNull(stub.lastEvent, "gate must fire before any network work");
    }

    @Test
    void quotaExhausted_answers429OnVerifyAndShare() {
        stub.result = approveWithAssurance();
        resource.tenants = new TenantRegistry() {
            @Override
            public boolean checkAndIncrement(String tenantId) {
                return false;
            }
        };

        Response verify = resource.verifyV2(new VerifyRequestDto(MSISDN_A, null),
                "corr", "Bearer lab", "mobile", null, null, null, null, null, null);
        assertEquals(429, verify.getStatus());
        JsonNode n = toJsonNode(verify.getEntity());
        assertEquals(429, n.get("status").asInt());
        assertEquals("QUOTA_EXCEEDED", n.get("code").asText());
        assertTrue(n.get("message").asText().contains("monthly quota exhausted"));

        Response share = resource.retrievePhoneNumber(
                "corr", "Bearer lab", "mobile", null, null, null);
        assertEquals(429, share.getStatus());
        assertEquals("QUOTA_EXCEEDED",
                toJsonNode(share.getEntity()).get("code").asText());
        assertNull(stub.lastEvent, "gate must fire before any network work");
    }

    // ---- helpers ----

    private VerifyResult approveWithAssurance() {
        return VerifyResult.approved("req-approve", MSISDN_A,
                AssuranceLevel.HIGH, 85, 70, "LOGIN",
                new VerifyResult.Factor(1.0, 0.25),
                new VerifyResult.Factor(1.0, 0.30),
                new VerifyResult.Factor(1.0, 0.30),
                new VerifyResult.Factor(0.5, 0.15));
    }

    private VerifyResult resolved(String msisdn) {
        return VerifyResult.approved("req-resolved", msisdn, AssuranceLevel.HIGH);
    }

    private JsonNode verifyToJson(VerifyRequestDto body, String assuranceDetailHeader,
                                  String riskClassHeader) {
        Response r = resource.verifyV2(body, "corr", "Bearer lab", "mobile",
                null, null, null, null, riskClassHeader, assuranceDetailHeader);
        assertEquals(200, r.getStatus());
        return toJsonNode(r.getEntity());
    }

    private JsonNode verifyToJsonAuthz(VerifyRequestDto body, String bearerToken) {
        Response r = resource.verifyV2(body, "corr", "Bearer " + bearerToken, null,
                null, null, null, null, null, null);
        assertEquals(200, r.getStatus());
        return toJsonNode(r.getEntity());
    }

    private JsonNode toJsonNode(Object entity) {
        try {
            return mapper.readTree(mapper.writeValueAsString(entity));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ---- CAMARA NV v1.0.0 (ICM r0.2.1): same decisions, v1 error dialect ----

    private void assertV1Error(Response r, int status, String code, String message) {
        assertError(r, status, code);
        assertEquals(message, toJsonNode(r.getEntity()).get("message").asText());
    }

    @Test
    void v1_verify_sameDecisionAsV2() throws Exception {
        enableValidation();
        stub.result = resolved(MSISDN_A);
        Response match = resource.verifyV1(new VerifyRequestDto(MSISDN_A, null), "corr",
                "Bearer " + makeJwt("test-secret", "v1a", "number-verification:verify",
                        "mobile", "\"phone_number\":\"" + MSISDN_A + "\""),
                null, null, null, null, null, null, null);
        assertEquals(200, match.getStatus());
        assertTrue(toJsonNode(match.getEntity()).get("devicePhoneNumberVerified").asBoolean());
        assertEquals("corr", match.getHeaderString("x-correlator"));

        Response other = resource.verifyV1(new VerifyRequestDto(MSISDN_B, null), "corr",
                "Bearer " + makeJwt("test-secret", "v1b", "number-verification:verify",
                        "mobile", "\"phone_number\":\"" + MSISDN_A + "\""),
                null, null, null, null, null, null, null);
        assertFalse(toJsonNode(other.getEntity()).get("devicePhoneNumberVerified").asBoolean());
    }

    @Test
    void v1_errorDialect_ofTheR13TestPlan() {
        enableValidation();
        stub.result = resolved(MSISDN_A);
        // verify202 / share202: any 401 carries the generic text
        assertV1Error(resource.verifyV1(new VerifyRequestDto(MSISDN_A, null), "corr",
                        "Bearer " + makeJwt("wrong-secret", "v1c", null, "mobile", null),
                        null, null, null, null, null, null, null),
                401, "UNAUTHENTICATED", VerifyResource.V1_MSG_UNAUTHENTICATED);
        // verify201: scope missing
        assertV1Error(resource.verifyV1(new VerifyRequestDto(MSISDN_A, null), "corr",
                        "Bearer " + makeJwt("test-secret", "v1d", "number-verification:device-phone-number:read",
                                "mobile", "\"phone_number\":\"" + MSISDN_A + "\""),
                        null, null, null, null, null, null, null),
                403, "PERMISSION_DENIED", VerifyResource.V1_MSG_PERMISSION_DENIED);
        // verify204: a token bound to no phone number is INVALID_TOKEN_CONTEXT in v1
        assertV1Error(resource.verifyV1(new VerifyRequestDto(MSISDN_A, null), "corr",
                        "Bearer " + makeJwt("test-secret", "v1e", "number-verification:verify", "mobile", null),
                        null, null, null, null, null, null, null),
                403, "INVALID_TOKEN_CONTEXT", VerifyResource.V1_MSG_INVALID_TOKEN_CONTEXT);
        // verify205: not authenticated by the mobile network
        assertV1Error(resource.verifyV1(new VerifyRequestDto(MSISDN_A, null), "corr",
                        "Bearer " + makeJwt("test-secret", "v1f", "number-verification:verify", null,
                                "\"phone_number\":\"" + MSISDN_A + "\""),
                        null, null, null, null, null, null, null),
                403, "NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK", VerifyResource.V1_MSG_NOT_MOBILE);
        // 400s are unchanged (verify200 / verify203)
        assertError(resource.verifyV1(new VerifyRequestDto(null, null), "corr",
                        "Bearer " + makeJwt("test-secret", "v1g", "number-verification:verify",
                                "mobile", "\"phone_number\":\"" + MSISDN_A + "\""),
                        null, null, null, null, null, null, null),
                400, "INVALID_ARGUMENT");
    }

    @Test
    void v1_share_tokenNumber_andInvalidTokenContext() {
        SbbLikeEngine engine = validatedEngineWithTupleOfB();
        Response ok = resource.devicePhoneNumberV1("corr", "Bearer " + tokenOfA("v1h", SCOPE_SHARE),
                null, TUPLE_B_IP, TUPLE_B_PORT, null);
        assertEquals(200, ok.getStatus());
        assertEquals(MSISDN_A, toJsonNode(ok.getEntity()).get("devicePhoneNumber").asText());

        engine.lastEvent = null;
        Response unbound = resource.devicePhoneNumberV1("corr",
                "Bearer " + makeJwt("test-secret", "v1i", SCOPE_SHARE, "mno", null),
                null, TUPLE_B_IP, TUPLE_B_PORT, null);
        assertV1Error(unbound, 403, "INVALID_TOKEN_CONTEXT", VerifyResource.V1_MSG_INVALID_TOKEN_CONTEXT);
        assertNull(engine.lastEvent, "no subscriber, no network work");
    }

    private void assertError(Response r, int status, String code) {
        assertEquals(status, r.getStatus());
        JsonNode n = toJsonNode(r.getEntity());
        assertTrue(n.has("status"), () -> "missing status: " + n);
        assertTrue(n.has("code"), () -> "missing code: " + n);
        assertTrue(n.has("message"), () -> "missing message: " + n);
        assertEquals(status, n.get("status").asInt());
        assertEquals(code, n.get("code").asText());
        assertFalse(n.get("message").asText().isBlank());
    }

    private void enableValidation() {
        try {
            setField(config, "tokenValidationEnabled", true);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static TokenValidator tokenValidatorWith(SasSecurityConfig cfg) {
        TokenValidator v = new TokenValidator();
        try {
            var f = TokenValidator.class.getDeclaredField("config");
            f.setAccessible(true);
            f.set(v, cfg);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        return v;
    }

    private static ReplayGuard replayGuardWith(SasSecurityConfig cfg) {
        ReplayGuard g = new ReplayGuard();
        try {
            var f = ReplayGuard.class.getDeclaredField("config");
            f.setAccessible(true);
            f.set(g, cfg);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        return g;
    }

    private static IdentityAnchor failClosedAnchor() {
        return candidate -> null;
    }

    private static void setField(Object obj, String name, Object value) throws Exception {
        var field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        if (field.getType() == java.util.Optional.class) {
            field.set(obj, java.util.Optional.ofNullable((String) value));
        } else {
            field.set(obj, value);
        }
    }

    /** Minimal container-headers stub carrying exactly one header. */
    private static jakarta.ws.rs.core.HttpHeaders fixedHeaders(String name, String value) {
        return new jakarta.ws.rs.core.HttpHeaders() {
            @Override
            public java.util.List<java.util.Locale> getAcceptableLanguages() {
                return java.util.List.of();
            }

            @Override
            public java.util.List<jakarta.ws.rs.core.MediaType> getAcceptableMediaTypes() {
                return java.util.List.of();
            }

            @Override
            public java.util.Map<String, jakarta.ws.rs.core.Cookie> getCookies() {
                return java.util.Map.of();
            }

            @Override
            public java.util.Date getDate() {
                return null;
            }

            @Override
            public String getHeaderString(String header) {
                return name.equalsIgnoreCase(header) ? value : null;
            }

            @Override
            public java.util.List<String> getRequestHeader(String header) {
                return name.equalsIgnoreCase(header)
                        ? java.util.List.of(value) : java.util.List.of();
            }

            @Override
            public java.util.Locale getLanguage() {
                return null;
            }

            @Override
            public int getLength() {
                return -1;
            }

            @Override
            public jakarta.ws.rs.core.MediaType getMediaType() {
                return null;
            }

            @Override
            public jakarta.ws.rs.core.MultivaluedMap<String, String> getRequestHeaders() {
                var map = new jakarta.ws.rs.core.MultivaluedHashMap<String, String>();
                map.putSingle(name, value);
                return map;
            }
        };
    }

    /**
     * Signed HS256 test token: camaraScope + amr JSON + extra payload claims
     * (e.g. {@code "phone_number":"+251..."}), lifetime exactly at the 300 s
     * cap, unique jti per call.
     */
    private String makeJwt(String secret, String jtiSeed, String scope,
                           String amr, String extraClaimsJson) {
        jtiCounter++;
        long now = System.currentTimeMillis() / 1000L;
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"
                        .getBytes(StandardCharsets.UTF_8));
        StringBuilder p = new StringBuilder();
        p.append("{\"iss\":\"iss1\",\"aud\":\"aud1\"");
        if (scope != null) {
            p.append(",\"scope\":\"").append(scope).append("\"");
        }
        if (extraClaimsJson != null) {
            p.append(",").append(extraClaimsJson);
        }
        p.append(",\"jti\":\"").append(jtiSeed).append('-').append(jtiCounter).append("\"");
        if (amr != null) {
            p.append(",\"amr\":[\"pwd\",\"").append(amr).append("\"]");
        }
        p.append(",\"exp\":").append(now + 300).append(",\"iat\":").append(now).append("}");
        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(p.toString().getBytes(StandardCharsets.UTF_8));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String sig = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal((header + "." + payloadB64)
                            .getBytes(StandardCharsets.UTF_8)));
            return header + "." + payloadB64 + "." + sig;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
