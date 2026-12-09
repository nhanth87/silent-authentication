/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.qrsession;

import et.restlink.sas.api.SasVerifyEngine;
import et.restlink.sas.api.TenantRegistry;
import et.restlink.sas.events.VerifyRequestEvent;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.AssuranceLevel;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerifyResult;
import et.restlink.sas.oauth.AccessTokenService;
import et.restlink.sas.oauth.IdentityAnchor;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;
import et.restlink.sas.subscriber.SubscriberService;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The QR hand-off exists so a desktop login can be proven by a phone. These tests
 * hold the line that makes it safe to ship: <strong>every</strong> outcome the
 * bank can observe is either a verdict the one verify FSM produced, or a refusal.
 * There is no path through this resource that approves on its own.
 */
class QrSessionResourceTest {

    private static final String MSISDN = "+251911111111";

    /** The binding of the lab subscriber — also what an attacker would type. */
    private static final String VICTIM_IP = "10.20.30.40";
    private static final String VICTIM_PORT = "55555";
    /** Where the claiming phone's connection really comes from. */
    private static final String PHONE_IP = "196.188.10.20";
    private static final int PHONE_PORT = 40123;

    private StubBootstrap stub;
    private QrSessionResource resource;
    private SasSecurityConfig config;

    /**
     * An anchor stub that overrides the default methods too.
     *
     * <p>A lambda for {@link IdentityAnchor} implements only
     * {@code resolveOperatorToken}; {@code extractCandidate} stays the interface
     * default and answers null, so a claim carrying an operator token would never
     * reach the operator branch at all. This stub is what actually exercises it.
     */
    static final class StubAnchor implements IdentityAnchor {

        final IdentityAnchor.OperatorBinding binding;
        final java.util.List<String> seen = new java.util.ArrayList<>();

        StubAnchor(IdentityAnchor.OperatorBinding binding) {
            this.binding = binding;
        }

        @Override
        public OperatorBinding resolveOperatorToken(String candidate) {
            seen.add(candidate);
            return binding;
        }

        @Override
        public String extractCandidate(String authorizationHeader, String loginHint,
                                       String operatorTokenHeader) {
            if (authorizationHeader == null || authorizationHeader.isBlank()) {
                return null;
            }
            String value = authorizationHeader.trim();
            if (value.regionMatches(true, 0, "Bearer operatortoken:", 0, 21)) {
                return value.substring(21).trim();
            }
            return null;
        }
    }

    /** Deterministic core: returns a canned verdict and captures what was asked. */
    static class StubBootstrap implements SasVerifyEngine {
        VerifyResult result;
        VerifyRequestEvent lastEvent;
        boolean failWith;

        @Override
        public CompletableFuture<VerifyResult> submit(VerifyRequestEvent evt) {
            lastEvent = evt;
            if (failWith) {
                CompletableFuture<VerifyResult> broken = new CompletableFuture<>();
                broken.completeExceptionally(new IllegalStateException("core down"));
                return broken;
            }
            return CompletableFuture.completedFuture(result);
        }

        @Override
        public void release(String reqId) {
            // no container in unit tests
        }

        @Override
        public SubscriberService subscribers() {
            return null;
        }

        @Override
        public String afId() {
            return "sas-camara";
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        stub = new StubBootstrap();
        stub.result = VerifyResult.approved("req", MSISDN, AssuranceLevel.HIGH);

        config = new SasSecurityConfig();
        setField(config, "tokenValidationEnabled", false);
        setField(config, "hmacSecret", "test-secret");
        setField(config, "expectedIssuer", "iss1");
        setField(config, "expectedAudience", "aud1");
        setField(config, "requiredScopesRaw", "");
        setField(config, "clockSkewSeconds", 30L);
        setField(config, "replayWindowSeconds", 300L);

        resource = new QrSessionResource();
        resource.sessions = new QrSessionStore();
        resource.bootstrap = stub;
        resource.tokenValidator = withConfig(new TokenValidator(), config);
        resource.replayGuard = withConfig(new ReplayGuard(), config);
        resource.accessTokens = new AccessTokenService();
        resource.securityConfig = config;
        resource.identityAnchor = candidate -> null;   // fail-closed: no TS.43 here
        resource.cdr = et.restlink.sas.api.ApiCdrRecorder.NOOP;

        TenantRegistry registry = new TenantRegistry();
        setField(registry, "enforceApiKeys", false);
        setField(registry, "apiKeysRaw", "");
        resource.tenants = registry;
        // the api-key gate is part of the surface now; wire it with the same
        // config object the other collaborators get
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(), config);
        resource.httpHeaders = fixedHeaders("X-Api-Key", null);
    }

    // ---- happy path: the bank opens, the phone claims, the bank polls ----

    @Test
    void claimRunsTheOrdinaryVerifyFsmAndBanksSeeItsVerdict() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(200, claim.getStatus());
        QrSessionRequests.ClaimResponse verdict =
                (QrSessionRequests.ClaimResponse) claim.getEntity();
        assertTrue(verdict.devicePhoneNumberVerified(),
                "an approved FSM verdict must surface as verified");
        assertEquals("RESOLVED", verdict.state());

        assertNotNull(stub.lastEvent, "the claim must go through the verify FSM");
        assertEquals(MSISDN, stub.lastEvent.claimedMsisdn());
        assertEquals(AccessTech.LTE, stub.lastEvent.accessTech());
        assertFalse(stub.lastEvent.operatorAnchored());

        Response status = resource.status(sessionId, null);
        QrSessionRequests.StatusResponse seen =
                (QrSessionRequests.StatusResponse) status.getEntity();
        assertEquals("RESOLVED", seen.state());
        assertTrue(seen.devicePhoneNumberVerified());
        assertEquals("APPROVED", seen.decision());
    }

    @Test
    void pendingSessionIsNotAuthenticated() {
        String sessionId = openSession(MSISDN);

        QrSessionRequests.StatusResponse seen =
                (QrSessionRequests.StatusResponse) resource.status(sessionId, null).getEntity();

        assertEquals("PENDING", seen.state());
        assertNull(seen.devicePhoneNumberVerified(),
                "PENDING must carry no verdict — the bank reads null as 'not yet'");
    }

    // ---- fail-closed: the FSM said no ----

    @Test
    void fallbackFromTheCoreSurfacesAsUnverified() {
        stub.result = VerifyResult.fallback("req", FallbackReason.SIM_SWAP_SUSPECT,
                60, 70, "LOGIN",
                new VerifyResult.Factor(1.0, 0.25), new VerifyResult.Factor(1.0, 0.30),
                new VerifyResult.Factor(0.0, 0.30), new VerifyResult.Factor(1.0, 0.15));
        String sessionId = openSession(MSISDN);

        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                resource.claim(sessionId,
                        new QrSessionRequests.ClaimRequest(null, "NR", null),
                        null, null, "10.20.30.40", "55555", null).getEntity();

        assertFalse(verdict.devicePhoneNumberVerified());
        assertEquals("SIM_SWAP_SUSPECT", verdict.fallbackReason());
    }

    @Test
    void coreFailureFailsClosed() {
        stub.failWith = true;
        String sessionId = openSession(MSISDN);

        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                resource.claim(sessionId,
                        new QrSessionRequests.ClaimRequest(null, "LTE", null),
                        null, null, "10.20.30.40", "55555", null).getEntity();

        assertFalse(verdict.devicePhoneNumberVerified(),
                "a broken core must never read as an approval");
        assertEquals("NETWORK_ERROR", verdict.fallbackReason());
    }

    // ---- refusals ----

    @Test
    void unknownSessionIsNotFound() {
        assertEquals(404, resource.claim("no-such-session",
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null).getStatus());
        assertEquals(404, resource.status("no-such-session", null).getStatus());
        assertNull(stub.lastEvent, "an unknown session must not reach the core");
    }

    @Test
    void expiredSessionIsNotFound() throws Exception {
        String sessionId = openSession(MSISDN);
        // age the session past its budget without waiting two minutes
        resource.sessions.create(new QrSessionStore.QrSession(sessionId, MSISDN,
                "corr", "lab-tenant", System.currentTimeMillis()
                - QrSessionStore.SESSION_TTL_MS - 1));

        assertEquals(404, resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null).getStatus());
        assertNull(stub.lastEvent, "an expired session must not reach the core");
    }

    @Test
    void secondHandsetOnTheSameCodeIsRefused() {
        String sessionId = openSession(MSISDN);
        claimOk(sessionId);

        Response second = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.41", "55556", null);

        assertEquals(409, second.getStatus(),
                "two handsets on one code would make the evidence ambiguous");
    }

    @Test
    void wifiClaimIsRefusedOnTheIpMatchHandOff() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(400, claim.getStatus());
        assertEquals("ACCESS_TECH_NOT_CELLULAR", codeOf(claim));
        assertNull(stub.lastEvent, "a non-cellular bearer must not seed an IP binding");
    }

    @Test
    void fixedAccessClaimIsRefused() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "FIXED", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(400, claim.getStatus());
        assertNull(stub.lastEvent);
    }

    @Test
    void unknownBearerNameIsRefusedRatherThanGuessed() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "HOLOGRAM", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(400, claim.getStatus());
        assertEquals("INVALID_ARGUMENT", codeOf(claim));
        assertNull(stub.lastEvent, "an unparseable declaration must not become a default");
    }

    @Test
    void discoverySessionRequiresThePhoneToSupplyTheNumber() {
        String sessionId = openSession(null);   // discovery variant

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(422, claim.getStatus());
        assertEquals("MISSING_IDENTIFIER", codeOf(claim));
        assertNull(stub.lastEvent);
    }

    @Test
    void discoverySessionProceedsWhenThePhoneSuppliesTheNumber() {
        String sessionId = openSession(null);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(MSISDN, "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(200, claim.getStatus());
        assertEquals(MSISDN, stub.lastEvent.claimedMsisdn());
    }

    @Test
    void operatorTokenIsPassedToTheAnchorWithoutTheSchemePrefix() {
        // The anchor redeems the BARE token at the entitlement server. Re-adding
        // the `operatortoken:` scheme here would send sas-ecs a token it never
        // issued, and every Wi-Fi claim would fail with a bare 401.
        java.util.List<String> seen = new java.util.ArrayList<>();
        resource.identityAnchor = candidate -> {
            seen.add(candidate);
            return new IdentityAnchor.OperatorBinding(MSISDN, "655010000000001", "EAP-AKA");
        };
        String sessionId = openSession(null);   // discovery variant: the token names the number

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", "tk-123"),
                null, null, "192.168.1.55", "55555", null);

        assertEquals(java.util.List.of("tk-123"), seen,
                "the anchor must see the bare token, not operatortoken:tk-123");
        assertEquals(200, claim.getStatus());
        assertEquals(MSISDN, stub.lastEvent.claimedMsisdn(),
                "a redeemed operator token is authoritative for the number");
        assertEquals(AccessTech.WIFI, stub.lastEvent.accessTech());
        assertTrue(stub.lastEvent.operatorAnchored(),
                "the Wi-Fi variant must be marked as operator-anchored");
    }

    @Test
    void aWifiClaimIsAllowedWhenAnOperatorTokenIsPresent() {
        resource.identityAnchor = candidate ->
                new IdentityAnchor.OperatorBinding(MSISDN, "655010000000001", "EAP-AKA");
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", "tk-123"),
                null, null, "192.168.1.55", "55555", null);

        assertEquals(200, claim.getStatus(),
                "the TS.43 path is exactly the Wi-Fi case; the bearer gate must not block it");
    }

    @Test
    void operatorTokenIsRejectedWhenTheAnchorCannotResolveIt() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", "not-a-real-token"),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(401, claim.getStatus());
        assertNull(stub.lastEvent,
                "an unresolved TS.43 token must not reach the verify FSM");
    }

    @Test
    void createRejectsANonE164Number() {
        Response created = resource.create(
                new QrSessionRequests.CreateRequest("0911111111"), "corr", "Bearer lab");

        assertEquals(400, created.getStatus());
        assertEquals("INVALID_ARGUMENT", codeOf(created));
    }

    @Test
    void qrPayloadCarriesOnlyTheOpaqueId() {
        Response created = resource.create(
                new QrSessionRequests.CreateRequest(MSISDN), "corr", "Bearer lab");

        QrSessionRequests.CreateResponse body =
                (QrSessionRequests.CreateResponse) created.getEntity();
        assertNotNull(body.sessionId());
        assertTrue(body.qrPayload().endsWith(body.sessionId()));
        assertFalse(body.qrPayload().contains(MSISDN),
                "the QR image must not leak the number the bank is asking about");
        assertFalse(body.qrPayload().contains("tenant"),
                "the QR image must not leak billing context");
    }

    // ---- who may read or claim a session (found by the live request matrix) ----

    @Test
    void theVerdictIsNotReadableWithoutTheOwningTenantsKey() throws Exception {
        // Enforcement is off in every lab boot, so the gate is exercised here by
        // turning it on for the whole exchange, create included.
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(),
                enforcingConfig("bank-tenant-key"));
        resource.httpHeaders = fixedHeaders("X-Api-Key", "bank-tenant-key");
        String sessionId = openSession(MSISDN);
        claimOk(sessionId);

        resource.httpHeaders = fixedHeaders("X-Api-Key", null);
        Response anonymous = resource.status(sessionId, null);
        assertEquals(401, anonymous.getStatus(),
                "a session id is not a secret: it is rendered on screen and travels in URLs");
        assertEquals("UNAUTHENTICATED", codeOf(anonymous));
    }

    @Test
    void anotherTenantsKeyCannotReadTheVerdict() throws Exception {
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(),
                enforcingConfig("own-key,stranger-key"));
        resource.tenants = twoTenantRegistry();
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        String sessionId = openSession(MSISDN);
        claimOk(sessionId);

        resource.httpHeaders = fixedHeaders("X-Api-Key", "stranger-key");
        Response stranger = resource.status(sessionId, null);
        assertEquals(403, stranger.getStatus(),
                "a valid key from another tenant must not read this session's verdict");
        assertEquals("PERMISSION_DENIED", codeOf(stranger));
    }

    @Test
    void theOwningTenantMayStillReadItsVerdict() throws Exception {
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(),
                enforcingConfig("own-key,stranger-key"));
        resource.tenants = twoTenantRegistry();
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        String sessionId = openSession(MSISDN);
        claimOk(sessionId);

        assertEquals(200, resource.status(sessionId, null).getStatus());
    }

    @Test
    void aStrangerCannotBurnASessionByGuessingItsId() throws Exception {
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(),
                enforcingConfig("own-key,stranger-key"));
        resource.tenants = twoTenantRegistry();
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        String sessionId = openSession(MSISDN);

        resource.httpHeaders = fixedHeaders("X-Api-Key", "stranger-key");
        assertEquals(403, resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null).getStatus());

        // the real phone must still get its turn
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        assertEquals(200, resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null).getStatus(),
                "a refused claim must not have consumed the session");
    }

    @Test
    void theLabProfileStaysOpenSoTheDemoKeepsWorking() throws Exception {
        String sessionId = openSession(MSISDN);
        claimOk(sessionId);
        // enforcement off, as in every lab boot: no key needed
        assertEquals(200, resource.status(sessionId, null).getStatus());
    }

    // ---- a phone may not swap the number the bank asked about ----

    @Test
    void aPhoneCannotSubstituteADifferentNumber() {
        String sessionId = openSession(MSISDN);   // bank asked for MSISDN

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest("+251933333333", "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(422, claim.getStatus());
        assertEquals("MISMATCHING_IDENTIFIER", codeOf(claim));
        assertNull(stub.lastEvent,
                "the session's own number is what gets verified, never the phone's");
    }

    @Test
    void aPhoneMayRepeatTheNumberTheBankAskedAbout() {
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(MSISDN, "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(200, claim.getStatus(), "restating the same number is harmless");
        assertEquals(MSISDN, stub.lastEvent.claimedMsisdn());
    }

    @Test
    void aNumberThatCannotBeNormalisedIsRefusedNotIgnored() {
        String sessionId = openSession(MSISDN);

        // The same value is refused at create(). Silently dropping it here would
        // leave a caller that typed a national number with a 200 and no clue.
        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest("not-a-number", "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(400, claim.getStatus());
        assertEquals("INVALID_ARGUMENT", codeOf(claim));
        assertNull(stub.lastEvent, "a number we could not read must not reach the FSM");
    }

    @Test
    void aDiscoveryClaimAlsoRefusesAnUnreadableNumber() {
        String sessionId = openSession(null);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest("0911111111", "LTE", null),
                null, null, "10.20.30.40", "55555", null);

        assertEquals(400, claim.getStatus());
        assertEquals("INVALID_ARGUMENT", codeOf(claim));
    }

    // ---- a claim understands the same credentials create() does ----

    @Test
    void aClaimPresentingAnOperatorTokenIsNotMistakenForAJwt() {
        StubAnchor anchor = new StubAnchor(
                new IdentityAnchor.OperatorBinding(MSISDN, "655010000000001", "EAP-AKA"));
        resource.identityAnchor = anchor;
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, "Bearer operatortoken:tk-bank", "10.20.30.40", "55555", null);

        assertEquals(java.util.List.of("tk-bank"), anchor.seen,
                "the operator token must be recognised, not parsed as a JWT");
        assertEquals(200, claim.getStatus(),
                "a bank that authenticates both hops the same way must not be told"
                        + " its operator token is a malformed JWT");
    }

    @Test
    void aClaimPresentingAnUnusableOperatorTokenIsRefused() {
        resource.identityAnchor = new StubAnchor(null);
        String sessionId = openSession(MSISDN);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, "Bearer operatortoken:tk-stale", "10.20.30.40", "55555", null);

        assertEquals(401, claim.getStatus());
        assertNull(stub.lastEvent);
    }

    // ---- the claim's tuple is the phone's connection, not what the caller typed ----

    @Test
    void aClaimIsIdentifiedByItsConnectionNotByCallerHeaders() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(false);
        resource.httpRequest = connectionFrom(PHONE_IP, PHONE_PORT);

        // The caller types the victim's binding into the headers. With no edge
        // proxy declared, those headers are just request text.
        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, VICTIM_IP, VICTIM_PORT, null);

        assertEquals(200, claim.getStatus());
        assertEquals(PHONE_IP, stub.lastEvent.srcIp(),
                "the tuple that proves the line is the source of the connection");
        assertEquals(PHONE_PORT, stub.lastEvent.srcPort());
        assertEquals(VerifyRequestEvent.Anchor.NONE, stub.lastEvent.anchor(),
                "an IP-match claim is still resolved, never anchored");
    }

    @Test
    void aClaimWithoutHeadersUsesTheConnectionAndNeverTheLabBinding() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(false);
        resource.httpRequest = connectionFrom(PHONE_IP, PHONE_PORT);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, null, null, null);

        assertEquals(200, claim.getStatus());
        assertEquals(PHONE_IP, stub.lastEvent.srcIp(),
                "outside lab mode nothing may default to the lab subscriber's binding");
        assertEquals(PHONE_PORT, stub.lastEvent.srcPort());
    }

    @Test
    void withoutAUsableTupleTheClaimIsNotApproved() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(false);
        resource.httpRequest = connectionFrom(null, 0);   // no remote address

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, VICTIM_IP, VICTIM_PORT, null);

        assertEquals(200, claim.getStatus());
        QrSessionRequests.ClaimResponse verdict =
                (QrSessionRequests.ClaimResponse) claim.getEntity();
        assertFalse(verdict.devicePhoneNumberVerified(),
                "no tuple, no proof: the claim must fail closed");
        assertEquals(FallbackReason.NO_BINDING.name(), verdict.fallbackReason());
        assertNull(stub.lastEvent,
                "the resolver must not be asked about a tuple nobody observed");

        QrSessionRequests.StatusResponse seen =
                (QrSessionRequests.StatusResponse) resource.status(sessionId, null).getEntity();
        assertEquals("RESOLVED", seen.state());
        assertEquals("FALLBACK", seen.decision());
        assertFalse(seen.devicePhoneNumberVerified());
    }

    @Test
    void aMissingRequestObjectAlsoFailsClosed() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(false);
        resource.httpRequest = null;

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, null, null, null);

        assertEquals(200, claim.getStatus());
        QrSessionRequests.ClaimResponse verdict =
                (QrSessionRequests.ClaimResponse) claim.getEntity();
        assertFalse(verdict.devicePhoneNumberVerified());
        assertEquals(FallbackReason.NO_BINDING.name(), verdict.fallbackReason());
        assertNull(stub.lastEvent);
    }

    @Test
    void anEdgeProxyThatStampsTheTupleIsBelievedWhenTheSwitchSaysSo() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(true);
        // Behind the edge the connection is the proxy's, not the phone's.
        resource.httpRequest = connectionFrom("172.16.0.5", 33000);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, " 196.188.77.7 ", "41000", null);

        assertEquals(200, claim.getStatus());
        assertEquals("196.188.77.7", stub.lastEvent.srcIp(),
                "the edge proxy stamps the post-CGNAT tuple; that is the one to resolve");
        assertEquals(41000, stub.lastEvent.srcPort());
    }

    @Test
    void aStampedTupleWithNoReadablePortCarriesPortZeroNotADefault() throws Exception {
        validatedDeployment(true);
        resource.httpRequest = connectionFrom("172.16.0.5", 33000);

        for (String port : new String[] {"not-a-port", "70000", "-1", "", null}) {
            setField(config, "tokenValidationEnabled", false);
            String sessionId = openSession(MSISDN);
            setField(config, "tokenValidationEnabled", true);

            Response claim = resource.claim(sessionId,
                    new QrSessionRequests.ClaimRequest(null, "LTE", null),
                    null, null, "196.188.77.7", port, null);

            assertEquals(200, claim.getStatus());
            assertEquals("196.188.77.7", stub.lastEvent.srcIp());
            assertEquals(0, stub.lastEvent.srcPort(),
                    "port '" + port + "': an unknown port is 0, as on /authorize —"
                            + " never the lab subscriber's port");
        }
    }

    @Test
    void theSwitchOnButNoStampedHeaderFallsBackToTheConnection() throws Exception {
        String sessionId = openSession(MSISDN);
        validatedDeployment(true);
        resource.httpRequest = connectionFrom(PHONE_IP, PHONE_PORT);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "  ", VICTIM_PORT, null);

        assertEquals(200, claim.getStatus());
        assertEquals(PHONE_IP, stub.lastEvent.srcIp());
        assertEquals(PHONE_PORT, stub.lastEvent.srcPort(),
                "a port header without an address header is not a tuple");
    }

    @Test
    void labModeKeepsTheLabBindingForTheExistingScripts() {
        // Token validation off (the setUp shape): the documented lab default,
        // under the same condition VerifyResource applies it.
        String sessionId = openSession(MSISDN);
        resource.httpRequest = connectionFrom("127.0.0.1", 50000);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, null, null, null);

        assertEquals(200, claim.getStatus());
        assertEquals(VICTIM_IP, stub.lastEvent.srcIp());
        assertEquals(Integer.parseInt(VICTIM_PORT), stub.lastEvent.srcPort());
    }

    @Test
    void labModeStillReadsTheTupleHeaders() {
        String sessionId = openSession(MSISDN);
        resource.httpRequest = connectionFrom("127.0.0.1", 50000);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.41", "55556", null);

        assertEquals(200, claim.getStatus());
        assertEquals("10.20.30.41", stub.lastEvent.srcIp());
        assertEquals(55556, stub.lastEvent.srcPort());
    }

    @Test
    void theOperatorTokenClaimIsProvenByTheTokenNotByATuple() throws Exception {
        resource.identityAnchor = new StubAnchor(
                new IdentityAnchor.OperatorBinding(MSISDN, "655010000000001", "EAP-AKA"));
        String sessionId = openSession(null);
        validatedDeployment(false);
        resource.httpRequest = connectionFrom(null, 0);   // nothing to read, and nothing needed

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", "tk-wifi"),
                null, null, null, null, null);

        assertEquals(200, claim.getStatus());
        assertTrue(((QrSessionRequests.ClaimResponse) claim.getEntity())
                        .devicePhoneNumberVerified(),
                "the Wi-Fi variant never resolved a tuple; a missing one must not block it");
        assertTrue(stub.lastEvent.operatorAnchored());
        assertEquals(AccessTech.WIFI, stub.lastEvent.accessTech());
        assertEquals(MSISDN, stub.lastEvent.claimedMsisdn());
        assertNull(stub.lastEvent.srcIp(),
                "outside lab mode the lab subscriber's binding is not attached to anything");
        assertEquals(0, stub.lastEvent.srcPort());
    }

    @Test
    void theOperatorTokenClaimDoesNotBorrowCallerHeadersEither() throws Exception {
        resource.identityAnchor = new StubAnchor(
                new IdentityAnchor.OperatorBinding(MSISDN, "655010000000001", "EAP-AKA"));
        String sessionId = openSession(null);
        validatedDeployment(false);
        resource.httpRequest = connectionFrom("192.168.1.55", 51000);

        Response claim = resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "WIFI", "tk-wifi"),
                null, null, VICTIM_IP, VICTIM_PORT, null);

        assertEquals(200, claim.getStatus());
        assertTrue(stub.lastEvent.operatorAnchored());
        assertEquals("192.168.1.55", stub.lastEvent.srcIp(),
                "what the audit trail records is the connection, not request text");
        assertEquals(51000, stub.lastEvent.srcPort());
    }

    // ---- helpers ----

    // ---- RFC 10027 §6.1.16: initiation context the phone shows before claiming ----

    private static final com.fasterxml.jackson.databind.ObjectMapper JSON =
            new com.fasterxml.jackson.databind.ObjectMapper();

    private static String json(Object entity) {
        try {
            return JSON.writeValueAsString(entity);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private Response create(String phoneNumber, QrSessionRequests.Initiator initiator) {
        return resource.create(new QrSessionRequests.CreateRequest(phoneNumber, initiator),
                "corr-1", "Bearer lab");
    }

    @Test
    void initiationShowsWhatTheBankSaidAndNothingElse() {
        Response created = create(MSISDN,
                new QrSessionRequests.Initiator("Chrome on Windows", "Addis Ababa"));
        assertEquals(200, created.getStatus());
        String id = ((QrSessionRequests.CreateResponse) created.getEntity()).sessionId();

        Response r = resource.initiation(id, "corr-phone");
        assertEquals(200, r.getStatus());
        QrSessionRequests.InitiationResponse body = (QrSessionRequests.InitiationResponse) r.getEntity();
        assertEquals(id, body.sessionId());
        java.time.Instant createdAt = java.time.Instant.parse(body.createdAt());
        assertTrue(body.createdAt().endsWith("Z"), "RFC 3339 UTC");
        assertTrue(Math.abs(createdAt.toEpochMilli() - System.currentTimeMillis()) < 5_000);
        assertTrue(body.expiresInSeconds() > 0 && body.expiresInSeconds() <= 120);
        assertFalse(body.bindingCodeRequired());
        assertEquals("Chrome on Windows", body.initiator().device());
        assertEquals("Addis Ababa", body.initiator().location());
        assertEquals("corr-1", r.getHeaderString("x-correlator"));

        String wire = json(body);
        assertFalse(wire.contains("251911"), "never the number: " + wire);
        assertFalse(wire.toLowerCase(Locale.ROOT).contains("phone"), wire);
        assertFalse(wire.contains("tenant"), wire);
        assertFalse(wire.contains("erified"), wire);
        assertFalse(wire.contains("\"bindingCode\""), wire);
    }

    @Test
    void initiationOmitsTheInitiatorWhenTheBankSentNone() {
        String id = openSession(MSISDN);
        Response r = resource.initiation(id, null);
        assertEquals(200, r.getStatus());
        assertFalse(json(r.getEntity()).contains("initiator"));

        Response partial = create(MSISDN, new QrSessionRequests.Initiator("Firefox on Linux", null));
        String pid = ((QrSessionRequests.CreateResponse) partial.getEntity()).sessionId();
        String wire = json(resource.initiation(pid, null).getEntity());
        assertTrue(wire.contains("Firefox on Linux"), wire);
        assertFalse(wire.contains("location"), "absent members are omitted: " + wire);
    }

    @Test
    void initiationOfAnUnknownExpiredOrClaimedSessionIsNotFound() {
        Response unknown = resource.initiation("no-such-session", "c");
        assertEquals(404, unknown.getStatus());
        assertEquals("NOT_FOUND", codeOf(unknown));
        assertEquals(resource.status("no-such-session", "c").getStatus(), unknown.getStatus());

        String expired = "expired-session";
        resource.sessions.create(new QrSessionStore.QrSession(expired, MSISDN, "c", "default",
                System.currentTimeMillis() - QrSessionStore.SESSION_TTL_MS - 1));
        assertEquals(404, resource.initiation(expired, null).getStatus());

        String id = openSession(MSISDN);
        claimOk(id);
        Response claimed = resource.initiation(id, null);
        assertEquals(404, claimed.getStatus());
        assertEquals("NOT_FOUND", codeOf(claimed));
    }

    @Test
    void readingTheInitiationChangesNoState() {
        String id = openSession(MSISDN);
        assertEquals(200, resource.initiation(id, null).getStatus());
        assertEquals(200, resource.initiation(id, null).getStatus());
        assertNull(stub.lastEvent, "no verify event");
        claimOk(id);
    }

    @Test
    void aBadInitiatorIsRefused() {
        List<QrSessionRequests.Initiator> bad = List.of(
                new QrSessionRequests.Initiator("", null),
                new QrSessionRequests.Initiator("x".repeat(65), null),
                new QrSessionRequests.Initiator("<script>", null),
                new QrSessionRequests.Initiator("Chrome > Edge", null),
                new QrSessionRequests.Initiator("bell\u0007", null),
                new QrSessionRequests.Initiator(null, "Addis\nAbaba"),
                new QrSessionRequests.Initiator(null, "\u202Eabab sidda"),
                new QrSessionRequests.Initiator("Chrome\u2028on Windows", null),
                new QrSessionRequests.Initiator("Chrome\u2029", null),
                new QrSessionRequests.Initiator("\u2066Chrome\u2069", null),
                new QrSessionRequests.Initiator("\u061CAddis", null),
                new QrSessionRequests.Initiator("\u200EAddis", null),
                new QrSessionRequests.Initiator("\u200FAddis", null),
                new QrSessionRequests.Initiator("Addis\u007F", null),
                new QrSessionRequests.Initiator("Addis\u0085", null),
                new QrSessionRequests.Initiator("lone\uD800", null));
        for (QrSessionRequests.Initiator initiator : bad) {
            Response r = create(MSISDN, initiator);
            assertEquals(400, r.getStatus(), () -> "accepted " + initiator);
            assertEquals("INVALID_ARGUMENT", codeOf(r));
        }
        assertEquals(200, create(MSISDN, new QrSessionRequests.Initiator("x".repeat(64),
                "Bahir Dar, Ethiopia (አማርኛ)")).getStatus());
    }

    @Test
    void theInitiatorRuleIsExactlyThePhoneSdkRule() {
        // Contract C3 as the phone SDKs apply it: only Cc, U+2028/U+2029, the bidi
        // controls and '<' '>' are refused (plus lone surrogates, which the SDKs also
        // refuse); length is 1..64 code points. Anything else the phone can show.
        for (String fine : List.of("   ", "soft\u00ADhyphen", "zero\u200Bwidth", "\uD83D\uDCBB".repeat(64))) {
            assertEquals(200, create(MSISDN, new QrSessionRequests.Initiator(fine, null)).getStatus(),
                    () -> "refused " + fine);
        }
        assertEquals(400, create(MSISDN, new QrSessionRequests.Initiator(
                "\uD83D\uDCBB".repeat(65), null)).getStatus(), "65 code points");
    }

    @Test
    void theInitiationReadPassesTheSameTenantGateAsTheClaim() throws Exception {
        resource.apiKeys = withConfig(new et.restlink.sas.security.ApiKeyAuthenticator(),
                enforcingConfig("own-key,stranger-key"));
        resource.tenants = twoTenantRegistry();
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        String sessionId = openSession(MSISDN);

        resource.httpHeaders = fixedHeaders("X-Api-Key", "stranger-key");
        assertEquals(403, resource.initiation(sessionId, null).getStatus());
        resource.httpHeaders = fixedHeaders("X-Api-Key", null);
        assertEquals(401, resource.initiation(sessionId, null).getStatus());
        resource.httpHeaders = fixedHeaders("X-Api-Key", "own-key");
        assertEquals(200, resource.initiation(sessionId, null).getStatus());
    }

    @Test
    void theCamaraAliasServesTheSameInitiation() {
        String id = openSession(MSISDN);
        CamaraQrInitiationResource alias = new CamaraQrInitiationResource(resource);
        Response r = alias.initiation(id, null);
        assertEquals(200, r.getStatus());
        assertEquals(id, ((QrSessionRequests.InitiationResponse) r.getEntity()).sessionId());
    }

    // ---- RFC 10027 §6.1.17: binding code (number matching) ----

    private QrSessionRequests.CreateResponse createWithCode() {
        Response created = create(MSISDN, null);
        assertEquals(200, created.getStatus());
        return (QrSessionRequests.CreateResponse) created.getEntity();
    }

    private Response claimWithCode(String id, String code) {
        return resource.claim(id, new QrSessionRequests.ClaimRequest(null, "LTE", null, code),
                null, null, "10.20.30.40", "55555", null);
    }

    @Test
    void requiredModeIssuesATwoDigitCodeOutsideThePayload() {
        resource.bindingCodeMode = "required";
        QrSessionRequests.CreateResponse created = createWithCode();
        assertNotNull(created.bindingCode());
        assertTrue(created.bindingCode().matches("[0-9]{2}"), created.bindingCode());
        assertEquals("silentauth://qr-session/" + created.sessionId(), created.qrPayload(),
                "the code is not in the QR payload");

        QrSessionRequests.InitiationResponse init = (QrSessionRequests.InitiationResponse)
                resource.initiation(created.sessionId(), null).getEntity();
        assertTrue(init.bindingCodeRequired());
        assertFalse(json(init).contains("\"bindingCode\""));
        assertFalse(json(resource.status(created.sessionId(), null).getEntity())
                .contains("\"bindingCode\""), "the status read never returns the code");
    }

    @Test
    void aMissingBindingCodeBurnsTheClaimWithoutAVerify() {
        resource.bindingCodeMode = "required";
        String id = createWithCode().sessionId();

        Response r = claimWithCode(id, null);
        assertEquals(200, r.getStatus());
        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse) r.getEntity();
        assertEquals("RESOLVED", verdict.state());
        assertFalse(verdict.devicePhoneNumberVerified());
        assertEquals("BINDING_CODE_MISMATCH", verdict.fallbackReason());
        assertNull(stub.lastEvent, "no verify event, no MAP/Diameter dialog");

        assertEquals(409, claimWithCode(id, "00").getStatus(), "the one-shot gate is consumed");
        QrSessionRequests.StatusResponse status =
                (QrSessionRequests.StatusResponse) resource.status(id, null).getEntity();
        assertFalse(status.devicePhoneNumberVerified());
        assertEquals("BINDING_CODE_MISMATCH", status.fallbackReason());
        assertEquals("FALLBACK", status.decision());
    }

    @Test
    void aWrongBindingCodeIsNotVerified() {
        resource.bindingCodeMode = "required";
        QrSessionRequests.CreateResponse created = createWithCode();
        String wrong = String.format("%02d", (Integer.parseInt(created.bindingCode()) + 1) % 100);

        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                claimWithCode(created.sessionId(), wrong).getEntity();
        assertFalse(verdict.devicePhoneNumberVerified());
        assertEquals("BINDING_CODE_MISMATCH", verdict.fallbackReason());
        assertNull(stub.lastEvent);
    }

    @Test
    void theRightBindingCodeRunsTheOrdinaryVerify() {
        resource.bindingCodeMode = "required";
        QrSessionRequests.CreateResponse created = createWithCode();

        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                claimWithCode(created.sessionId(), created.bindingCode()).getEntity();
        assertTrue(verdict.devicePhoneNumberVerified());
        assertNotNull(stub.lastEvent);
    }

    @Test
    void offModeIssuesNoCodeAndIgnoresOneInTheClaim() {
        resource.bindingCodeMode = "off";
        QrSessionRequests.CreateResponse created = createWithCode();
        assertNull(created.bindingCode());
        assertFalse(json(created).contains("bindingCode"));
        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                claimWithCode(created.sessionId(), "42").getEntity();
        assertTrue(verdict.devicePhoneNumberVerified());
    }

    @Test
    void anUnknownModeFailsClosedToRequired() {
        resource.bindingCodeMode = "sometimes";
        QrSessionRequests.CreateResponse created = createWithCode();
        assertNotNull(created.bindingCode());
        QrSessionRequests.ClaimResponse verdict = (QrSessionRequests.ClaimResponse)
                claimWithCode(created.sessionId(), null).getEntity();
        assertFalse(verdict.devicePhoneNumberVerified());
    }

    // ---- RFC 10027 §6.1.11: per-number create limit ----

    @Test
    void createsPerNumberAreRateLimited() {
        resource.perNumberMax = 2;
        resource.perNumberWindowSeconds = 600;
        assertEquals(200, create(MSISDN, null).getStatus());
        assertEquals(200, create(MSISDN, null).getStatus());
        Response third = create(MSISDN, null);
        assertEquals(429, third.getStatus());
        assertEquals("TOO_MANY_REQUESTS", codeOf(third));
        assertEquals("corr-1", third.getHeaderString("x-correlator"));

        assertEquals(200, create("+251922222222", null).getStatus(), "another number is unaffected");
        for (int i = 0; i < 5; i++) {
            assertEquals(200, create(null, null).getStatus(), "discovery creates are not counted by number");
        }
    }

    /**
     * Switches the resource into the shape every non-lab deployment runs in:
     * token validation on. Called after {@link #openSession}, so the session can
     * still be opened with the lab bearer — the claim itself needs no credential.
     */
    private void validatedDeployment(boolean edgeProxyStampsTuple) throws Exception {
        setField(config, "tokenValidationEnabled", true);
        resource.trustSrcHeader = edgeProxyStampsTuple;
    }

    /**
     * A request whose only readable property is its remote address — the one
     * thing the claim may take from the connection.
     */
    private static io.vertx.core.http.HttpServerRequest connectionFrom(String ip, int port) {
        io.vertx.core.net.SocketAddress remote = ip == null ? null
                : io.vertx.core.net.SocketAddress.inetSocketAddress(port, ip);
        return (io.vertx.core.http.HttpServerRequest) java.lang.reflect.Proxy.newProxyInstance(
                QrSessionResourceTest.class.getClassLoader(),
                new Class<?>[] {io.vertx.core.http.HttpServerRequest.class},
                (proxy, method, args) -> {
                    if ("remoteAddress".equals(method.getName())) {
                        return remote;
                    }
                    throw new UnsupportedOperationException(
                            "the claim may read only the remote address, not "
                                    + method.getName());
                });
    }

    private String openSession(String phoneNumber) {
        Response created = resource.create(
                new QrSessionRequests.CreateRequest(phoneNumber), "corr-1", "Bearer lab");
        assertEquals(200, created.getStatus());
        return ((QrSessionRequests.CreateResponse) created.getEntity()).sessionId();
    }

    private void claimOk(String sessionId) {
        assertEquals(200, resource.claim(sessionId,
                new QrSessionRequests.ClaimRequest(null, "LTE", null),
                null, null, "10.20.30.40", "55555", null).getStatus());
    }

    private static String codeOf(Response response) {
        return ((et.restlink.sas.camara.CamaraErrorInfo) response.getEntity()).code();
    }

    /** Two tenants, so a cross-tenant read can be attempted. */
    private static TenantRegistry twoTenantRegistry() throws Exception {
        TenantRegistry registry = new TenantRegistry();
        setField(registry, "enforceApiKeys", true);
        setField(registry, "apiKeysRaw", "tenant-a=own-key,tenant-b=stranger-key");
        return registry;
    }

    /** A config with {@code sas.security.enforce-api-keys=true} and one key list. */
    private static SasSecurityConfig enforcingConfig(String key) throws Exception {
        SasSecurityConfig config = new SasSecurityConfig();
        setField(config, "enforceApiKeys", true);
        setOptionalField(config, "apiKey", key);
        return config;
    }

    private static <T> T withConfig(T target, SasSecurityConfig config) {
        try {
            var field = target.getClass().getDeclaredField("config");
            field.setAccessible(true);
            field.set(target, config);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return target;
    }

    /** Sets an {@code Optional<String>} config field. */
    private static void setOptionalField(Object obj, String name, String value)
            throws Exception {
        var field = obj.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(obj, java.util.Optional.ofNullable(value));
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
    private static HttpHeaders fixedHeaders(String name, String value) {
        return new HttpHeaders() {
            @Override
            public List<Locale> getAcceptableLanguages() {
                return List.of();
            }

            @Override
            public List<MediaType> getAcceptableMediaTypes() {
                return List.of();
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
            public List<String> getRequestHeader(String header) {
                return name.equalsIgnoreCase(header) && value != null
                        ? List.of(value) : List.of();
            }

            @Override
            public Locale getLanguage() {
                return null;
            }

            @Override
            public int getLength() {
                return -1;
            }

            @Override
            public MediaType getMediaType() {
                return null;
            }

            @Override
            public jakarta.ws.rs.core.MultivaluedMap<String, String> getRequestHeaders() {
                var map = new jakarta.ws.rs.core.MultivaluedHashMap<String, String>();
                if (value != null) {
                    map.putSingle(name, value);
                }
                return map;
            }
        };
    }
}
