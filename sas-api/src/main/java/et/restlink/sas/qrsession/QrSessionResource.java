/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.qrsession;

import et.restlink.sas.api.ApiAudit;
import et.restlink.sas.api.ApiCdrRecorder;
import et.restlink.sas.api.SasVerifyEngine;
import et.restlink.sas.api.TenantRegistry;
import et.restlink.sas.api.dto.VerifyRequestDto;
import et.restlink.sas.camara.CamaraErrorInfo;
import et.restlink.sas.security.ApiKeyAuthenticator;
import et.restlink.sas.events.VerifyRequestEvent;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerifyResult;
import et.restlink.sas.oauth.IdentityAnchor;
import et.restlink.sas.oauth.AccessTokenService;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.RequestValidator;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;

import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;

import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Desktop → phone QR hand-off for CAMARA Number Verification v2.
 *
 * <p><strong>The problem it solves.</strong> A customer who signs in on a desktop
 * has no SIM in that machine, so the IP-match path cannot work there: there is no
 * cellular bearer to attest. The bank shows a QR code, the customer scans it with
 * the phone that <em>does</em> have the SIM, and the phone becomes the device that
 * proves the number. The desktop then polls for the verdict.</p>
 *
 * <p><strong>Three operations</strong> (spec server prefix
 * {@code {apiRoot}/qr-session/v1}):</p>
 * <ul>
 *   <li>{@code POST /qr-session} — the bank backend creates the session and gets
 *       the payload to render. Authenticated with a single-use NV bearer, exactly
 *       like {@code /verify}, so a QR code is never handed out anonymously.</li>
 *   <li>{@code POST /qr-session/{id}/claim} — the phone claims it over the
 *       cellular bearer. This runs the <strong>same</strong>
 *       {@link VerifyRequestEvent} the IP-match path runs, so the verdict comes
 *       from the one FSM, not from a second scoring path.</li>
 *   <li>{@code GET /qr-session/{id}} — the bank polls the verdict. Anything other
 *       than {@code RESOLVED} reads as "not authenticated".</li>
 * </ul>
 *
 * <p><strong>Layer split.</strong> This resource lives in the CAMARA gateway and
 * therefore signals no core network. It submits a
 * {@link VerifyRequestEvent} and reads the verdict back; every subscriber fact
 * still arrives through {@link SasVerifyEngine#subscribers()} → sas-ecs. Adding
 * a QR code does not widen what the gateway can see (layered ADR D3/D7, gate H25).</p>
 *
 * <p><strong>Source address.</strong> The claim is sent by the phone, so the
 * tuple that proves the line is the source of that HTTP connection — the
 * post-CGNAT address and port the network sees, exactly as on
 * {@code GET /authorize}. {@code X-Sas-Src-Ip} / {@code X-Sas-Src-Port} are read
 * only when {@code sas.oauth.authorize.trust-src-header=true}, i.e. behind an
 * edge proxy we operate that overwrites them; believed otherwise, they would let
 * any caller claim any subscriber's binding. Lab mode (token validation off)
 * keeps the header tuple and the lab subscriber's binding as its default, under
 * the condition {@code VerifyResource} uses for the same thing.</p>
 *
 * <p><strong>Privacy.</strong> The claim response carries a verdict, never a
 * number: the MSISDN is known to the bank (it supplied it) and to sas-ecs, and
 * stops there. Logs mask it.</p>
 *
 * <p><strong>Fail-closed.</strong> A missing session, an expired budget, a second
 * claimant, a bearer that declares itself non-cellular, or an FSM that fails all
 * answer "not authenticated". There is no path here that approves a login the
 * verifier did not approve.</p>
 */
@Path("/qr-session/v1")
public class QrSessionResource {

    private static final Logger LOG = LogManager.getLogger(QrSessionResource.class);

    /**
     * Budget for the FSM call made by a claim. Slightly above the SAS total
     * ({@code SasTimeouts}, 3 s) so the FSM's own verdict wins over this timeout;
     * a claim that outruns it is reported as unverified rather than left hanging.
     */
    private static final long CLAIM_AWAIT_MS = 5_000L;

    private static final String CODE_INVALID_ARGUMENT = "INVALID_ARGUMENT";
    private static final String CODE_UNAUTHENTICATED = "UNAUTHENTICATED";
    private static final String CODE_PERMISSION_DENIED = "PERMISSION_DENIED";
    private static final String CODE_NOT_FOUND = "NOT_FOUND";
    private static final String CODE_CONFLICT = "ALREADY_CLAIMED";
    private static final String CODE_NOT_CELLULAR = "ACCESS_TECH_NOT_CELLULAR";
    private static final String CODE_QUOTA_EXCEEDED = "QUOTA_EXCEEDED";
    /**
     * Per-number create limit. CAMARA Commonalities 0.9.0 ({@code CAMARA_common.yaml},
     * {@code components.responses.Generic429}) keeps {@code QUOTA_EXCEEDED} for a
     * business quota (the tenant quota above) and {@code TOO_MANY_REQUESTS} for
     * "rate or spike arrest limits": a per-number window is a rate limit.
     */
    private static final String CODE_TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS";

    /** Longest initiator member, in code points (contract C3). */
    static final int INITIATOR_MAX_LENGTH = 64;

    private static final SecureRandom BINDING_CODES = new SecureRandom();
    private static final String CODE_MISMATCHING = "MISMATCHING_IDENTIFIER";

    /**
     * Lab mode only (token validation off): the session tuple of the lab
     * subscriber's binding, used when the caller sends no {@code X-Sas-Src-Ip} /
     * {@code X-Sas-Src-Port}. Same values and same gate as {@code VerifyResource}.
     */
    private static final String LAB_DEFAULT_SRC_IP = "10.20.30.40";
    private static final int LAB_DEFAULT_SRC_PORT = 55555;

    /**
     * A port nobody observed. It is passed on as {@code /authorize} passes it on,
     * and never replaced by a default: the exposure contract wants a port in
     * 1..65535 ({@code sas-subscriber-exposure-v1.yaml}, {@code UeIdReq.portNumber}
     * — the CGNAT invariant, address + port + time), so the resolver refuses the
     * incomplete tuple and the claim falls back.
     */
    private static final int PORT_UNKNOWN = 0;

    @Inject
    QrSessionStore sessions;

    @Inject
    SasVerifyEngine bootstrap;

    @Inject
    TokenValidator tokenValidator;

    @Inject
    ReplayGuard replayGuard;

    @Inject
    AccessTokenService accessTokens;

    @Inject
    SasSecurityConfig securityConfig;

    @Inject
    IdentityAnchor identityAnchor;

    @Inject
    TenantRegistry tenants = new TenantRegistry();

    @Inject
    ApiKeyAuthenticator apiKeys = new ApiKeyAuthenticator();

    @Inject
    HttpHeaders httpHeaders;

    @Inject
    ApiCdrRecorder cdr = ApiCdrRecorder.NOOP;

    /**
     * The request as the server received it — read for one thing only, the
     * remote address and port of the phone's connection.
     */
    @Inject
    HttpServerRequest httpRequest;

    /**
     * The switch that governs {@code GET /authorize}, with the same meaning here:
     * an edge proxy we operate overwrites {@code X-Sas-Src-Ip} / {@code X-Sas-Src-Port}
     * with the post-CGNAT tuple. Off, those headers are whatever the caller typed.
     */
    @Inject
    @ConfigProperty(name = "sas.oauth.authorize.trust-src-header", defaultValue = "false")
    boolean trustSrcHeader;

    /**
     * {@code off} | {@code required} — RFC 10027 §6.1.17 request binding with
     * out-of-band data (number matching). {@code required}: the create response
     * carries a two-digit code the desktop shows; the claim must repeat it or the
     * hand-off is burnt unverified. Anything but {@code off} reads as
     * {@code required} (fail closed). Lab: off. Production: required (PRO-42).
     * The initializer only serves instances built without CDI (unit tests).
     */
    @Inject
    @ConfigProperty(name = "sas.qr.binding-code.mode", defaultValue = "required")
    String bindingCodeMode = "off";

    /** RFC 10027 §6.1.11: at most this many creates per claimed number per window. */
    @Inject
    @ConfigProperty(name = "sas.qr.create.per-number.max", defaultValue = "5")
    int perNumberMax = 5;

    @Inject
    @ConfigProperty(name = "sas.qr.create.per-number.window-seconds", defaultValue = "600")
    long perNumberWindowSeconds = 600L;

    private boolean bindingCodeRequired() {
        return bindingCodeMode == null
                || !"off".equals(bindingCodeMode.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Answers {@code null} when the caller may act on this session, or the error
     * it must get instead.
     *
     * <p><strong>Why a QR session needs a credential at all.</strong> Its id is a
     * 122-bit UUID, but it is not a secret: it is rendered on the customer's
     * screen, it travels in a URL, and URLs end up in proxy logs, browser
     * history and referrers. An unauthenticated read would turn any of those
     * into a way to learn whether a given bank login succeeded — which is
     * exactly the answer an attacker wants. So the two operations that reveal a
     * verdict ({@code GET /{id}}, and the claim) require the tenant that opened
     * the session.</p>
     *
     * <p>The NV bearer cannot serve here: it is single-use and already spent at
     * {@code POST /qr-session/v1}. The tenant API key is the credential both
     * hops can carry.</p>
     *
     * <p>Under {@code sas.security.enforce-api-keys=false} (lab) this is a no-op,
     * exactly as at {@code /session-tuple} — the lab profile accepts no auth by
     * design and the prod profile refuses to boot in that shape (PRO-31).</p>
     */
    private Response requireSessionTenant(QrSessionStore.QrSession session) {
        String key = apiKeyHeader();
        String rejection = apiKeys.validate(key);
        if (rejection != null) {
            return error(401, CODE_UNAUTHENTICATED, rejection, session.correlator());
        }
        TenantRegistry.TenantInfo tenant = tenants.resolve(key);
        if (tenant == null || !tenant.tenantId().equals(session.tenantId())) {
            LOG.warn("[SAS] /qr-session session={} refused — not the owning tenant",
                    session.sessionId());
            return error(403, CODE_PERMISSION_DENIED,
                    "this QR session belongs to another tenant", session.correlator());
        }
        return null;
    }

    // ------------------------------------------------------------------ create

    /** Bank backend opens a hand-off and receives the payload to render. */
    @POST
    @Path("")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response create(QrSessionRequests.CreateRequest body,
                           @HeaderParam("x-correlator") String xCorrelator,
                           @HeaderParam("Authorization") String authorization) {
        String correlator = xCorrelator == null ? "" : xCorrelator;
        ApiAudit audit = ApiAudit.start("QRSESSION", "QRSESSION", correlator)
                .detail("action", "create");

        String claimed = null;
        String phoneNumber = body == null ? null : trimToNull(body.phoneNumber());
        if (phoneNumber != null) {
            claimed = PhoneNumberNormalizer.toE164(phoneNumber).orElse(null);
            if (claimed == null) {
                audit.complete(400, CODE_INVALID_ARGUMENT);
                return error(400, CODE_INVALID_ARGUMENT,
                        "phoneNumber must be E.164 (+<digits>)", correlator);
            }
            audit.msisdn(mask(claimed));
        }
        QrSessionRequests.Initiator initiator = body == null ? null : body.initiator();
        String initiatorError = initiatorError(initiator);
        if (initiatorError != null) {
            audit.complete(400, CODE_INVALID_ARGUMENT);
            return error(400, CODE_INVALID_ARGUMENT, initiatorError, correlator);
        }
        if (initiator != null && initiator.device() == null && initiator.location() == null) {
            initiator = null;   // {} says nothing: the initiation read omits it
        }

        // Same precedence as /verify: a GSMA TS.43 operator token is checked first,
        // because `operatortoken:<tk>` is not a JWT and would otherwise be read as
        // a malformed bearer. The Wi-Fi variant authenticates the bank session this
        // way; the cellular variant uses an ordinary NV bearer.
        String operatorCandidate = identityAnchor.extractCandidate(authorization, null, null);
        IdentityAnchor.OperatorBinding bankBinding = null;
        String tokenKey = null;
        if (operatorCandidate != null) {
            bankBinding = identityAnchor.resolveOperatorToken(operatorCandidate);
            if (bankBinding == null || bankBinding.msisdn() == null
                    || bankBinding.msisdn().isBlank()) {
                audit.complete(401, CODE_UNAUTHENTICATED);
                return error(401, CODE_UNAUTHENTICATED,
                        "operator token is invalid, expired or already used", correlator);
            }
            // The operator token is authoritative on this path, so a body number
            // that disagrees with it is a caller bug, not something to compare.
            if (claimed != null) {
                String bound = PhoneNumberNormalizer.toE164(bankBinding.msisdn()).orElse(null);
                if (!claimed.equals(bound)) {
                    audit.complete(422, "UNNECESSARY_IDENTIFIER");
                    return error(422, "UNNECESSARY_IDENTIFIER",
                            "the operator token already identifies the subscriber; "
                                    + "do not also state a number", correlator);
                }
            }
            claimed = PhoneNumberNormalizer.toE164(bankBinding.msisdn()).orElse(null);
        }

        if (bankBinding == null) {
            TokenValidator.DetailedAuth auth = tokenValidator.validateDetailed(authorization);
            if (!auth.ok()) {
                audit.complete(401, CODE_UNAUTHENTICATED);
                return error(401, CODE_UNAUTHENTICATED, auth.error(), correlator);
            }
            tokenKey = auth.tokenKey();

            if (securityConfig.tokenValidationEnabled()) {
                if (!TokenValidator.hasScope(auth.scopes(),
                        TokenValidator.SCOPE_NUMBER_VERIFICATION_VERIFY)) {
                    audit.complete(403, CODE_PERMISSION_DENIED);
                    return error(403, CODE_PERMISSION_DENIED,
                            "missing required scope: "
                                    + TokenValidator.SCOPE_NUMBER_VERIFICATION_VERIFY,
                            correlator);
                }
                if (replayGuard.isConsumed(tokenKey) || accessTokens.isConsumed(tokenKey)) {
                    audit.complete(401, CODE_UNAUTHENTICATED);
                    return error(401, CODE_UNAUTHENTICATED, "token already used (single-use)",
                            correlator);
                }
                String replayError = replayGuard.checkReplay(tokenKey, correlator);
                if (replayError != null) {
                    audit.complete(401, CODE_UNAUTHENTICATED);
                    return error(401, CODE_UNAUTHENTICATED, replayError, correlator);
                }
            }
        }

        TenantRegistry.TenantInfo tenant = tenants.resolve(apiKeyHeader());
        if (tenant == null) {
            audit.complete(401, CODE_UNAUTHENTICATED);
            return error(401, CODE_UNAUTHENTICATED, "unknown X-Api-Key (no tenant)", correlator);
        }
        // RFC 10027 §6.1.11: bound how often one number can be pushed a login
        // prompt. Checked before the tenant quota so a refused create costs the
        // bank nothing. Discovery creates name no number and are not counted.
        if (claimed != null && !sessions.admitCreate(claimed, System.currentTimeMillis(),
                perNumberMax, perNumberWindowSeconds * 1000L)) {
            audit.complete(429, CODE_TOO_MANY_REQUESTS);
            LOG.warn("[SAS] /qr-session create refused — per-number limit for {}", mask(claimed));
            return error(429, CODE_TOO_MANY_REQUESTS,
                    "too many QR sessions for this phone number; retry later", correlator);
        }
        if (!tenants.checkAndIncrement(tenant.tenantId())) {
            audit.complete(429, CODE_QUOTA_EXCEEDED);
            return error(429, CODE_QUOTA_EXCEEDED,
                    "monthly quota exhausted for tenant " + tenant.tenantId(), correlator);
        }
        audit.tenant(tenant.tenantId());

        String sessionId = UUID.randomUUID().toString();
        // Two decimal digits from SecureRandom: one guess in 100 per session, and the
        // one-shot claim gate allows one guess (RFC 10027 §6.1.17).
        String bindingCode = bindingCodeRequired()
                ? String.format(Locale.ROOT, "%02d", BINDING_CODES.nextInt(100))
                : null;
        sessions.create(new QrSessionStore.QrSession(sessionId, claimed, correlator,
                tenant.tenantId(), System.currentTimeMillis(), initiator, bindingCode));
        sessions.sweep(System.currentTimeMillis());

        // The payload carries only the opaque id: the phone cannot read the bank
        // session, the claimed number, or anything else from the QR image.
        String payload = "silentauth://qr-session/" + sessionId;
        long expiresInSeconds = QrSessionStore.SESSION_TTL_MS / 1000L;

        // The creating token has now driven one completed call.
        if (securityConfig.tokenValidationEnabled()) {
            replayGuard.consume(tokenKey);
            accessTokens.markConsumed(tokenKey);
        }

        audit.detail("sessionId", sessionId);
        LOG.info("[SAS] /qr-session created session={} tenant={} claimed={}",
                sessionId, tenant.tenantId(), claimed == null ? "discovery" : mask(claimed));
        cdr.record(audit.complete(200, null));
        // The binding code is returned to the bank for the desktop to show; it is
        // NOT in the payload, so a photographed QR code does not carry it.
        return Response.ok(new QrSessionRequests.CreateResponse(sessionId, payload,
                        expiresInSeconds, bindingCode))
                .header("x-correlator", correlator)
                .build();
    }

    // ------------------------------------------------------------------- claim

    /**
     * The phone claims the hand-off. Runs the ordinary verify FSM — this endpoint
     * adds a delivery mechanism, never a second way to be approved.
     */
    @POST
    @Path("/{id}/claim")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response claim(@PathParam("id") String sessionId,
                          QrSessionRequests.ClaimRequest body,
                          @HeaderParam("x-correlator") String xCorrelator,
                          @HeaderParam("Authorization") String authorization,
                          @HeaderParam("X-Sas-Src-Ip") String srcIpHeader,
                          @HeaderParam("X-Sas-Src-Port") String srcPortHeader,
                          @HeaderParam("X-Sas-Risk-Class") String riskClassHeader) {
        long now = System.currentTimeMillis();
        QrSessionStore.QrSession session = sessions.get(sessionId, now).orElse(null);
        if (session == null) {
            return error(404, CODE_NOT_FOUND,
                    "qr session not found or expired", correlatorOf(xCorrelator));
        }
        String correlator = session.correlator();

        // Before the claim gate, so a stranger cannot burn a session by guessing
        // nothing but the id: consuming it would deny the real phone its turn.
        Response tenantRefusal = requireSessionTenant(session);
        if (tenantRefusal != null) {
            return tenantRefusal;
        }

        ApiAudit audit = ApiAudit.start("QRSESSION", "QRSESSION", correlator)
                .detail("action", "claim")
                .detail("sessionId", sessionId);

        if (!sessions.beginClaim(sessionId)) {
            // Second handset on the same code: the bank cannot tell which one the
            // evidence belonged to, so neither may be authenticated.
            audit.detail("reason", "ALREADY_CLAIMED");
            LOG.warn("[SAS] /qr-session claim session={} refused — already claimed", sessionId);
            cdr.record(audit.complete(409, CODE_CONFLICT));
            return error(409, CODE_CONFLICT,
                    "this QR session was already claimed", correlator);
        }

        // RFC 10027 §6.1.17: the person types the code the desktop shows. Without
        // it, or with a wrong one, the claim is spent (one guess per session) and
        // nothing reaches the FSM: no verify event, no MAP/Diameter dialog, and an
        // operator token in the body is not redeemed.
        if (session.bindingCode() != null
                && !bindingCodeMatches(session.bindingCode(), body == null ? null : body.bindingCode())) {
            QrSessionStore.Verdict refused = new QrSessionStore.Verdict(false,
                    FallbackReason.BINDING_CODE_MISMATCH.name(), "FALLBACK");
            sessions.resolve(sessionId, refused, System.currentTimeMillis());
            audit.detail("reason", FallbackReason.BINDING_CODE_MISMATCH.name());
            audit.detail("verified", false);
            LOG.warn("[SAS] /qr-session claim session={} — binding code missing or wrong",
                    sessionId);
            cdr.record(audit.complete(200, refused.fallbackReason()));
            return Response.ok(new QrSessionRequests.ClaimResponse(sessionId, "RESOLVED",
                            false, refused.fallbackReason()))
                    .header("x-correlator", correlator)
                    .build();
        }

        // Wi-Fi variant first: the phone proves the SIM with a GSMA TS.43 temporary
        // token that sas-ecs redeems. That proof is cryptographic, not positional,
        // so the bearer gate below does not apply to it — and it must be evaluated
        // first, because this path legitimately declares WIFI.
        String operatorToken = body == null ? null : trimToNull(body.operatorToken());
        IdentityAnchor.OperatorBinding binding = null;
        if (operatorToken != null) {
            // The anchor takes the BARE token: it is what sas-ecs redeems. The
            // `operatortoken:` scheme belongs to the wire form the anchor strips
            // for us, so re-adding it here would send the entitlement server a
            // token it has never issued.
            binding = identityAnchor.resolveOperatorToken(operatorToken);
            if (binding == null || binding.msisdn() == null || binding.msisdn().isBlank()) {
                audit.detail("reason", "OPERATOR_TOKEN_REJECTED");
                cdr.record(audit.complete(401, CODE_UNAUTHENTICATED));
                return error(401, CODE_UNAUTHENTICATED,
                        "operator token is invalid, expired or already used", correlator);
            }
        }

        // Bearer declaration: advisory, exclusion-only (gate H22). Without an
        // operator token a phone that says it is on Wi-Fi cannot produce an
        // IP-match binding, so refuse it rather than let it seed one.
        AccessTech declared = parseAccessTech(body == null ? null : body.accessTech());
        if (declared == null && body != null && body.accessTech() != null
                && !body.accessTech().isBlank()) {
            // Declared something outside the contract: refuse rather than guess a
            // bearer, exactly as /session-tuple does.
            audit.detail("reason", CODE_INVALID_ARGUMENT);
            cdr.record(audit.complete(400, CODE_INVALID_ARGUMENT));
            return error(400, CODE_INVALID_ARGUMENT,
                    "accessTech must be one of GS_2G3G, LTE, NR, WIFI or FIXED", correlator);
        }
        if (binding == null && declared == AccessTech.WIFI) {  // also covers FIXED
            audit.detail("reason", CODE_NOT_CELLULAR);
            cdr.record(audit.complete(400, CODE_NOT_CELLULAR));
            return error(400, CODE_NOT_CELLULAR,
                    "this hand-off needs a cellular bearer; the device reports " + declared
                            + ". Use the TS.43 operator-token path instead.", correlator);
        }

        String claimed = session.claimedMsisdn();
        if (binding != null) {
            claimed = PhoneNumberNormalizer.toE164(binding.msisdn()).orElse(null);
            if (claimed == null) {
                cdr.record(audit.complete(401, CODE_UNAUTHENTICATED));
                return error(401, CODE_UNAUTHENTICATED,
                        "operator token binding is not a valid E.164 number", correlator);
            }
        } else {
            // Discovery variant: the phone states which number it wants proven.
            // Specific-number variant: it may repeat the number, but it may not
            // swap it. Silently verifying the bank's number and handing that
            // verdict to a phone that asked about another one would let an SDK
            // report "your number is verified" about the wrong number.
            String phone = body == null ? null : trimToNull(body.msisdn());
            String stated = null;
            if (phone != null) {
                stated = PhoneNumberNormalizer.toE164(phone).orElse(null);
                if (stated == null) {
                    // Never ignore a number we could not read: on a
                    // specific-number session it would be silently dropped and
                    // the caller would learn nothing, while the same value at
                    // create() is refused outright.
                    audit.detail("reason", CODE_INVALID_ARGUMENT);
                    cdr.record(audit.complete(400, CODE_INVALID_ARGUMENT));
                    return error(400, CODE_INVALID_ARGUMENT,
                            "msisdn must be E.164 (+<digits>)", correlator);
                }
            }
            if (claimed == null) {
                claimed = stated;
                if (claimed == null) {
                    cdr.record(audit.complete(422, "MISSING_IDENTIFIER"));
                    return error(422, "MISSING_IDENTIFIER",
                            "this session was opened for number discovery; the phone must"
                                    + " supply msisdn (or an operatorToken)", correlator);
                }
            } else if (stated != null && !stated.equals(claimed)) {
                audit.detail("reason", CODE_MISMATCHING);
                cdr.record(audit.complete(422, CODE_MISMATCHING));
                return error(422, CODE_MISMATCHING,
                        "this session is open for a different number; the phone may not"
                                + " substitute one", correlator);
            }
        }
        audit.msisdn(mask(claimed));

        // The bank session was authenticated at create time, so the claim does
        // not need a credential — but if one is presented it must be understood,
        // with the same precedence create() uses. Reading `operatortoken:<tk>`
        // as a JWT would answer a perfectly valid caller with "malformed JWT",
        // which is what the bank would see if it authenticated both hops the
        // same way.
        if (authorization != null && !authorization.isBlank()) {
            String operatorCandidate = identityAnchor.extractCandidate(authorization, null, null);
            if (operatorCandidate != null) {
                IdentityAnchor.OperatorBinding presented =
                        identityAnchor.resolveOperatorToken(operatorCandidate);
                if (presented == null) {
                    audit.detail("reason", "OPERATOR_TOKEN_REJECTED");
                    cdr.record(audit.complete(401, CODE_UNAUTHENTICATED));
                    return error(401, CODE_UNAUTHENTICATED,
                            "operator token is invalid, expired or already used", correlator);
                }
            } else if (securityConfig.tokenValidationEnabled()) {
                TokenValidator.DetailedAuth auth =
                        tokenValidator.validateDetailed(authorization);
                if (!auth.ok()) {
                    cdr.record(audit.complete(401, CODE_UNAUTHENTICATED));
                    return error(401, CODE_UNAUTHENTICATED, auth.error(), correlator);
                }
            }
        }

        long ts = System.currentTimeMillis();
        String tsError = replayGuard.checkTimestamp(ts);
        if (tsError != null) {
            cdr.record(audit.complete(400, CODE_INVALID_ARGUMENT));
            return error(400, CODE_INVALID_ARGUMENT, tsError, correlator);
        }

        AccessTech accessTech = binding != null ? AccessTech.WIFI
                : (declared == null ? AccessTech.GS_2G3G : declared);
        String reqId = "qr-" + UUID.randomUUID();

        Tuple tuple = claimTuple(srcIpHeader, srcPortHeader);
        QrSessionStore.Verdict verdict;
        if (tuple == null && binding == null) {
            // IP-match with nothing to match: no header an edge proxy stamped and
            // no readable connection source. The resolver is not asked about a
            // tuple nobody observed; the answer is the one the FSM gives for
            // zero bindings (FallbackReason.NO_BINDING), and the bank falls back.
            audit.detail("reason", "NO_SOURCE_TUPLE");
            LOG.warn("[SAS] /qr-session claim session={} reqId={} has no usable source tuple"
                    + " — failing closed", sessionId, reqId);
            verdict = new QrSessionStore.Verdict(false, FallbackReason.NO_BINDING.name(),
                    "FALLBACK");
        } else {
            // The operator-token variant never resolves a tuple (the redeemed
            // token is the proof), so a missing one does not block it.
            VerifyRequestEvent event = new VerifyRequestEvent(reqId,
                    tuple == null ? null : tuple.ip(),
                    tuple == null ? PORT_UNKNOWN : tuple.port(), ts,
                    claimed, binding == null ? null : binding.imsi(), accessTech,
                    VerifyRequestDto.parse(riskClassHeader), session.tenantId(),
                    binding != null);
            verdict = runVerdict(event, reqId);
        }
        sessions.resolve(sessionId, verdict, System.currentTimeMillis());

        audit.detail("verified", verdict.verified());
        LOG.info("[SAS] /qr-session claim session={} reqId={} verified={} fallback={}",
                sessionId, reqId, verdict.verified(), verdict.fallbackReason());
        cdr.record(audit.complete(200, verdict.fallbackReason()));
        return Response.ok(new QrSessionRequests.ClaimResponse(sessionId, "RESOLVED",
                        verdict.verified(), verdict.fallbackReason()))
                .header("x-correlator", correlator)
                .build();
    }

    // ------------------------------------------------------------------- status

    /** The bank polls for the verdict. Not {@code RESOLVED} means not authenticated. */
    @GET
    @Path("/{id}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response status(@PathParam("id") String sessionId,
                           @HeaderParam("x-correlator") String xCorrelator) {
        long now = System.currentTimeMillis();
        QrSessionStore.QrSession session = sessions.get(sessionId, now).orElse(null);
        if (session == null) {
            return error(404, CODE_NOT_FOUND,
                    "qr session not found or expired", correlatorOf(xCorrelator));
        }
        Response tenantRefusal = requireSessionTenant(session);
        if (tenantRefusal != null) {
            return tenantRefusal;
        }
        String correlator = session.correlator();
        QrSessionStore.State state = sessions.state(session, now);
        Optional<QrSessionStore.Verdict> verdict = state == QrSessionStore.State.RESOLVED
                ? sessions.verdict(sessionId)
                : Optional.empty();

        long expiresInSeconds = Math.max(0L,
                (QrSessionStore.SESSION_TTL_MS - (now - session.createdAtMs())) / 1000L);

        return Response.ok(new QrSessionRequests.StatusResponse(sessionId, state.name(),
                        verdict.map(QrSessionStore.Verdict::verified).orElse(null),
                        verdict.map(QrSessionStore.Verdict::fallbackReason).orElse(null),
                        verdict.map(QrSessionStore.Verdict::decision).orElse(null),
                        expiresInSeconds))
                .header("x-correlator", correlator)
                .build();
    }

    // -------------------------------------------------------------- initiation

    /**
     * What the phone shows before the person agrees to claim (RFC 10027 §6.1.16,
     * request initiation verification): when the login was started, how long is
     * left, what the bank said about the desktop, and whether a binding code must
     * be typed. Like the claim it takes no {@code Authorization} — the phone holds
     * only the id — and it passes the same tenant gate the claim passes.
     *
     * <p>Read-only: it opens no claim gate and submits nothing. It never returns
     * the number, the tenant, a verdict or the binding code. A session that is
     * unknown, expired or already claimed answers {@code 404} exactly as the status
     * read does for an unknown one — there is nothing left to approve.</p>
     */
    @GET
    @Path("/{id}/initiation")
    @Produces(MediaType.APPLICATION_JSON)
    public Response initiation(@PathParam("id") String sessionId,
                               @HeaderParam("x-correlator") String xCorrelator) {
        long now = System.currentTimeMillis();
        QrSessionStore.QrSession session = sessions.get(sessionId, now).orElse(null);
        if (session == null || sessions.claimed(sessionId)) {
            return error(404, CODE_NOT_FOUND,
                    "qr session not found or expired", correlatorOf(xCorrelator));
        }
        Response tenantRefusal = requireSessionTenant(session);
        if (tenantRefusal != null) {
            return tenantRefusal;
        }
        long expiresInSeconds = Math.max(0L,
                (QrSessionStore.SESSION_TTL_MS - (now - session.createdAtMs())) / 1000L);
        String createdAt = Instant.ofEpochMilli(session.createdAtMs())
                .truncatedTo(ChronoUnit.SECONDS).toString();
        return Response.ok(new QrSessionRequests.InitiationResponse(sessionId, createdAt,
                        expiresInSeconds, session.bindingCode() != null, session.initiator()))
                .header("x-correlator", session.correlator())
                .build();
    }

    /**
     * Contract C3: each member optional; when present 1..64 code points, none of them
     * {@link #notDisplayable} — exactly the rule the phone SDKs apply before they show
     * the text. It is shown on a phone as the description of a login, so what can
     * disguise it or inject markup is refused rather than cleaned.
     *
     * @return null when acceptable, else the reason
     */
    static String initiatorError(QrSessionRequests.Initiator initiator) {
        if (initiator == null) {
            return null;
        }
        String device = displayTextError("initiator.device", initiator.device());
        return device != null ? device : displayTextError("initiator.location", initiator.location());
    }

    private static String displayTextError(String name, String value) {
        if (value == null) {
            return null;
        }
        int length = value.codePointCount(0, value.length());
        if (length < 1 || length > INITIATOR_MAX_LENGTH) {
            return name + " must be 1.." + INITIATOR_MAX_LENGTH + " characters";
        }
        boolean ok = value.codePoints().noneMatch(QrSessionResource::notDisplayable);
        return ok ? null : name + " must not contain control characters, line or paragraph"
                + " separators, bidirectional controls, '<' or '>'";
    }

    /**
     * The set the phone SDKs refuse when they show an initiator (ue-android
     * {@code QrSessionClient.isDisplayable}, ue-web {@code safe-text.js}, ue-ios), so a
     * session the gateway accepts can always be shown: Unicode Cc controls, lone
     * surrogates (Cs), U+2028 / U+2029, the bidirectional formatting characters
     * (ALM U+061C, LRM U+200E, RLM U+200F, embeddings and overrides U+202A–U+202E,
     * isolates U+2066–U+2069 — they can make a text read as something else), and
     * {@code <} {@code >}. Nothing else is refused.
     */
    static boolean notDisplayable(int cp) {
        int type = Character.getType(cp);
        return type == Character.CONTROL || type == Character.SURROGATE
                || cp == 0x2028 || cp == 0x2029
                || cp == 0x061C || cp == 0x200E || cp == 0x200F
                || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)
                || cp == '<' || cp == '>';
    }

    /** Constant-time comparison of the stored and the presented binding code. */
    static boolean bindingCodeMatches(String expected, String presented) {
        if (expected == null || presented == null) {
            return false;
        }
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                presented.trim().getBytes(StandardCharsets.US_ASCII));
    }

    // ------------------------------------------------------------------ helpers

    /**
     * Awaits the one FSM verdict for this claim. Any transport, timeout or
     * exception outcome becomes "not verified" — the QR path never invents an
     * approval the verifier did not produce.
     */
    private QrSessionStore.Verdict runVerdict(VerifyRequestEvent event, String reqId) {
        try {
            VerifyResult result = bootstrap.submit(event)
                    .get(CLAIM_AWAIT_MS, TimeUnit.MILLISECONDS);
            boolean verified = result.match() && result.fallbackReason() == null;
            String reason = result.fallbackReason() == null
                    ? null : result.fallbackReason().name();
            return new QrSessionStore.Verdict(verified, reason,
                    verified ? "APPROVED" : "FALLBACK");
        } catch (TimeoutException notInTime) {
            LOG.warn("[SAS] /qr-session claim reqId={} FSM did not answer within {}ms"
                    + " — failing closed", reqId, CLAIM_AWAIT_MS);
            return new QrSessionStore.Verdict(false, "TIMEOUT", "FALLBACK");
        } catch (ExecutionException | InterruptedException failed) {
            LOG.error("[SAS] /qr-session claim reqId={} FSM failed — failing closed", reqId, failed);
            if (failed instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return new QrSessionStore.Verdict(false, "NETWORK_ERROR", "FALLBACK");
        } finally {
            bootstrap.release(reqId);
        }
    }

    /** The network tuple of a claim: the address and port the bearer was seen on. */
    record Tuple(String ip, int port) {}

    /**
     * Where the claiming phone is on the network.
     *
     * <ol>
     *   <li><strong>Lab mode</strong> (token validation off — the gate
     *       {@code VerifyResource} uses): the header tuple, else the lab
     *       subscriber's binding. The lab profile accepts no auth by design and
     *       the prod profile refuses to boot in that shape.</li>
     *   <li><strong>Behind an edge proxy we operate</strong>
     *       ({@code sas.oauth.authorize.trust-src-header=true}): the tuple the
     *       proxy stamped. A port it did not stamp, or stamped unreadably, is
     *       {@value #PORT_UNKNOWN} — never a default — and the resolver refuses
     *       a tuple without a port.</li>
     *   <li><strong>Otherwise</strong>: the remote address and port of the HTTP
     *       connection. The caller's headers are not read.</li>
     * </ol>
     *
     * @return the tuple, or {@code null} when there is none to use — the caller
     *         must then fail closed
     */
    Tuple claimTuple(String srcIpHeader, String srcPortHeader) {
        String stamped = trimToNull(srcIpHeader);
        if (!securityConfig.tokenValidationEnabled()) {
            return new Tuple(stamped != null ? stamped : LAB_DEFAULT_SRC_IP,
                    parseInt(srcPortHeader, LAB_DEFAULT_SRC_PORT));
        }
        if (trustSrcHeader && stamped != null) {
            return new Tuple(stamped, parsePort(srcPortHeader));
        }
        SocketAddress remote = httpRequest == null ? null : httpRequest.remoteAddress();
        String host = remote == null ? null : trimToNull(remote.hostAddress());
        return host == null ? null : new Tuple(host, parsePort(remote.port()));
    }

    /** A TCP/UDP port in 1..65535, else {@value #PORT_UNKNOWN}. */
    private static int parsePort(String raw) {
        return parsePort(parseInt(raw, PORT_UNKNOWN));
    }

    private static int parsePort(int port) {
        return port < 0 || port > 65535 ? PORT_UNKNOWN : port;
    }

    /**
     * Normalises the device's bearer declaration.
     *
     * @return the declared value, {@code null} when nothing was declared. A
     *         {@code FIXED} declaration maps onto {@link AccessTech#WIFI}: the
     *         shared server enum carries no FIXED constant, and both mean "no
     *         cellular bearer", which {@code /session-tuple} refuses as well.
     */
    private static AccessTech parseAccessTech(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String value = raw.trim().toUpperCase(Locale.ROOT);
        if ("FIXED".equals(value)) {
            return AccessTech.WIFI;
        }
        try {
            return AccessTech.valueOf(value);
        } catch (IllegalArgumentException notInContract) {
            return null;
        }
    }

    private String apiKeyHeader() {
        return httpHeaders == null ? null : httpHeaders.getHeaderString("X-Api-Key");
    }

    private static String correlatorOf(String header) {
        return header == null ? "" : header;
    }

    private static Response error(int status, String code, String message, String correlator) {
        return Response.status(status)
                .entity(new CamaraErrorInfo(status, code, message))
                .header("x-correlator", correlator)
                .build();
    }

    private static String trimToNull(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static int parseInt(String raw, int fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException notANumber) {
            return fallback;
        }
    }

    /** Privacy: never log a full MSISDN. */
    static String mask(String msisdn) {
        if (msisdn == null || msisdn.length() < 6) {
            return "***";
        }
        return msisdn.substring(0, 4) + "****" + msisdn.substring(msisdn.length() - 2);
    }
}
