/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.simswap;

import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.api.ApiAudit;
import et.restlink.sas.api.ApiCdrRecorder;
import et.restlink.sas.api.TenantRegistry;
import et.restlink.sas.oauth.AccessTokenService;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.RequestValidator;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;

import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * CAMARA SimSwap v2.2.0 (release r4.3) northbound surface (spec server prefix
 * {@code {apiRoot}/sim-swap/v2}), served from the same read-only SIM-change
 * evidence the SAS Verifier already scores as {@code notSimSwapped}: MAP
 * SAI/PSI {@code lastUpdateLocation} on 2G/3G, a read-only Sh UDR/SNR read on
 * 4G/5G (TS 29.328/29.329). No AIR/AIA (never advances the AuC SQN), no
 * IDR/IDA (wrong direction for a read), no interconnect ATI (FS.11 Cat 1).
 *
 * <p><strong>Wire contract (r4.3 / v2.2.0</strong>, snapshot
 * {@code docs/research/camara_sim_swap/r4.3/sim-swap.yaml}<strong>)</strong>:</p>
 * <ul>
 *   <li>POST /sim-swap/v2/check {@code {"phoneNumber"?,"maxAge"?}} →
 *       {@code {"swapped":boolean}}. {@code maxAge} is hours, default
 *       {@value #DEFAULT_MAX_AGE_HOURS}, spec range 1..{@value #MAX_AGE_HOURS_LIMIT};
 *       not an integer → {@code 400 INVALID_ARGUMENT}; outside the range, or above
 *       the operator's history window, → {@code 400 OUT_OF_RANGE} rather than
 *       being silently clamped.</li>
 *   <li>POST /sim-swap/v2/retrieve-date {@code {"phoneNumber"?}} →
 *       {@code {"latestSimChange":"<RFC 3339>"|null,"monitoredPeriod"?}}: the instant
 *       the serving SIM was bound (last swap, or activation when never swapped);
 *       {@code null} + {@code monitoredPeriod} when that is older than the history
 *       window; {@code null} when no SIM was ever bound to the number. Its only 400
 *       code is {@code INVALID_ARGUMENT}.</li>
 *   <li>Every error body is {@code {"status":int,"code":string,"message":string}}
 *       with the CAMARA codes {@code INVALID_ARGUMENT} (400, and
 *       {@code OUT_OF_RANGE} on {@code /check}), {@code UNAUTHENTICATED} (401),
 *       {@code PERMISSION_DENIED} (403), {@code IDENTIFIER_NOT_FOUND} (404),
 *       {@code MISSING_IDENTIFIER}/{@code UNNECESSARY_IDENTIFIER} (422) and
 *       {@code TOO_MANY_REQUESTS} (429). {@code 422 SERVICE_NOT_APPLICABLE} is
 *       never sent: the service is offered for every number of the operator.
 *       {@code x-correlator} is echoed on every response.</li>
 * </ul>
 *
 * <p><strong>History window</strong>: {@value #MONITORED_PERIOD_DAYS} (days,
 * 1..999; absent = history kept without a limit) is the period the operator may
 * keep SIM-change history for. A value outside the range refuses to serve
 * ({@code 500}) instead of being read as "no limit".</p>
 *
 * <p><strong>Identifier resolution</strong>: with token validation enabled a
 * three-legged token identifies the subscriber by its user-number binding
 * ({@code phone_number}, else the custom {@code msisdn} claim), and supplying an
 * explicit {@code phoneNumber} on top of it answers
 * {@code 422 UNNECESSARY_IDENTIFIER} (the server cannot compare the two). A
 * two-legged token (client credentials: no binding) identifies no phone number,
 * so the body {@code phoneNumber} is the identifier: absent →
 * {@code 422 MISSING_IDENTIFIER}, malformed → {@code 400 INVALID_ARGUMENT}.
 * Which clients may hold a two-legged SIM Swap token is decided at onboarding
 * (the client registration's grant types and scopes). Lab mode (validation
 * disabled) reads the body the same way.</p>
 *
 * <p><strong>Bearer-path security</strong> mirrors {@code /verify}: single-use
 * short-lived token (one completed call per {@code jti}, further use →
 * {@code 401}), one {@code x-correlator} per token key (a different correlator
 * is a replayed transaction → {@code 401}), per-endpoint scope
 * ({@value TokenValidator#SCOPE_SIM_SWAP_CHECK} /
 * {@value TokenValidator#SCOPE_SIM_SWAP_RETRIEVE_DATE}, family
 * {@code sim-swap} grants both), then the tenant + quota gate before any
 * evidence read. Unlike {@code /verify} there is no {@code amr} rule: the
 * SimSwap spec does not require mobile-network authentication evidence.</p>
 *
 * <p><strong>Fail-closed</strong>: no evidence for the identifier — unknown
 * subscriber, or no binding-age source wired (e.g. a live S6a/SWx transport
 * without a Sh UDR read) — answers {@code 404 IDENTIFIER_NOT_FOUND}. It never
 * answers {@code swapped:false}, which would be a silent "no fraud" claim.
 * "No SIM was ever bound to this number" is a different thing: an explicit
 * answer of the evidence source ({@link SimChangeEvidence.State#NO_SIM}), never
 * inferred from an absence of evidence.</p>
 *
 * <p><strong>Privacy</strong>: the MSISDN/IMSI never leaves the bank backend —
 * responses carry only the boolean or the timestamp, and logs mask the
 * number.</p>
 */
@Path("/sim-swap/v2")
public class SimSwapResource {

    private static final Logger LOG = LogManager.getLogger(SimSwapResource.class);

    /** CAMARA SimSwap default look-back window, in hours. */
    public static final int DEFAULT_MAX_AGE_HOURS = 240;

    /** CAMARA SimSwap maximum look-back window, in hours (spec {@code maximum}). */
    public static final int MAX_AGE_HOURS_LIMIT = 2400;

    /** Operator history window, in days; absent = SIM-change history is kept without a limit. */
    public static final String MONITORED_PERIOD_DAYS = "sas.simswap.monitored-period-days";

    private static final String CODE_INVALID_ARGUMENT = "INVALID_ARGUMENT";
    private static final String CODE_OUT_OF_RANGE = "OUT_OF_RANGE";
    private static final String CODE_UNAUTHENTICATED = "UNAUTHENTICATED";
    private static final String CODE_PERMISSION_DENIED = "PERMISSION_DENIED";
    private static final String CODE_IDENTIFIER_NOT_FOUND = "IDENTIFIER_NOT_FOUND";
    private static final String CODE_MISSING_IDENTIFIER = "MISSING_IDENTIFIER";
    private static final String CODE_UNNECESSARY_IDENTIFIER = "UNNECESSARY_IDENTIFIER";
    /** The only 429 code of sim-swap v2.2.0 (responses/TooManyRequests429). */
    private static final String CODE_TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS";
    /** CAMARA generic 500 code (CAMARA_common.yaml); not listed by sim-swap.yaml, whose list is not exhaustive. */
    private static final String CODE_INTERNAL = "INTERNAL";

    /** SimSwapInfo.monitoredPeriod: int32, minimum 1, maximum 999 (days). */
    static final int MONITORED_PERIOD_MIN_DAYS = 1;
    static final int MONITORED_PERIOD_MAX_DAYS = 999;

    @Inject
    SimSwapQueryPort simSwapEvidence;

    @Inject
    TokenValidator tokenValidator;

    @Inject
    ReplayGuard replayGuard;

    @Inject
    AccessTokenService accessTokens;

    @Inject
    SasSecurityConfig securityConfig;

    /**
     * Tenant + quota gate. Defaults to a bare lab registry so plain unit
     * constructions behave as enforcement-off/unmetered; the container injects
     * the configured bean over it.
     */
    @Inject
    TenantRegistry tenants = new TenantRegistry();

    /** Container-provided request headers (X-Api-Key); null in unit tests. */
    @Inject
    HttpHeaders httpHeaders;

    @Inject
    ApiCdrRecorder cdr = ApiCdrRecorder.NOOP;

    @ConfigProperty(name = MONITORED_PERIOD_DAYS)
    Optional<Integer> monitoredPeriodDays = Optional.empty();

    /** CAMARA SimSwap v2.2.0 checkSimSwap. */
    @POST
    @Path("/check")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response check(SimSwapCheckRequest body,
                          @HeaderParam("x-correlator") String xCorrelator,
                          @HeaderParam("Authorization") String authorization) {
        String correlator = xCorrelator == null ? "" : xCorrelator;
        ApiAudit audit = ApiAudit.start("SIMSWAP", "SIMSWAP", correlator)
                .detail("action", "check");
        return audit(audit, doCheck(body, correlator, authorization, audit));
    }

    private Response doCheck(SimSwapCheckRequest body,
                             String correlator,
                             String authorization,
                             ApiAudit audit) {
        if (monitoredPeriodInvalid()) {
            return misconfigured(correlator);
        }
        int maxAgeHours = DEFAULT_MAX_AGE_HOURS;
        Object rawMaxAge = body == null ? null : body.maxAge();
        if (rawMaxAge != null) {
            // CreateCheckSimSwap.maxAge: type integer (int32), minimum 1, maximum 2400.
            // The test plan separates the two failures: a value that is not of the schema's
            // type is INVALID_ARGUMENT, an integer outside the range is OUT_OF_RANGE.
            Long requested = integral(rawMaxAge);
            if (requested == null) {
                return error(400, CODE_INVALID_ARGUMENT,
                        "maxAge must be an integer number of hours", correlator);
            }
            if (requested < 1 || requested > MAX_AGE_HOURS_LIMIT) {
                return error(400, CODE_OUT_OF_RANGE,
                        "maxAge must be between 1 and " + MAX_AGE_HOURS_LIMIT + " hours",
                        correlator);
            }
            maxAgeHours = requested.intValue();
        }
        Integer monitoredDays = monitoredDays();
        if (monitoredDays != null && maxAgeHours > monitoredDays * 24L) {
            // sim-swap.yaml v2.2.0, "API functionality", POST check: a maxAge inside the spec
            // range but above the operator's own threshold answers 400 OUT_OF_RANGE with a
            // message that explains the limitation.
            return error(400, CODE_OUT_OF_RANGE,
                    "maxAge cannot exceed the period this operator keeps SIM-change history for ("
                            + monitoredDays + " days = " + monitoredDays * 24L + " hours)"
                            + (rawMaxAge == null ? "; the default maxAge is "
                                    + DEFAULT_MAX_AGE_HOURS + " hours" : ""),
                    correlator);
        }
        audit.detail("maxAgeHours", maxAgeHours);

        Identity identity = authorize(body == null ? null : body.phoneNumber(),
                TokenValidator.SCOPE_SIM_SWAP_CHECK, authorization, correlator);
        if (identity.rejection() != null) {
            return identity.rejection();
        }
        audit.msisdn(mask(identity.msisdn()));

        TenantRegistry.TenantInfo tenant = tenants.resolve(apiKeyHeader());
        if (tenant == null) {
            return error(401, CODE_UNAUTHENTICATED, "unknown X-Api-Key (no tenant)", correlator);
        }
        audit.tenant(tenant.tenantId());
        if (!tenants.checkAndIncrement(tenant.tenantId())) {
            return error(429, CODE_TOO_MANY_REQUESTS,
                    "request limit reached for tenant " + tenant.tenantId(), correlator);
        }

        SimChangeEvidence simChange = evidence(identity.msisdn());
        consume(identity);

        if (simChange.state() == SimChangeEvidence.State.NO_EVIDENCE) {
            audit.detail("evidence", "ABSENT");
            LOG.info("[SAS] /sim-swap/v2/check msisdn={} no evidence (fail-closed 404)",
                    mask(identity.msisdn()));
            return error(404, CODE_IDENTIFIER_NOT_FOUND,
                    "no SIM-change evidence for the requested identifier", correlator);
        }

        if (simChange.state() == SimChangeEvidence.State.MONITORED
                && simChange.at().isAfter(Instant.now().minus(Duration.ofHours(maxAgeHours)))) {
            // The network has watched this number for less than maxAge: "not swapped" would
            // cover hours nobody observed. Fail closed, as for no evidence.
            audit.detail("evidence", "MONITORED_TOO_SHORT");
            LOG.info("[SAS] /sim-swap/v2/check msisdn={} history shorter than {}h (fail-closed 404)",
                    mask(identity.msisdn()), maxAgeHours);
            return error(404, CODE_IDENTIFIER_NOT_FOUND,
                    "the SIM-change history of this number does not yet cover " + maxAgeHours + " hours",
                    correlator);
        }

        // NO_SIM is the evidence source saying that no SIM was ever bound to the number: no
        // SIM change can have happened in any window. A bound SIM counts from the instant it
        // was bound — the last swap, or the activation of a SIM that was never swapped.
        // MONITORED that reaches here covers the whole window without a change.
        boolean swapped = simChange.state() == SimChangeEvidence.State.SIM_BOUND
                && Duration.between(simChange.at(), Instant.now())
                        .compareTo(Duration.ofHours(maxAgeHours)) <= 0;
        audit.detail("evidence", simChange.state().name());
        audit.detail("swapped", swapped);
        LOG.info("[SAS] /sim-swap/v2/check msisdn={} swapped={} maxAge={}h tenant={}",
                mask(identity.msisdn()), swapped, maxAgeHours, tenant.tenantId());
        return Response.ok(new CheckSimSwapInfo(swapped))
                .header("x-correlator", correlator)
                .build();
    }

    /** CAMARA SimSwap v2.2.0 retrieveSimSwapDate. */
    @POST
    @Path("/retrieve-date")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response retrieveDate(SimSwapDateRequest body,
                                 @HeaderParam("x-correlator") String xCorrelator,
                                 @HeaderParam("Authorization") String authorization) {
        String correlator = xCorrelator == null ? "" : xCorrelator;
        ApiAudit audit = ApiAudit.start("SIMSWAP", "SIMSWAP", correlator)
                .detail("action", "retrieve-date");
        return audit(audit, doRetrieveDate(body, correlator, authorization, audit));
    }

    private Response doRetrieveDate(SimSwapDateRequest body,
                                    String correlator,
                                    String authorization,
                                    ApiAudit audit) {
        if (monitoredPeriodInvalid()) {
            return misconfigured(correlator);
        }
        Identity identity = authorize(body == null ? null : body.phoneNumber(),
                TokenValidator.SCOPE_SIM_SWAP_RETRIEVE_DATE, authorization, correlator);
        if (identity.rejection() != null) {
            return identity.rejection();
        }
        audit.msisdn(mask(identity.msisdn()));

        TenantRegistry.TenantInfo tenant = tenants.resolve(apiKeyHeader());
        if (tenant == null) {
            return error(401, CODE_UNAUTHENTICATED, "unknown X-Api-Key (no tenant)", correlator);
        }
        audit.tenant(tenant.tenantId());
        if (!tenants.checkAndIncrement(tenant.tenantId())) {
            return error(429, CODE_TOO_MANY_REQUESTS,
                    "request limit reached for tenant " + tenant.tenantId(), correlator);
        }

        SimChangeEvidence simChange = evidence(identity.msisdn());
        consume(identity);

        if (simChange.state() == SimChangeEvidence.State.NO_EVIDENCE) {
            audit.detail("evidence", "ABSENT");
            LOG.info("[SAS] /sim-swap/v2/retrieve-date msisdn={} no evidence (fail-closed 404)",
                    mask(identity.msisdn()));
            return error(404, CODE_IDENTIFIER_NOT_FOUND,
                    "no SIM-change evidence for the requested identifier", correlator);
        }

        // sim-swap.yaml v2.2.0, "API functionality", POST retrieve-date + SimSwapInfo:
        //  - a SIM that was never swapped answers its activation date (the evidence source
        //    reports it as the instant the SIM was bound);
        //  - a date older than what the operator may keep answers null, with monitoredPeriod;
        //  - a number no SIM was ever bound to has no date: null.
        Integer monitoredDays = monitoredDays();
        SimSwapInfo answer;
        String result;
        if (simChange.state() == SimChangeEvidence.State.NO_SIM) {
            answer = SimSwapInfo.withheld(null);
            result = "NO_SIM";
        } else if (simChange.state() == SimChangeEvidence.State.MONITORED) {
            // No change seen since the history began: latestSimChange null + monitoredPeriod N
            // reads "no SIM change in the last N days" (sim-swap.yaml SimSwapInfo). Under one
            // whole day there is no valid monitoredPeriod (minimum 1): fail closed.
            long days = Duration.between(simChange.at(), Instant.now()).toDays();
            if (days < MONITORED_PERIOD_MIN_DAYS) {
                audit.detail("result", "MONITORED_TOO_SHORT");
                return error(404, CODE_IDENTIFIER_NOT_FOUND,
                        "the SIM-change history of this number is shorter than one day", correlator);
            }
            int cap = monitoredDays == null ? MONITORED_PERIOD_MAX_DAYS : monitoredDays;
            answer = SimSwapInfo.withheld((int) Math.min(days, cap));
            result = "NO_CHANGE_OBSERVED";
        } else if (monitoredDays != null
                && simChange.at().isBefore(Instant.now().minus(Duration.ofDays(monitoredDays)))) {
            answer = SimSwapInfo.withheld(monitoredDays);
            result = "OUTSIDE_MONITORED_PERIOD";
        } else {
            answer = SimSwapInfo.of(simChange.at());
            result = "RETRIEVED";
        }
        audit.detail("result", result);
        LOG.info("[SAS] /sim-swap/v2/retrieve-date msisdn={} answered {} tenant={}",
                mask(identity.msisdn()), result, tenant.tenantId());
        return Response.ok(answer)
                .header("x-correlator", correlator)
                .build();
    }

    // ---- helpers ----

    /** Resolved subscriber, the single-use token key, or the rejection to return. */
    private record Identity(String msisdn, String tokenKey, Response rejection) {

        static Identity reject(Response rejection) {
            return new Identity(null, null, rejection);
        }
    }

    /**
     * Token + identifier resolution shared by both operations: signature/claims,
     * per-endpoint scope, single-use and replay gates, then the subscriber —
     * from the token binding (3-legged) or the body (2-legged token, or lab mode).
     */
    private Identity authorize(String bodyPhoneNumber,
                               String requiredScope,
                               String authorization,
                               String correlator) {
        TokenValidator.DetailedAuth auth = tokenValidator.validateDetailed(authorization);
        if (!auth.ok()) {
            return Identity.reject(error(401, CODE_UNAUTHENTICATED, auth.error(), correlator));
        }
        String tokenKey = auth.tokenKey();
        String requested = trimToNull(bodyPhoneNumber);

        if (!securityConfig.tokenValidationEnabled()) {
            // Lab / 2-legged: the body carries the identifier.
            if (requested == null) {
                return Identity.reject(error(422, CODE_MISSING_IDENTIFIER,
                        "phoneNumber is required when the access token carries no user binding",
                        correlator));
            }
            String msisdn = PhoneNumberNormalizer.toE164(requested).orElse(null);
            if (msisdn == null) {
                return Identity.reject(error(400, CODE_INVALID_ARGUMENT,
                        "phoneNumber must be E.164 (+<digits>)", correlator));
            }
            return new Identity(msisdn, null, null);
        }

        if (!TokenValidator.hasScope(auth.scopes(), requiredScope)) {
            return Identity.reject(error(403, CODE_PERMISSION_DENIED,
                    "missing required scope: " + requiredScope, correlator));
        }
        // sim-swap.yaml v2.2.0, "Identifying the phone number from the access token": a
        // three-legged token identifies the subject and phoneNumber MUST NOT be sent
        // (422 UNNECESSARY_IDENTIFIER, even for the same number — the server does not
        // compare); with a two-legged token, which identifies no phone number, phoneNumber
        // MUST be sent (422 MISSING_IDENTIFIER).
        String msisdn = auth.boundNumber();
        if (msisdn != null) {
            if (requested != null) {
                return Identity.reject(error(422, CODE_UNNECESSARY_IDENTIFIER,
                        "the phone number is already identified by the access token", correlator));
            }
        } else {
            if (requested == null) {
                return Identity.reject(error(422, CODE_MISSING_IDENTIFIER,
                        "phoneNumber is required when the access token identifies no phone number",
                        correlator));
            }
            msisdn = PhoneNumberNormalizer.toE164(requested).orElse(null);
            if (msisdn == null) {
                return Identity.reject(error(400, CODE_INVALID_ARGUMENT,
                        "phoneNumber must be E.164 (+<digits>)", correlator));
            }
        }
        if (replayGuard.isConsumed(tokenKey) || accessTokens.isConsumed(tokenKey)) {
            return Identity.reject(error(401, CODE_UNAUTHENTICATED,
                    "token already used (single-use)", correlator));
        }
        String replayError = replayGuard.checkReplay(tokenKey, correlator);
        if (replayError != null) {
            return Identity.reject(error(401, CODE_UNAUTHENTICATED, replayError, correlator));
        }
        return new Identity(msisdn, tokenKey, null);
    }

    /** Evidence read — fail-closed (no evidence) when no port is wired or the lookup fails. */
    private SimChangeEvidence evidence(String msisdn) {
        if (simSwapEvidence == null) {
            LOG.error("[SAS] no SIM-change evidence source wired — failing closed");
            return SimChangeEvidence.noEvidence();
        }
        try {
            SimChangeEvidence answer = simSwapEvidence.simChange(msisdn);
            return answer == null ? SimChangeEvidence.noEvidence() : answer;
        } catch (RuntimeException e) {
            LOG.error("[SAS] SIM-change evidence lookup failed — failing closed", e);
            return SimChangeEvidence.noEvidence();
        }
    }

    /**
     * {@code maxAge} as the schema types it. Only a JSON integer qualifies: a string, a
     * fraction, a boolean or a structure is not an integer, whatever it could be coerced to.
     *
     * @return the value, or {@code null} when the JSON value is not an integer
     */
    private static Long integral(Object json) {
        if (json instanceof Integer || json instanceof Long || json instanceof Short || json instanceof Byte) {
            return ((Number) json).longValue();
        }
        if (json instanceof BigInteger big) {
            // far outside any range of interest: keep the sign, the range check refuses it
            return big.signum() < 0 ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
        return null;
    }

    /** The operator's history window in days; {@code null} = history is kept without a limit. */
    private Integer monitoredDays() {
        return monitoredPeriodDays == null ? null : monitoredPeriodDays.orElse(null);
    }

    /**
     * {@value #MONITORED_PERIOD_DAYS} must be a valid {@code monitoredPeriod} (SimSwapInfo:
     * int32, 1..999). Any other value cannot be read as "no limit" — that would hand out
     * history the operator said it may not keep — so the API refuses to serve.
     */
    private boolean monitoredPeriodInvalid() {
        Integer days = monitoredDays();
        return days != null && (days < MONITORED_PERIOD_MIN_DAYS || days > MONITORED_PERIOD_MAX_DAYS);
    }

    private Response misconfigured(String correlator) {
        LOG.error("[SAS] {}={} is outside {}..{} — SIM Swap refuses to serve", MONITORED_PERIOD_DAYS,
                monitoredDays(), MONITORED_PERIOD_MIN_DAYS, MONITORED_PERIOD_MAX_DAYS);
        return error(500, CODE_INTERNAL, "the service is not configured correctly", correlator);
    }

    /** The token has now driven one completed call — consume it. */
    private void consume(Identity identity) {
        if (identity.tokenKey() != null) {
            replayGuard.consume(identity.tokenKey());
            accessTokens.markConsumed(identity.tokenKey());
        }
    }

    /** X-Api-Key from the container headers; null-safe outside a container. */
    private String apiKeyHeader() {
        return httpHeaders == null ? null : httpHeaders.getHeaderString("X-Api-Key");
    }

    private Response audit(ApiAudit audit, Response response) {
        String errorCode = response.getEntity() instanceof CamaraError err ? err.code() : null;
        cdr.record(audit.complete(response.getStatus(), errorCode));
        return response;
    }

    /** Spec ErrorInfo: status+code+message are all required. */
    record CamaraError(int status, String code, String message) {
    }

    private static Response error(int status, String code, String message, String correlator) {
        return Response.status(status)
                .entity(new CamaraError(status, code, message))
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

    /** Privacy: never log a full MSISDN. */
    static String mask(String msisdn) {
        if (msisdn == null || msisdn.length() < 6) {
            return "***";
        }
        return msisdn.substring(0, 4) + "****" + msisdn.substring(msisdn.length() - 2);
    }
}
