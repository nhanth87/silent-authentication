/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.signals;

import et.restlink.sas.api.ApiAudit;
import et.restlink.sas.api.ApiCdrRecorder;
import et.restlink.sas.api.TenantRegistry;
import et.restlink.sas.camara.CamaraErrorInfo;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.oauth.AccessTokenService;
import et.restlink.sas.security.ReplayGuard;
import et.restlink.sas.security.SasSecurityConfig;
import et.restlink.sas.security.TokenValidator;

import jakarta.inject.Inject;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;

import java.math.BigInteger;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;

/**
 * What every CAMARA fraud-signal surface of the gateway shares with SIM Swap: the access
 * token and its scope, the subject phone number, the single-use and replay gates, the tenant
 * and its quota, the CAMARA error body and the audit record.
 *
 * <p>Subject phone number (CAMARA "Identifying the phone number from the access token"): a
 * three-legged token names the subject, and a {@code phoneNumber} in the body on top of it
 * answers {@code 422 UNNECESSARY_IDENTIFIER}; a two-legged token names none, and the body
 * must ({@code 422 MISSING_IDENTIFIER}). With token validation off (lab) the body names
 * it.</p>
 *
 * <p>Order of the gates: token → scope → subject → single use / replay → tenant → quota →
 * evidence. The token is consumed once the evidence has been read, whatever it said.</p>
 */
abstract class SignalResource {

    static final String CODE_INVALID_ARGUMENT = "INVALID_ARGUMENT";
    static final String CODE_OUT_OF_RANGE = "OUT_OF_RANGE";
    static final String CODE_UNAUTHENTICATED = "UNAUTHENTICATED";
    static final String CODE_PERMISSION_DENIED = "PERMISSION_DENIED";
    static final String CODE_IDENTIFIER_NOT_FOUND = "IDENTIFIER_NOT_FOUND";
    static final String CODE_MISSING_IDENTIFIER = "MISSING_IDENTIFIER";
    static final String CODE_UNNECESSARY_IDENTIFIER = "UNNECESSARY_IDENTIFIER";
    static final String CODE_TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS";

    @Inject
    NetworkSignalPort signals;

    @Inject
    TokenValidator tokenValidator;

    @Inject
    ReplayGuard replayGuard;

    @Inject
    AccessTokenService accessTokens;

    @Inject
    SasSecurityConfig securityConfig;

    /** Lab registry by default (enforcement off, unmetered); the container injects the configured one. */
    @Inject
    TenantRegistry tenants = new TenantRegistry();

    /** Container request headers (X-Api-Key); null in unit tests. */
    @Inject
    HttpHeaders httpHeaders;

    @Inject
    ApiCdrRecorder cdr = ApiCdrRecorder.NOOP;

    /** The subject and the token key to consume, or the rejection to return. */
    record Gate(String msisdn, String tokenKey, String tenantId, Response rejection) {

        static Gate reject(Response rejection) {
            return new Gate(null, null, null, rejection);
        }
    }

    /** Every gate before the evidence read; a non-null {@link Gate#rejection()} ends the call. */
    Gate open(String bodyPhoneNumber, String requiredScope, String authorization, String correlator,
              ApiAudit audit) {
        TokenValidator.DetailedAuth auth = tokenValidator.validateDetailed(authorization);
        if (!auth.ok()) {
            return Gate.reject(error(401, CODE_UNAUTHENTICATED, auth.error(), correlator));
        }
        String requested = trimToNull(bodyPhoneNumber);
        String msisdn;
        String tokenKey = null;
        if (!securityConfig.tokenValidationEnabled()) {
            if (requested == null) {
                return Gate.reject(error(422, CODE_MISSING_IDENTIFIER,
                        "phoneNumber is required when the access token carries no user binding", correlator));
            }
            msisdn = PhoneNumberNormalizer.toE164(requested).orElse(null);
            if (msisdn == null) {
                return Gate.reject(error(400, CODE_INVALID_ARGUMENT, "phoneNumber must be E.164 (+<digits>)",
                        correlator));
            }
        } else {
            if (!TokenValidator.hasScope(auth.scopes(), requiredScope)) {
                return Gate.reject(error(403, CODE_PERMISSION_DENIED, "missing required scope: " + requiredScope,
                        correlator));
            }
            msisdn = auth.boundNumber();
            if (msisdn != null) {
                if (requested != null) {
                    return Gate.reject(error(422, CODE_UNNECESSARY_IDENTIFIER,
                            "the phone number is already identified by the access token", correlator));
                }
            } else {
                if (requested == null) {
                    return Gate.reject(error(422, CODE_MISSING_IDENTIFIER,
                            "phoneNumber is required when the access token identifies no phone number",
                            correlator));
                }
                msisdn = PhoneNumberNormalizer.toE164(requested).orElse(null);
                if (msisdn == null) {
                    return Gate.reject(error(400, CODE_INVALID_ARGUMENT, "phoneNumber must be E.164 (+<digits>)",
                            correlator));
                }
            }
            tokenKey = auth.tokenKey();
            if (replayGuard.isConsumed(tokenKey) || accessTokens.isConsumed(tokenKey)) {
                return Gate.reject(error(401, CODE_UNAUTHENTICATED, "token already used (single-use)", correlator));
            }
            String replayError = replayGuard.checkReplay(tokenKey, correlator);
            if (replayError != null) {
                return Gate.reject(error(401, CODE_UNAUTHENTICATED, replayError, correlator));
            }
        }
        audit.msisdn(mask(msisdn));
        TenantRegistry.TenantInfo tenant = tenants.resolve(apiKeyHeader());
        if (tenant == null) {
            return Gate.reject(error(401, CODE_UNAUTHENTICATED, "unknown X-Api-Key (no tenant)", correlator));
        }
        audit.tenant(tenant.tenantId());
        if (!tenants.checkAndIncrement(tenant.tenantId())) {
            return Gate.reject(error(429, CODE_TOO_MANY_REQUESTS,
                    "request limit reached for tenant " + tenant.tenantId(), correlator));
        }
        return new Gate(msisdn, tokenKey, tenant.tenantId(), null);
    }

    /** The token has driven one completed evidence read: it is spent. */
    void consume(Gate gate) {
        if (gate.tokenKey() != null) {
            replayGuard.consume(gate.tokenKey());
            accessTokens.markConsumed(gate.tokenKey());
        }
    }

    Response audit(ApiAudit audit, Response response) {
        String errorCode = response.getEntity() instanceof CamaraErrorInfo err ? err.code() : null;
        cdr.record(audit.complete(response.getStatus(), errorCode));
        return response;
    }

    static Response ok(Object body, String correlator) {
        return Response.ok(body).header("x-correlator", correlator).build();
    }

    static Response error(int status, String code, String message, String correlator) {
        return Response.status(status)
                .entity(new CamaraErrorInfo(status, code, message))
                .header("x-correlator", correlator)
                .build();
    }

    static Response notFound(String message, String correlator) {
        return error(404, CODE_IDENTIFIER_NOT_FOUND, message, correlator);
    }

    /**
     * A JSON integer, as an OpenAPI {@code integer} types it; a string, a fraction or a
     * structure is not one, whatever it could be coerced to.
     *
     * @return the value, or {@code null} when the JSON value is not an integer
     */
    static Long integral(Object json) {
        if (json instanceof Integer || json instanceof Long || json instanceof Short || json instanceof Byte) {
            return ((Number) json).longValue();
        }
        if (json instanceof BigInteger big) {
            return big.signum() < 0 ? Long.MIN_VALUE : Long.MAX_VALUE;
        }
        return null;
    }

    /**
     * An RFC 3339 full-date ({@code YYYY-MM-DD}, exactly ten characters) given as a JSON
     * string; {@code null} when the value is anything else.
     */
    static LocalDate fullDate(Object json) {
        if (!(json instanceof String text) || text.length() != 10) {
            return null;
        }
        try {
            return LocalDate.parse(text);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** The operator's calendar day, which decides "in the future". */
    static LocalDate today() {
        return LocalDate.now(ZoneOffset.UTC);
    }

    String correlator(String xCorrelator) {
        return xCorrelator == null ? "" : xCorrelator;
    }

    private String apiKeyHeader() {
        return httpHeaders == null ? null : httpHeaders.getHeaderString("X-Api-Key");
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
