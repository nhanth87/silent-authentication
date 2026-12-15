/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

import et.restlink.sas.api.ApiAudit;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;

/**
 * CAMARA Know Your Customer Age Verification 0.3.0 (r2.3), {@code {apiRoot}/kyc-age-verification/v0.3}.
 *
 * <p>{@code POST /verify} {@code {"phoneNumber"?,"ageThreshold",<identity attributes>?,
 * "includeContentLock"?,"includeParentalControl"?}} → {@code {"ageCheck":"true"|"false"|"not_available",
 * "verifiedStatus"?,"identityMatchScore"?,"contentLock"?,"parentalControl"?}}. The comparison is
 * made by sas-ecs over the operator's KYC records. A subscriber the source does not know is
 * {@code 404 IDENTIFIER_NOT_FOUND}; a known one without a birthdate is a {@code 200 not_available}.
 * No identity attribute is ever logged.</p>
 */
@Path("/kyc-age-verification/v0.3")
public class KycAgeVerificationResource extends SignalResource {

    private static final Logger LOG = LogManager.getLogger(KycAgeVerificationResource.class);

    public static final String SCOPE_VERIFY = "kyc-age-verification:verify";

    /** {@code VerifyRequestBody}; {@code ageThreshold} raw for the type check. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Request(String phoneNumber, Object ageThreshold, String idDocument, String name, String givenName,
                          String familyName, String middleNames, String familyNameAtBirth, String birthdate,
                          String email, Boolean includeContentLock, Boolean includeParentalControl) {
    }

    /** {@code VerifyResponseBody}. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Info(String ageCheck, Boolean verifiedStatus, Integer identityMatchScore, String contentLock,
                       String parentalControl) {
    }

    @POST
    @Path("/verify")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response verify(Request body, @HeaderParam("x-correlator") String xCorrelator,
                           @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("KYCAGE", "KYCAGE", correlator).detail("action", "verify");
        return audit(audit, doVerify(body, correlator, authorization, audit));
    }

    private Response doVerify(Request body, String correlator, String authorization, ApiAudit audit) {
        Long threshold = body == null ? null : integral(body.ageThreshold());
        if (threshold == null) {
            return error(400, CODE_INVALID_ARGUMENT, "ageThreshold is required, as an integer", correlator);
        }
        if (threshold < 0 || threshold > 120) {
            return error(400, CODE_OUT_OF_RANGE, "ageThreshold must be between 0 and 120", correlator);
        }
        if (body.birthdate() != null && fullDate(body.birthdate()) == null) {
            return error(400, CODE_INVALID_ARGUMENT, "birthdate must be YYYY-MM-DD", correlator);
        }
        Gate gate = open(body.phoneNumber(), SCOPE_VERIFY, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        KycAgeEvidence evidence = read(gate.msisdn(), new KycAgeQuery(threshold.intValue(), body.idDocument(),
                body.name(), body.givenName(), body.familyName(), body.middleNames(), body.familyNameAtBirth(),
                body.birthdate(), body.email(), Boolean.TRUE.equals(body.includeContentLock()),
                Boolean.TRUE.equals(body.includeParentalControl())));
        consume(gate);
        if (evidence == null) {
            audit.detail("evidence", "ABSENT");
            return notFound("no KYC record for the requested identifier", correlator);
        }
        audit.detail("ageCheck", evidence.ageCheck());
        LOG.info("[SAS] /kyc-age-verification/v0.3/verify msisdn={} ageCheck={} tenant={}", mask(gate.msisdn()),
                evidence.ageCheck(), gate.tenantId());
        return ok(new Info(evidence.ageCheck(), evidence.verifiedStatus(), evidence.identityMatchScore(),
                evidence.contentLock(), evidence.parentalControl()), correlator);
    }

    private KycAgeEvidence read(String msisdn, KycAgeQuery query) {
        try {
            return signals.kycAge(msisdn, query);
        } catch (RuntimeException e) {
            LOG.warn("[SAS] KYC evidence unreadable — no evidence");
            return null;
        }
    }
}
