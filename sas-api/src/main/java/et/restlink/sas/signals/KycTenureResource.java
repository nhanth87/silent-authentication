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

import java.time.LocalDate;

/**
 * CAMARA KYC Tenure 0.3.0 (r3.4), {@code {apiRoot}/kyc-tenure/v0.3}.
 *
 * <p>{@code POST /check-tenure} {@code {"phoneNumber"?,"tenureDate":"YYYY-MM-DD"}} →
 * {@code {"tenureDateCheck":bool,"contractType"?}}. With R the operator's threshold
 * (evaluable from), S the start of the number's continuous subscription (resets on porting),
 * D the tenure date and T today, as the spec's table has it:</p>
 *
 * <ul>
 *   <li>D &lt; R or D &gt; T → {@code 400 OUT_OF_RANGE};</li>
 *   <li>S ≤ D → {@code true} (this includes S &lt; R: tenure covers every date from R on);</li>
 *   <li>D &lt; S → {@code false}.</li>
 * </ul>
 *
 * <p>{@code contractType} is {@code PAYG}, {@code PAYM} or {@code Business}, and is left out
 * when the record does not say.</p>
 */
@Path("/kyc-tenure/v0.3")
public class KycTenureResource extends SignalResource {

    private static final Logger LOG = LogManager.getLogger(KycTenureResource.class);

    public static final String SCOPE_CHECK_TENURE = "kyc-tenure:check-tenure";

    /** {@code Tenure}; {@code tenureDate} raw for the type check. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Request(String phoneNumber, Object tenureDate) {
    }

    /** {@code TenureInfo}. */
    public record Info(boolean tenureDateCheck,
                       @JsonInclude(JsonInclude.Include.NON_NULL) String contractType) {
    }

    @POST
    @Path("/check-tenure")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response checkTenure(Request body,
                                @HeaderParam("x-correlator") String xCorrelator,
                                @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("KYCTENURE", "KYCTENURE", correlator).detail("action", "check-tenure");
        return audit(audit, doCheck(body, correlator, authorization, audit));
    }

    private Response doCheck(Request body, String correlator, String authorization, ApiAudit audit) {
        LocalDate tenureDate = fullDate(body == null ? null : body.tenureDate());
        if (tenureDate == null) {
            return error(400, CODE_INVALID_ARGUMENT, "tenureDate is required, as YYYY-MM-DD", correlator);
        }
        if (tenureDate.isAfter(today())) {
            return error(400, CODE_OUT_OF_RANGE, "the provided tenureDate is in the future", correlator);
        }
        Gate gate = open(body.phoneNumber(), SCOPE_CHECK_TENURE, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        SubscriptionEvidence record = SubscriptionResources.read(signals, gate.msisdn(), LOG);
        consume(gate);
        if (record == null) {
            audit.detail("evidence", "ABSENT");
            return notFound("no subscription record for the requested identifier", correlator);
        }
        if (tenureDate.isBefore(record.evaluableFrom())) {
            return error(400, CODE_OUT_OF_RANGE, "the provided tenureDate is earlier than the earliest date for "
                    + "which this operator can verify tenure (" + record.evaluableFrom() + ")", correlator);
        }
        boolean check = !record.subscriberSince().isAfter(tenureDate);
        audit.detail("tenureDateCheck", check);
        LOG.info("[SAS] /kyc-tenure/v0.3/check-tenure msisdn={} check={} tenant={}", mask(gate.msisdn()), check,
                gate.tenantId());
        return ok(new Info(check, camaraContractType(record.contractType())), correlator);
    }

    static String camaraContractType(String type) {
        if (type == null) {
            return null;
        }
        return switch (type) {
            case "PAYG" -> "PAYG";
            case "PAYM" -> "PAYM";
            case "BUSINESS" -> "Business";
            default -> null;
        };
    }
}
