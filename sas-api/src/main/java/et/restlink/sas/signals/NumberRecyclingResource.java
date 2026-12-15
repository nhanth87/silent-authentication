/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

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
 * CAMARA Number Recycling 0.3.0 (r3.3), {@code {apiRoot}/number-recycling/v0.3}.
 *
 * <p>{@code POST /check} {@code {"phoneNumber"?,"specifiedDate":"YYYY-MM-DD"}} →
 * {@code {"phoneNumberRecycled":bool}}: true when the number passed to another contract holder
 * after {@code specifiedDate} (the day the current holder got it is later than that day; the
 * same day is not). A port-in is not a recycling.</p>
 *
 * <p>{@code specifiedDate} missing or not a full-date → {@code 400 INVALID_ARGUMENT}; in the
 * future or before the operator's evaluable window → {@code 400 OUT_OF_RANGE}. The window
 * belongs to the number's record, so it is known only after the record is read.</p>
 *
 * <p>Evidence: the operator's subscription record through sas-ecs
 * {@code /subscription/retrieve}. Production has no such source until an operator BSS
 * adapter exists; every call then answers {@code 404}.</p>
 */
@Path("/number-recycling/v0.3")
public class NumberRecyclingResource extends SignalResource {

    private static final Logger LOG = LogManager.getLogger(NumberRecyclingResource.class);

    public static final String SCOPE_CHECK = "number-recycling:check";

    /** {@code CreateCheckNumRecycling}; {@code specifiedDate} raw for the type check. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Request(String phoneNumber, Object specifiedDate) {
    }

    /** {@code CheckNumRecyclingInfo}. */
    public record Info(boolean phoneNumberRecycled) {
    }

    @POST
    @Path("/check")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response check(Request body,
                          @HeaderParam("x-correlator") String xCorrelator,
                          @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("NUMBERRECYCLING", "NUMBERRECYCLING", correlator).detail("action", "check");
        return audit(audit, doCheck(body, correlator, authorization, audit));
    }

    private Response doCheck(Request body, String correlator, String authorization, ApiAudit audit) {
        LocalDate specified = fullDate(body == null ? null : body.specifiedDate());
        if (specified == null) {
            return error(400, CODE_INVALID_ARGUMENT, "specifiedDate is required, as YYYY-MM-DD", correlator);
        }
        if (specified.isAfter(today())) {
            return error(400, CODE_OUT_OF_RANGE, "specifiedDate is in the future", correlator);
        }
        Gate gate = open(body.phoneNumber(), SCOPE_CHECK, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        SubscriptionEvidence record = SubscriptionResources.read(signals, gate.msisdn(), LOG);
        consume(gate);
        if (record == null) {
            audit.detail("evidence", "ABSENT");
            return notFound("no subscription record for the requested identifier", correlator);
        }
        if (specified.isBefore(record.evaluableFrom())) {
            return error(400, CODE_OUT_OF_RANGE, "specifiedDate is earlier than the earliest date this operator "
                    + "can evaluate (" + record.evaluableFrom() + ")", correlator);
        }
        boolean recycled = record.numberAssignedSince().isAfter(specified);
        audit.detail("recycled", recycled);
        LOG.info("[SAS] /number-recycling/v0.3/check msisdn={} recycled={} tenant={}", mask(gate.msisdn()),
                recycled, gate.tenantId());
        return ok(new Info(recycled), correlator);
    }
}
