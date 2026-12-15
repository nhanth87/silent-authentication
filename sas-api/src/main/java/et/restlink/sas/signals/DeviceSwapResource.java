/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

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

/**
 * CAMARA Device Swap 1.1.0 (r4.3), {@code {apiRoot}/device-swap/v1}.
 *
 * <p>Evidence: sas-ecs keeps an MSISDN→IMEI history from the IMEI that MAP ATI to the own
 * HLR returns (TS 29.002 clause 8.11.1, v3 context), on the first 14 digits (TAC+SNR): a new
 * software version of the same handset is not a device swap. The IMEI never reaches the
 * gateway.</p>
 *
 * <ul>
 *   <li>{@code POST /check} {@code {"phoneNumber"?,"maxAge"?}} → {@code {"swapped":bool}};
 *       {@code maxAge} hours, integer 1..2400, default 240 (not an integer →
 *       {@code 400 INVALID_ARGUMENT}, outside → {@code 400 OUT_OF_RANGE}). A history that
 *       began less than {@code maxAge} ago without a change cannot say "not swapped":
 *       {@code 404 IDENTIFIER_NOT_FOUND}.</li>
 *   <li>{@code POST /retrieve-date} {@code {"phoneNumber"?}} →
 *       {@code {"latestDeviceChange":"<RFC 3339>"}} after a change, or
 *       {@code {"latestDeviceChange":null,"monitoredPeriod":N}} = no change in the last N
 *       days (1..999). Under one day of history: {@code 404}.</li>
 * </ul>
 *
 * <p>Scopes {@value #SCOPE_CHECK} and {@value #SCOPE_RETRIEVE_DATE}; the family scope
 * {@code device-swap} the spec still lists grants both.</p>
 */
@Path("/device-swap/v1")
public class DeviceSwapResource extends SignalResource {

    private static final Logger LOG = LogManager.getLogger(DeviceSwapResource.class);

    public static final String SCOPE_CHECK = "device-swap:check";
    public static final String SCOPE_RETRIEVE_DATE = "device-swap:retrieve-date";
    public static final int DEFAULT_MAX_AGE_HOURS = 240;
    public static final int MAX_AGE_HOURS_LIMIT = 2400;
    static final int MONITORED_PERIOD_MAX_DAYS = 999;

    @POST
    @Path("/check")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response check(DeviceSwapRequests.Check body,
                          @HeaderParam("x-correlator") String xCorrelator,
                          @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("DEVICESWAP", "DEVICESWAP", correlator).detail("action", "check");
        return audit(audit, doCheck(body, correlator, authorization, audit));
    }

    private Response doCheck(DeviceSwapRequests.Check body, String correlator, String authorization,
                             ApiAudit audit) {
        int maxAge = DEFAULT_MAX_AGE_HOURS;
        Object raw = body == null ? null : body.maxAge();
        if (raw != null) {
            Long requested = integral(raw);
            if (requested == null) {
                return error(400, CODE_INVALID_ARGUMENT, "maxAge must be an integer number of hours", correlator);
            }
            if (requested < 1 || requested > MAX_AGE_HOURS_LIMIT) {
                return error(400, CODE_OUT_OF_RANGE, "maxAge must be between 1 and " + MAX_AGE_HOURS_LIMIT
                        + " hours", correlator);
            }
            maxAge = requested.intValue();
        }
        audit.detail("maxAgeHours", maxAge);
        Gate gate = open(body == null ? null : body.phoneNumber(), SCOPE_CHECK, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        ChangeEvidence change = read(gate.msisdn());
        consume(gate);
        Boolean swapped = change.changedWithin(Duration.ofHours(maxAge), Instant.now());
        audit.detail("evidence", change.state().name());
        if (swapped == null) {
            LOG.info("[SAS] /device-swap/v1/check msisdn={} no answer for {}h (fail-closed 404)",
                    mask(gate.msisdn()), maxAge);
            return notFound(change.state() == ChangeEvidence.State.MONITORED
                    ? "the device history of this number does not yet cover " + maxAge + " hours"
                    : "no device-change evidence for the requested identifier", correlator);
        }
        audit.detail("swapped", swapped);
        LOG.info("[SAS] /device-swap/v1/check msisdn={} swapped={} maxAge={}h tenant={}",
                mask(gate.msisdn()), swapped, maxAge, gate.tenantId());
        return ok(new DeviceSwapRequests.CheckInfo(swapped), correlator);
    }

    @POST
    @Path("/retrieve-date")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response retrieveDate(DeviceSwapRequests.RetrieveDate body,
                                 @HeaderParam("x-correlator") String xCorrelator,
                                 @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("DEVICESWAP", "DEVICESWAP", correlator).detail("action", "retrieve-date");
        Gate gate = open(body == null ? null : body.phoneNumber(), SCOPE_RETRIEVE_DATE, authorization, correlator,
                audit);
        if (gate.rejection() != null) {
            return audit(audit, gate.rejection());
        }
        ChangeEvidence change = read(gate.msisdn());
        consume(gate);
        audit.detail("evidence", change.state().name());
        Response answer = switch (change.state()) {
            case CHANGED -> ok(DeviceSwapRequests.Info.of(change.at()), correlator);
            case MONITORED -> {
                long days = Duration.between(change.at(), Instant.now()).toDays();
                yield days < 1
                        ? notFound("the device history of this number is shorter than one day", correlator)
                        : ok(DeviceSwapRequests.Info.noChangeFor((int) Math.min(days, MONITORED_PERIOD_MAX_DAYS)),
                                correlator);
            }
            case NO_EVIDENCE -> notFound("no device-change evidence for the requested identifier", correlator);
        };
        LOG.info("[SAS] /device-swap/v1/retrieve-date msisdn={} {} tenant={}", mask(gate.msisdn()),
                change.state(), gate.tenantId());
        return audit(audit, answer);
    }

    private ChangeEvidence read(String msisdn) {
        try {
            ChangeEvidence e = signals == null ? null : signals.deviceChange(msisdn);
            return e == null ? ChangeEvidence.noEvidence() : e;
        } catch (RuntimeException e) {
            LOG.error("[SAS] device-change evidence lookup failed — failing closed", e);
            return ChangeEvidence.noEvidence();
        }
    }
}
