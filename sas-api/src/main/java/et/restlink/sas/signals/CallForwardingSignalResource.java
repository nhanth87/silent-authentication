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

import java.util.ArrayList;
import java.util.List;

/**
 * CAMARA Call Forwarding Signal 0.5.0 (r4.3), {@code {apiRoot}/call-forwarding-signal/v0.5}.
 *
 * <p>Evidence: one MAP ATSI to the own HLR (TS 29.002 clause 8.11.3) through sas-ecs, asking
 * for CFU, CFB, CFNRy and CFNRc; a service is active when its Ext-SS-Status has the A bit.
 * A bank uses it before a voice or SMS one-time code: an unconditional forwarding sends the
 * code to somebody else's phone.</p>
 *
 * <ul>
 *   <li>{@code POST /check-unconditional-forwarding} → {@code {"active":bool}}; the HLR not
 *       reporting CFU → {@code 404}.</li>
 *   <li>{@code POST /retrieve-forwardings} → the active services
 *       ({@code unconditional}, {@code conditional_busy}, {@code conditional_not_reachable},
 *       {@code conditional_no_answer}), or {@code ["inactive"]} when all four were reported
 *       inactive. A partial report with nothing active cannot say "inactive": {@code 404}.</li>
 * </ul>
 */
@Path("/call-forwarding-signal/v0.5")
public class CallForwardingSignalResource extends SignalResource {

    private static final Logger LOG = LogManager.getLogger(CallForwardingSignalResource.class);

    public static final String SCOPE_UNCONDITIONAL_CHECK = "call-forwarding-signal:unconditional-forwarding:check";
    public static final String SCOPE_FORWARDINGS_RETRIEVE = "call-forwarding-signal:forwardings:retrieve";
    static final String INACTIVE = "inactive";

    /** {@code CreateCallForwardingSignal}. */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record Request(String phoneNumber) {
    }

    /** {@code UnconditionalCallForwardingSignal}. */
    public record Unconditional(boolean active) {
    }

    @POST
    @Path("/check-unconditional-forwarding")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response checkUnconditional(Request body,
                                       @HeaderParam("x-correlator") String xCorrelator,
                                       @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("CALLFORWARDING", "CALLFORWARDING", correlator)
                .detail("action", "check-unconditional-forwarding");
        Gate gate = open(body == null ? null : body.phoneNumber(), SCOPE_UNCONDITIONAL_CHECK, authorization,
                correlator, audit);
        if (gate.rejection() != null) {
            return audit(audit, gate.rejection());
        }
        ForwardingEvidence evidence = read(gate.msisdn());
        consume(gate);
        Boolean active = evidence.active(Forwarding.UNCONDITIONAL);
        LOG.info("[SAS] /call-forwarding-signal/v0.5/check-unconditional-forwarding msisdn={} active={} tenant={}",
                mask(gate.msisdn()), active, gate.tenantId());
        if (active == null) {
            audit.detail("evidence", "ABSENT");
            return audit(audit, notFound("no unconditional-forwarding evidence for the requested identifier",
                    correlator));
        }
        audit.detail("active", active);
        return audit(audit, ok(new Unconditional(active), correlator));
    }

    @POST
    @Path("/retrieve-forwardings")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response retrieveForwardings(Request body,
                                        @HeaderParam("x-correlator") String xCorrelator,
                                        @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("CALLFORWARDING", "CALLFORWARDING", correlator)
                .detail("action", "retrieve-forwardings");
        Gate gate = open(body == null ? null : body.phoneNumber(), SCOPE_FORWARDINGS_RETRIEVE, authorization,
                correlator, audit);
        if (gate.rejection() != null) {
            return audit(audit, gate.rejection());
        }
        ForwardingEvidence evidence = read(gate.msisdn());
        consume(gate);
        List<String> active = new ArrayList<>();
        for (Forwarding f : Forwarding.values()) {
            if (Boolean.TRUE.equals(evidence.active(f))) {
                active.add(f.camaraName());
            }
        }
        if (active.isEmpty() && !evidence.complete()) {
            audit.detail("evidence", evidence.empty() ? "ABSENT" : "PARTIAL");
            return audit(audit, notFound("no complete call-forwarding evidence for the requested identifier",
                    correlator));
        }
        List<String> answer = active.isEmpty() ? List.of(INACTIVE) : List.copyOf(active);
        audit.detail("forwardings", String.join(",", answer));
        LOG.info("[SAS] /call-forwarding-signal/v0.5/retrieve-forwardings msisdn={} {} tenant={}",
                mask(gate.msisdn()), answer, gate.tenantId());
        return audit(audit, ok(answer, correlator));
    }

    private ForwardingEvidence read(String msisdn) {
        try {
            ForwardingEvidence e = signals == null ? null : signals.callForwarding(msisdn);
            return e == null ? ForwardingEvidence.none() : e;
        } catch (RuntimeException e) {
            LOG.error("[SAS] call-forwarding evidence lookup failed — failing closed", e);
            return ForwardingEvidence.none();
        }
    }
}
