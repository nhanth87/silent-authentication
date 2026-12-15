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

import et.restlink.sas.signals.LocationRequests.Area;
import et.restlink.sas.signals.LocationRequests.Verification;
import et.restlink.sas.signals.LocationRequests.VerifyRequest;

/**
 * CAMARA Device Location Verification 3.1.0 (DeviceLocation r4.3), {@code {apiRoot}/location-verification/v3}.
 *
 * <p>{@code POST /verify} {@code {"device"?,"area":{CIRCLE},"maxAge"?}} → {@code TRUE} when the circle
 * the network locates the device in lies within the requested one, {@code FALSE} when they do not
 * overlap, {@code PARTIAL} (with {@code matchRate} 1..99, (R ∩ N) / N) otherwise. The network
 * circle comes from sas-ecs; an unlocatable device or a location older than {@code maxAge} is a
 * {@code 422}, never a verdict.</p>
 */
@Path("/location-verification/v3")
public class LocationVerificationResource extends LocationSupport {

    private static final Logger LOG = LogManager.getLogger(LocationVerificationResource.class);

    public static final String SCOPE_VERIFY = "location-verification:verify";

    /** Share of the network circle inside the requested one that counts as fully contained. */
    private static final double CONTAINED = 99.99;

    @POST
    @Path("/verify")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response verify(VerifyRequest body, @HeaderParam("x-correlator") String xCorrelator,
                           @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("LOCATION", "LOCATION", correlator).detail("action", "verify");
        return audit(audit, doVerify(body, correlator, authorization, audit));
    }

    private Response doVerify(VerifyRequest body, String correlator, String authorization, ApiAudit audit) {
        Area area = body == null ? null : body.area();
        if (area == null || !"CIRCLE".equals(area.areaType()) || area.center() == null
                || area.center().latitude() == null || area.center().longitude() == null || area.radius() == null) {
            return error(400, CODE_INVALID_ARGUMENT, "area must be a CIRCLE with center and radius", correlator);
        }
        double lat = area.center().latitude();
        double lon = area.center().longitude();
        if (lat < -90 || lat > 90 || lon < -180 || lon > 180 || !(area.radius() >= 1)) {
            return error(400, CODE_INVALID_ARGUMENT, "area is outside latitude/longitude/radius limits", correlator);
        }
        Long maxAge = null;
        if (body.maxAge() != null && (maxAge = limit(body.maxAge(), 0)) == null) {
            return error(400, CODE_INVALID_ARGUMENT, "maxAge must be an integer of 0 or more", correlator);
        }
        Response deviceProblem = deviceProblem(body.device(), correlator);
        if (deviceProblem != null) {
            return deviceProblem;
        }
        Gate gate = open(devicePhone(body.device()), SCOPE_VERIFY, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        AreaEvidence net = read(gate.msisdn());
        consume(gate);
        if (net == null) {
            audit.detail("evidence", "ABSENT");
            return error(422, "LOCATION_VERIFICATION.UNABLE_TO_LOCATE", "the network cannot locate the device",
                    correlator);
        }
        if (maxAge != null && Duration.between(net.lastLocationTime(), Instant.now()).toSeconds() > maxAge) {
            return error(422, "LOCATION_VERIFICATION.UNABLE_TO_FULFILL_MAX_AGE",
                    "the network cannot provide a location as recent as maxAge", correlator);
        }
        double share = CircleGeometry.coveredShare(lat, lon, area.radius(), net.latitude(), net.longitude(),
                net.radius());
        String result;
        Integer matchRate = null;
        if (share >= CONTAINED) {
            result = "TRUE";
        } else if (share <= 0) {
            result = "FALSE";
        } else {
            result = "PARTIAL";
            matchRate = (int) Math.max(1, Math.min(99, Math.round(share)));
        }
        audit.detail("result", result);
        LOG.info("[SAS] /location-verification/v3/verify msisdn={} result={} tenant={}", mask(gate.msisdn()), result,
                gate.tenantId());
        return ok(new Verification(result, DateTimeFormatter.ISO_INSTANT.format(net.lastLocationTime()), matchRate,
                echo(body.device())), correlator);
    }

    private AreaEvidence read(String msisdn) {
        try {
            return signals.location(msisdn);
        } catch (RuntimeException e) {
            LOG.warn("[SAS] location evidence unreadable — no evidence");
            return null;
        }
    }
}
