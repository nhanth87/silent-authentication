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
import et.restlink.sas.signals.LocationRequests.Location;
import et.restlink.sas.signals.LocationRequests.Point;
import et.restlink.sas.signals.LocationRequests.RetrieveRequest;

/**
 * CAMARA Device Location Retrieval 1.0.0 (DeviceLocation r4.3), {@code {apiRoot}/location-retrieval/v1}.
 *
 * <p>{@code POST /retrieve} {@code {"device"?,"maxAge"?,"maxSurface"?}} → {@code {lastLocationTime,
 * area:{CIRCLE},device?}}. The area is the coverage circle of the serving cell, from sas-ecs
 * ({@code /location/retrieve}); the cell identity never reaches the gateway. No location, a
 * location older than {@code maxAge}, or a circle larger than {@code maxSurface} is a
 * {@code 422}; never a made-up area.</p>
 */
@Path("/location-retrieval/v1")
public class LocationRetrievalResource extends LocationSupport {

    private static final Logger LOG = LogManager.getLogger(LocationRetrievalResource.class);

    public static final String SCOPE_READ = "location-retrieval:read";

    @POST
    @Path("/retrieve")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response retrieve(RetrieveRequest body, @HeaderParam("x-correlator") String xCorrelator,
                             @HeaderParam("Authorization") String authorization) {
        String correlator = correlator(xCorrelator);
        ApiAudit audit = ApiAudit.start("LOCATION", "LOCATION", correlator).detail("action", "retrieve");
        return audit(audit, doRetrieve(body == null ? new RetrieveRequest(null, null, null) : body,
                correlator, authorization, audit));
    }

    private Response doRetrieve(RetrieveRequest body, String correlator, String authorization, ApiAudit audit) {
        Long maxAge = null;
        if (body.maxAge() != null && (maxAge = limit(body.maxAge(), 0)) == null) {
            return error(400, CODE_INVALID_ARGUMENT, "maxAge must be an integer of 0 or more", correlator);
        }
        Long maxSurface = null;
        if (body.maxSurface() != null && (maxSurface = limit(body.maxSurface(), 1)) == null) {
            return error(400, CODE_INVALID_ARGUMENT, "maxSurface must be an integer of 1 or more", correlator);
        }
        Response deviceProblem = deviceProblem(body.device(), correlator);
        if (deviceProblem != null) {
            return deviceProblem;
        }
        Gate gate = open(devicePhone(body.device()), SCOPE_READ, authorization, correlator, audit);
        if (gate.rejection() != null) {
            return gate.rejection();
        }
        AreaEvidence area = read(gate.msisdn());
        consume(gate);
        if (area == null) {
            audit.detail("evidence", "ABSENT");
            return error(422, "LOCATION_RETRIEVAL.UNABLE_TO_LOCATE", "the network cannot locate the device",
                    correlator);
        }
        if (maxAge != null && Duration.between(area.lastLocationTime(), Instant.now()).toSeconds() > maxAge) {
            return error(422, "LOCATION_RETRIEVAL.UNABLE_TO_FULFILL_MAX_AGE",
                    "the network cannot provide a location as recent as maxAge", correlator);
        }
        double surface = Math.PI * area.radius() * area.radius();
        if (maxSurface != null && surface > maxSurface) {
            return error(422, "LOCATION_RETRIEVAL.UNABLE_TO_FULFILL_MAX_SURFACE",
                    "the network cannot provide an area within maxSurface", correlator);
        }
        LOG.info("[SAS] /location-retrieval/v1/retrieve msisdn={} tenant={}", mask(gate.msisdn()), gate.tenantId());
        return ok(new Location(DateTimeFormatter.ISO_INSTANT.format(area.lastLocationTime()),
                new Area("CIRCLE", new Point(area.latitude(), area.longitude()), area.radius()),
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
