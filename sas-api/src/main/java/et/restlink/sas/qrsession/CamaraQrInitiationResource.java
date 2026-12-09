/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.qrsession;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/**
 * The {@code /camara}-prefixed spelling of {@code GET /qr-session/v1/{id}/initiation}.
 *
 * <p>The other QR operations are aliased by
 * {@code et.restlink.sas.camara.CamaraQrSessionResource}; this read is aliased here
 * as its own, more specific root path (JAX-RS selects the root resource with the
 * most literal characters, so the two never compete). A pure delegate: no state,
 * no behaviour of its own. Folding this method into the alias class would be the
 * tidier home.</p>
 */
@Singleton
@Path("/camara/qr-session/v1/{id}/initiation")
public class CamaraQrInitiationResource {

    private final QrSessionResource delegate;

    @Inject
    public CamaraQrInitiationResource(QrSessionResource delegate) {
        this.delegate = delegate;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response initiation(@PathParam("id") String sessionId,
                               @HeaderParam("x-correlator") String xCorrelator) {
        return delegate.initiation(sessionId, xCorrelator);
    }
}
