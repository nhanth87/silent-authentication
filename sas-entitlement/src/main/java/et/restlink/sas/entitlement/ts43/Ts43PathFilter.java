/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import jakarta.inject.Inject;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.ext.Provider;

/**
 * Two routing decisions taken before a resource method is chosen:
 *
 * <ul>
 *   <li><strong>The configured path.</strong> The address of an entitlement server is by
 *       agreement (GSMA TS.43 v13.0 clause 2.1), so the path is a setting
 *       ({@value Ts43Config#PATH}); a JAX-RS path is not. A request on the configured
 *       path is handed to the resource class at its fixed internal path, and that
 *       internal path stops answering when it is not the configured one.</li>
 *   <li><strong>The former shape.</strong> {@code GET /ts43/challenge} and
 *       {@code POST /ts43/respond} answer only while
 *       {@value Ts43Config#LEGACY_SHAPE} is on. Off, they do not exist: 404, the same
 *       answer as any other unknown path, so a production server does not advertise
 *       that it once had them.</li>
 * </ul>
 */
@Provider
@PreMatching
public class Ts43PathFilter implements ContainerRequestFilter {

    static final String LEGACY_CHALLENGE = Ts43Config.INTERNAL_PATH + "/challenge";
    static final String LEGACY_RESPOND = Ts43Config.INTERNAL_PATH + "/respond";

    @Inject
    Ts43Config config;

    @Override
    public void filter(ContainerRequestContext context) {
        String path = normalise(context.getUriInfo().getPath());
        Route route = route(path, config.path(), config.legacyShapeEnabled());
        if (route == Route.NOT_FOUND) {
            context.abortWith(Response.status(Response.Status.NOT_FOUND).build());
        } else if (route == Route.TO_RESOURCE) {
            context.setRequestUri(UriBuilder.fromUri(context.getUriInfo().getRequestUri())
                    .replacePath(Ts43Config.INTERNAL_PATH).build());
        }
    }

    /** What happens to a request path. */
    enum Route {
        /** Not this filter's business, or already where it belongs. */
        UNCHANGED,
        /** The configured entitlement path: serve it with the resource class. */
        TO_RESOURCE,
        /** A path that must not answer. */
        NOT_FOUND
    }

    static Route route(String path, String configured, boolean legacyShape) {
        if (path.equals(LEGACY_CHALLENGE) || path.equals(LEGACY_RESPOND)) {
            return legacyShape ? Route.UNCHANGED : Route.NOT_FOUND;
        }
        if (configured.equals(Ts43Config.INTERNAL_PATH)) {
            return Route.UNCHANGED;
        }
        if (path.equals(configured)) {
            return Route.TO_RESOURCE;
        }
        return path.equals(Ts43Config.INTERNAL_PATH) ? Route.NOT_FOUND : Route.UNCHANGED;
    }

    /** With one leading slash and no trailing one. */
    static String normalise(String path) {
        String out = path == null ? "" : path;
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out.startsWith("/") ? out : "/" + out;
    }
}
