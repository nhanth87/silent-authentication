/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import io.vertx.core.http.HttpServerRequest;

import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * The entitlement resource of GSMA TS.43 v13.0 — one URL for every phase, by GET and by
 * POST (clauses 2.1, 2.3, 2.4), as Android Telephony and an application server use it
 * for the Device and User Information application ({@code app=ap2014}):
 *
 * <pre>
 * GET  ?EAP_ID=0&lt;IMSI&gt;@…&amp;app=ap2014&amp;…          Accept: eap-relay
 *        200 eap-relay {"eap-relay-packet"}  Set-Cookie              clause 2.8.1, Figure 2
 * POST {"eap-relay-packet"}  Cookie          Content-Type: eap-relay
 *        200 eap-relay (another EAP request)  |  200 document: VERS, TOKEN, APPLICATION
 * GET  ?token=…&amp;operation=AcquireTemporaryToken&amp;operation_targets=GetPhoneNumber
 *        200 document: TemporaryToken, TemporaryTokenExpiry, OperationTargets   clause 6.5.7
 * POST {"requestor_id","temporary_token","operation":"GetPhoneNumber",…}   application/json
 *        200 document: MSISDN — to a registered application server only      clause 13.1.2
 * </pre>
 *
 * <p><strong>This class decides nothing and holds no state</strong> (gate H24). It reads
 * the request into a {@link Ts43Exchange}, submits it, awaits the {@link Ts43Answer} and
 * writes it out. The EAP session, the vector fetch, the tokens and every status code
 * come from the entitlement SBB.</p>
 *
 * <p><strong>Open to devices.</strong> A handset has no credential before EAP-AKA, so the
 * resource is reachable without one; what an unauthenticated request can obtain is an
 * EAP request and nothing else, and how often it can obtain one is limited in the SBB
 * before any vector is fetched.</p>
 *
 * <p><strong>Refusals carry no body.</strong> Clause 2.10 (Table 13) defines status codes
 * only. The reason of a refusal goes to the server log, which never holds an IMSI, a
 * number or a token.</p>
 *
 * <p>The class is mapped at {@value Ts43Config#INTERNAL_PATH};
 * {@link Ts43PathFilter} serves it at the configured path.</p>
 */
@Path(Ts43Config.INTERNAL_PATH)
public class Ts43EntitlementResource {

    private static final Logger LOG = LogManager.getLogger(Ts43EntitlementResource.class);

    /** The session cookie of clause 2.8.1 (Figure 2: {@code Set-Cookie} / {@code Cookie}). */
    static final String SESSION_COOKIE = "TS43SESSION";

    /** Longest session value looked at; one of ours is 43 characters. */
    private static final int MAX_SESSION_LENGTH = 128;

    /** Largest request body read: a parameter object with three tokens of up to 4 kB each. */
    private static final int MAX_BODY_OCTETS = 16 * 1024;

    /** Clause 2.5: the Reason-Phrase of a 406. */
    private static final String PROTOCOL_NOT_SUPPORTED = "protocol not supported";

    /** {@code Retry-After} when the engine itself did not answer. */
    private static final long ENGINE_RETRY_AFTER_SECONDS = 5L;

    private static final SecureRandom RANDOM = new SecureRandom();

    /** Whole-request ceiling: one vector fetch and one number lookup, each bounded on its own. */
    long budgetMs = 5_000L;

    @Inject
    Ts43Engine engine;

    @Inject
    Ts43Config config;

    @GET
    public Response get(@Context UriInfo uri, @Context HttpHeaders headers,
                        @Context HttpServerRequest request) {
        return withReasonPhrase(request, serve(false, uri.getQueryParameters(), null,
                headers.getHeaderString(HttpHeaders.ACCEPT), headers.getHeaderString(HttpHeaders.COOKIE),
                headers.getHeaderString("X-Api-Key"), null, sourceOf(request)));
    }

    @POST
    @Consumes(MediaType.WILDCARD)
    public Response post(@Context UriInfo uri, @Context HttpHeaders headers,
                         @Context HttpServerRequest request, InputStream body) {
        String text;
        try {
            byte[] octets = body == null ? new byte[0] : body.readNBytes(MAX_BODY_OCTETS + 1);
            if (octets.length > MAX_BODY_OCTETS) {
                return write(Ts43Answer.refused(400, Ts43Answer.Session.UNTOUCHED, "body too large"), null);
            }
            text = new String(octets, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return write(Ts43Answer.refused(400, Ts43Answer.Session.UNTOUCHED, "body unreadable"), null);
        }
        return withReasonPhrase(request, serve(true, uri.getQueryParameters(),
                headers.getHeaderString(HttpHeaders.CONTENT_TYPE), headers.getHeaderString(HttpHeaders.ACCEPT),
                headers.getHeaderString(HttpHeaders.COOKIE), headers.getHeaderString("X-Api-Key"), text,
                sourceOf(request)));
    }

    /**
     * Clause 2.5: a 406 carries the Reason-Phrase "protocol not supported". The JAX-RS
     * layer writes the standard phrase of a status code whatever the response object
     * says, so the phrase is set on the HTTP response underneath it. HTTP/2 has no
     * reason phrase; there the status code is all a client gets.
     */
    private static Response withReasonPhrase(HttpServerRequest request, Response response) {
        if (response.getStatus() == 406 && request != null) {
            request.response().setStatusMessage(PROTOCOL_NOT_SUPPORTED);
        }
        return response;
    }

    /**
     * One request, in the terms of HTTP only.
     *
     * @param query       the decoded query parameters
     * @param contentType the request's {@code Content-Type}, or null
     * @param accept      its {@code Accept}, or null
     * @param cookie      its {@code Cookie}, or null
     * @param source      the address it came from, or null
     */
    Response serve(boolean post, Map<String, List<String>> query, String contentType, String accept,
                   String cookie, String apiKey, String body, String source) {
        Ts43Exchange.Format format = formatOf(accept);
        String id = "ts43-" + UUID.randomUUID();
        Ts43Exchange exchange;
        try {
            if (post && isMediaType(contentType, Ts43Names.MEDIA_EAP_RELAY)) {
                // Clause 2.8.1, Figure 2 step 4: the answer to an EAP request, under the
                // cookie of that request. Without the cookie there is nothing to continue.
                String session = sessionOf(cookie);
                if (session == null) {
                    return write(Ts43Answer.refused(400, Ts43Answer.Session.UNTOUCHED,
                            "EAP relay body without a session cookie"), null);
                }
                exchange = Ts43Exchange.eapResponse(id, session, EapRelay.decode(body), source, format);
            } else {
                Ts43Request request;
                if (post) {
                    // Clause 2.4: the parameters as a JSON object, Content-Type application/json.
                    if (!isMediaType(contentType, Ts43Names.MEDIA_JSON)) {
                        return write(Ts43Answer.refused(400, Ts43Answer.Session.UNTOUCHED,
                                "POST body is neither application/json nor the EAP relay type"), null);
                    }
                    request = Ts43Request.ofJson(body);
                } else {
                    request = Ts43Request.ofQuery(query);
                }
                exchange = request.temporaryToken() != null
                        ? Ts43Exchange.server(id, request, source, format, apiKey)
                        : Ts43Exchange.device(id, request, newSession(), source, acceptsRelay(accept), format);
            }
        } catch (Ts43Request.Rejected e) {
            return write(Ts43Answer.refused(e.status(), Ts43Answer.Session.UNTOUCHED, e.getMessage()), null);
        } catch (EapRelay.MalformedException e) {
            return write(Ts43Answer.refused(400, Ts43Answer.Session.UNTOUCHED, e.getMessage()), null);
        }
        Ts43Answer answer = await(exchange);
        LOG.info("[ts43] {} {} -> {}", exchange.kind(), exchange.id(), answer);
        return write(answer, exchange);
    }

    private Ts43Answer await(Ts43Exchange exchange) {
        try {
            Ts43Answer answer = engine.submit(exchange).get(budgetMs, TimeUnit.MILLISECONDS);
            if (answer != null) {
                return answer;
            }
        } catch (TimeoutException te) {
            LOG.warn("[ts43] engine budget exhausted {}", exchange.id());
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException ee) {
            LOG.warn("[ts43] engine failed {}", exchange.id(), ee.getCause());
        }
        engine.abandon(exchange);
        // Clause 2.10, Table 13: a temporary error is 503 with Retry-After.
        return Ts43Answer.unavailable(ENGINE_RETRY_AFTER_SECONDS,
                exchange.kind() == Ts43Exchange.Kind.EAP_RESPONSE
                        ? Ts43Answer.Session.CLOSED : Ts43Answer.Session.UNTOUCHED,
                "entitlement engine did not answer");
    }

    // ---- writing the answer -------------------------------------------------------------

    private Response write(Ts43Answer answer, Ts43Exchange exchange) {
        Response.ResponseBuilder response;
        switch (answer.body()) {
            case EAP_RELAY -> response = Response.status(answer.status())
                    .header(HttpHeaders.CONTENT_TYPE, Ts43Names.MEDIA_EAP_RELAY)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .entity(EapRelay.encode(answer.eapPacket()));
            case DOCUMENT -> {
                boolean json = exchange != null && exchange.format() == Ts43Exchange.Format.JSON;
                // The document carries a token or a number: it is not to be stored on the way.
                response = Response.status(answer.status())
                        .header(HttpHeaders.CONTENT_TYPE, json ? Ts43Names.MEDIA_JSON : Ts43Names.MEDIA_XML)
                        .header(HttpHeaders.CACHE_CONTROL, "no-store")
                        .entity(json ? answer.document().toJson() : answer.document().toXml());
            }
            default -> {
                // Clause 2.5 asks for a Reason-Phrase with 406; no other refusal says why.
                response = answer.status() == 406
                        ? Response.status(406, PROTOCOL_NOT_SUPPORTED)
                        : Response.status(answer.status());
                if (answer.status() == 503) {
                    response.header(HttpHeaders.RETRY_AFTER, Long.toString(answer.retryAfterSeconds()));
                }
                if (answer.status() == 405) {
                    // TS.43 uses 405 for an operation that is not offered (Table 13); HTTP
                    // wants the methods of the resource with it.
                    response.header(HttpHeaders.ALLOW, "GET, POST");
                }
            }
        }
        if (answer.session() == Ts43Answer.Session.OPENED && exchange != null) {
            response.header(HttpHeaders.SET_COOKIE, cookie(exchange.sessionId(), Ts43Config.SESSION_TTL_SECONDS));
        } else if (answer.session() == Ts43Answer.Session.CLOSED) {
            response.header(HttpHeaders.SET_COOKIE, cookie("", 0));
        }
        return response.build();
    }

    /**
     * The session cookie: unguessable value, this resource's path only, not readable by
     * script, gone when the session's budget is, and {@code Secure} unless the lab
     * profile serves plain HTTP.
     */
    private String cookie(String value, long maxAgeSeconds) {
        return SESSION_COOKIE + "=" + value + "; Path=" + config.path() + "; Max-Age=" + maxAgeSeconds
                + "; HttpOnly; SameSite=Strict" + (config.sessionCookieSecure() ? "; Secure" : "");
    }

    // ---- reading the request ------------------------------------------------------------

    private static String newSession() {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /** The value of the session cookie in a {@code Cookie} header, or null. */
    private static String sessionOf(String cookieHeader) {
        if (cookieHeader == null) {
            return null;
        }
        for (String pair : cookieHeader.split(";")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).trim().equals(SESSION_COOKIE)) {
                String value = pair.substring(eq + 1).trim();
                boolean plausible = !value.isEmpty() && value.length() <= MAX_SESSION_LENGTH
                        && value.chars().allMatch(c -> c == '-' || c == '_'
                        || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'));
                return plausible ? value : null;
            }
        }
        return null;
    }

    /** True when a {@code Content-Type} value is {@code type}, parameters aside. */
    private static boolean isMediaType(String contentType, String type) {
        if (contentType == null) {
            return false;
        }
        int semicolon = contentType.indexOf(';');
        String bare = (semicolon < 0 ? contentType : contentType.substring(0, semicolon)).trim();
        return bare.equalsIgnoreCase(type);
    }

    /**
     * True when the client takes the EAP relay media type (clause 2.8.1, Figure 2 step 1:
     * that is how it shows it can do EAP-AKA). A request without {@code Accept}, or with
     * a wildcard, takes any type.
     */
    private static boolean acceptsRelay(String accept) {
        if (accept == null || accept.isBlank()) {
            return true;
        }
        String lower = accept.toLowerCase(Locale.ROOT);
        return lower.contains(Ts43Names.MEDIA_EAP_RELAY) || lower.contains("*/*")
                || lower.contains("application/*");
    }

    /**
     * The document form (clause 2.9.1): XML unless the client names JSON and not the XML
     * type — Android asks for the XML type, the Firebase server for
     * {@code application/json} (Google carrier onboarding guide v2.0, Annex A).
     */
    private static Ts43Exchange.Format formatOf(String accept) {
        if (accept == null) {
            return Ts43Exchange.Format.XML;
        }
        String lower = accept.toLowerCase(Locale.ROOT);
        if (lower.contains(Ts43Names.MEDIA_XML)) {
            return Ts43Exchange.Format.XML;
        }
        // "application/json" itself, not the "+json" suffix of the relay type.
        for (String range : lower.split(",")) {
            int semicolon = range.indexOf(';');
            if ((semicolon < 0 ? range : range.substring(0, semicolon)).trim().equals(Ts43Names.MEDIA_JSON)) {
                return Ts43Exchange.Format.JSON;
            }
        }
        return Ts43Exchange.Format.XML;
    }

    private static String sourceOf(HttpServerRequest request) {
        return request == null || request.remoteAddress() == null ? null : request.remoteAddress().host();
    }
}
