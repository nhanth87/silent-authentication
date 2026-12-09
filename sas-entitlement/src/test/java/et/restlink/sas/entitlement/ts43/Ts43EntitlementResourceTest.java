/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.entitlement.ts43;

import jakarta.ws.rs.core.Response;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The HTTP face of the entitlement resource: what it reads from a request and how an
 * answer of the engine becomes a response (GSMA TS.43 v13.0 clauses 2.3, 2.4, 2.8.1
 * Figure 2, 2.9.1 and 2.10). The engine is a stand-in; nothing is decided here.
 */
class Ts43EntitlementResourceTest {

    private static final String RELAY = "application/vnd.gsma.eap-relay.v1.0+json";
    private static final String XML = "text/vnd.wap.connectivity-xml";
    private static final String NAI = "0636010000000001@nai.epc.mnc001.mcc636.3gppnetwork.org";
    private static final byte[] PACKET = {1, 1, 0, 8, 23, 1, 0, 0};

    private final List<Ts43Exchange> submitted = new ArrayList<>();
    private final List<Ts43Exchange> abandoned = new ArrayList<>();
    private Function<Ts43Exchange, CompletableFuture<Ts43Answer>> engineAnswer;
    private Ts43EntitlementResource resource;

    @BeforeEach
    void setUp() {
        Ts43Config config = new Ts43Config();
        config.path = "/ts43";
        config.sessionCookieSecure = true;
        resource = new Ts43EntitlementResource();
        resource.config = config;
        resource.engine = new Ts43Engine() {
            @Override
            public CompletableFuture<Ts43Answer> submit(Ts43Exchange exchange) {
                submitted.add(exchange);
                return engineAnswer.apply(exchange);
            }

            @Override
            public void abandon(Ts43Exchange exchange) {
                abandoned.add(exchange);
            }
        };
        engineAnswer = x -> CompletableFuture.completedFuture(
                Ts43Answer.relay(PACKET, Ts43Answer.Session.OPENED));
    }

    private static Map<String, List<String>> round1() {
        Map<String, List<String>> q = new LinkedHashMap<>();
        q.put("EAP_ID", List.of(NAI));
        q.put("terminal_id", List.of("356938035643809"));
        q.put("app", List.of("ap2014"));
        q.put("app_name", List.of("Google-OGI"));
        q.put("entitlement_version", List.of("12.0"));
        q.put("vers", List.of("1"));
        return q;
    }

    private Response get(Map<String, List<String>> query, String accept) {
        return resource.serve(false, query, null, accept, null, null, null, "203.0.113.7");
    }

    private Response post(String contentType, String accept, String cookie, String body) {
        return resource.serve(true, Map.of(), contentType, accept, cookie, null, body, "203.0.113.7");
    }

    // ---- round 1 ------------------------------------------------------------------------

    @Test
    void theChallengeIsARelayBodyWithASessionCookie() {
        Response response = get(round1(), RELAY);

        assertEquals(200, response.getStatus());
        assertEquals(RELAY, response.getHeaderString("Content-Type"));
        assertEquals("{\"eap-relay-packet\":\"" + Base64.getEncoder().encodeToString(PACKET) + "\"}",
                response.getEntity());
        Ts43Exchange exchange = submitted.get(0);
        assertEquals(Ts43Exchange.Kind.DEVICE_REQUEST, exchange.kind());
        assertEquals(NAI, exchange.request().eapId());
        assertTrue(exchange.relayAccepted());
        assertEquals("203.0.113.7", exchange.sourceAddress());
        // Figure 2 step 3: Set-Cookie. The value is the session the engine was given.
        String cookie = response.getHeaderString("Set-Cookie");
        assertNotNull(cookie);
        assertTrue(cookie.startsWith("TS43SESSION=" + exchange.sessionId() + ";"), cookie);
        assertTrue(cookie.contains("; Path=/ts43"), cookie);
        assertTrue(cookie.contains("; HttpOnly"), cookie);
        assertTrue(cookie.contains("; Secure"), cookie);
        assertTrue(cookie.contains("; Max-Age=45"), cookie);
        assertTrue(exchange.sessionId().length() >= 43, "256 random bits");
    }

    @Test
    void everyRequestOpensItsOwnSession() {
        get(round1(), RELAY);
        get(round1(), RELAY);
        assertNotEquals(submitted.get(0).sessionId(), submitted.get(1).sessionId());
        assertNotEquals(submitted.get(0).id(), submitted.get(1).id());
    }

    @Test
    void whetherTheClientTakesTheRelayTypeIsReadFromAccept() {
        // Figure 2 shows both values on the GET, the Google guide only the relay one;
        // a client that sends no Accept, or a wildcard, takes anything.
        for (String accept : new String[] {RELAY, RELAY + ", " + XML, null, "", "*/*",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "APPLICATION/VND.GSMA.EAP-RELAY.V1.0+JSON"}) {
            submitted.clear();
            get(round1(), accept);
            assertTrue(submitted.get(0).relayAccepted(), String.valueOf(accept));
        }
        submitted.clear();
        get(round1(), XML);
        assertFalse(submitted.get(0).relayAccepted(), "only the document type");
    }

    // ---- round 2 ------------------------------------------------------------------------

    @Test
    void theEapResponseIsAPostWithTheCookieAndTheRelayBody() {
        engineAnswer = x -> CompletableFuture.completedFuture(Ts43Answer.document(
                Ts43Document.of(1, 3600).withToken("auth", 3600).withApplication("ap2014", Map.of()),
                Ts43Answer.Session.CLOSED));

        Response response = post(RELAY, RELAY + "," + XML, "other=1; TS43SESSION=abc123; x=y",
                "{\"eap-relay-packet\":\"" + Base64.getEncoder().encodeToString(PACKET) + "\"}");

        Ts43Exchange exchange = submitted.get(0);
        assertEquals(Ts43Exchange.Kind.EAP_RESPONSE, exchange.kind());
        assertEquals("abc123", exchange.sessionId());
        assertArrayEquals(PACKET, exchange.eapPacket());
        assertNull(exchange.request());
        assertEquals(200, response.getStatus());
        assertEquals(XML, response.getHeaderString("Content-Type"));
        assertTrue(((String) response.getEntity()).contains("<parm name=\"token\" value=\"auth\"/>"));
        assertEquals("no-store", response.getHeaderString("Cache-Control"), "the document carries a token");
        assertTrue(response.getHeaderString("Set-Cookie").contains("Max-Age=0"), "the session is over");
    }

    @Test
    void aRelayPostThatCannotBeContinuedIsRefusedWithoutReachingTheEngine() {
        String body = "{\"eap-relay-packet\":\"AQEACBcBAAA=\"}";
        assertEquals(400, post(RELAY, RELAY, null, body).getStatus(), "no cookie");
        assertEquals(400, post(RELAY, RELAY, "unrelated=1", body).getStatus(), "no session cookie");
        assertEquals(400, post(RELAY, RELAY, "TS43SESSION=abc", "{\"eap-relay-packet\":5}").getStatus());
        assertEquals(400, post(RELAY, RELAY, "TS43SESSION=abc", "").getStatus());
        assertEquals(400, post(RELAY, RELAY, "TS43SESSION=" + "a".repeat(500), body).getStatus(),
                "not a session this server could have issued");
        assertTrue(submitted.isEmpty());
    }

    @Test
    void anotherChallengeGoesOutUnderTheSameCookie() {
        engineAnswer = x -> CompletableFuture.completedFuture(
                Ts43Answer.relay(PACKET, Ts43Answer.Session.CONTINUED));
        Response response = post(RELAY, RELAY + "," + XML, "TS43SESSION=abc123",
                "{\"eap-relay-packet\":\"AQEACBcBAAA=\"}");
        assertEquals(200, response.getStatus());
        assertEquals(RELAY, response.getHeaderString("Content-Type"));
        assertNull(response.getHeaderString("Set-Cookie"));
    }

    // ---- parameters by POST (clause 2.4) --------------------------------------------------

    @Test
    void aJsonPostCarriesTheParametersInItsBody() {
        post("application/json; charset=UTF-8", "application/json", null,
                "{\"terminal_id\":\"x\",\"entitlement_version\":\"12.0\",\"app\":\"ap2014\",\"token\":\"t\"}");
        assertEquals(Ts43Exchange.Kind.DEVICE_REQUEST, submitted.get(0).kind());
        assertEquals("t", submitted.get(0).request().token());
        assertEquals(Ts43Exchange.Format.JSON, submitted.get(0).format());

        assertEquals(400, post("text/plain", null, null, "{\"app\":\"ap2014\"}").getStatus(),
                "clause 2.4: the body is application/json");
        assertEquals(400, post(null, null, null, "{\"app\":\"ap2014\"}").getStatus());
    }

    @Test
    void aTemporaryTokenMakesItAnApplicationServerRequest() {
        engineAnswer = x -> CompletableFuture.completedFuture(Ts43Answer.document(
                Ts43Document.of(1, 3600).withApplication("ap2014", Ts43Document.phoneNumber("+251911111111")),
                Ts43Answer.Session.UNTOUCHED));
        Response response = resource.serve(true, Map.of(), "application/json", "application/json", null, "api-key",
                "{\"requestor_id\":\"191fd7cc-f7cd-4bb4-a5d2-455ae1fb9a19\",\"temporary_token\":\"tt\","
                        + "\"entitlement_version\":\"12.0\",\"app\":\"ap2014\",\"operation\":\"GetPhoneNumber\"}",
                "198.51.100.1");
        Ts43Exchange exchange = submitted.get(0);
        assertEquals(Ts43Exchange.Kind.SERVER_REQUEST, exchange.kind());
        assertEquals("api-key", exchange.apiKey());
        assertEquals("application/json", response.getHeaderString("Content-Type"));
        assertEquals("{\"Vers\":{\"version\":\"1\",\"validity\":\"3600\"},\"ap2014\":{\"MSISDN\":\"+251911111111\"}}",
                response.getEntity());
    }

    // ---- which document form (clause 2.9.1) -----------------------------------------------

    @Test
    void theDocumentFormFollowsAccept() {
        Map<String, Ts43Exchange.Format> expected = new LinkedHashMap<>();
        expected.put(XML, Ts43Exchange.Format.XML);
        expected.put(RELAY + "," + XML, Ts43Exchange.Format.XML);
        expected.put("application/json", Ts43Exchange.Format.JSON);
        expected.put("application/json, " + XML, Ts43Exchange.Format.XML);
        expected.put("*/*", Ts43Exchange.Format.XML);
        expected.put(null, Ts43Exchange.Format.XML);
        expected.forEach((accept, format) -> {
            submitted.clear();
            get(round1(), accept);
            assertEquals(format, submitted.get(0).format(), String.valueOf(accept));
        });
    }

    // ---- refusals (clause 2.10, Table 13) -------------------------------------------------

    @Test
    void aMalformedRequestIs400AndNeverReachesTheEngine() {
        Map<String, List<String>> q = round1();
        q.put("entitlement_version", List.of("twelve"));
        Response response = get(q, RELAY);
        assertEquals(400, response.getStatus());
        assertNull(response.getEntity());
        assertTrue(submitted.isEmpty());
    }

    @Test
    void aRefusalIsAStatusWithoutABody() {
        for (int status : new int[] {400, 401, 403, 404, 500, 511}) {
            engineAnswer = x -> CompletableFuture.completedFuture(
                    Ts43Answer.refused(status, Ts43Answer.Session.UNTOUCHED, "the reason, for the log"));
            Response response = get(round1(), RELAY);
            assertEquals(status, response.getStatus());
            assertNull(response.getEntity(), "no reason on the wire");
            assertNull(response.getHeaderString("Set-Cookie"));
        }
    }

    @Test
    void unsupportedProtocolVersionIs406WithItsReasonPhrase() {
        // Clause 2.5: 406 including a Reason-Phrase set to "protocol not supported".
        engineAnswer = x -> CompletableFuture.completedFuture(
                Ts43Answer.refused(406, Ts43Answer.Session.UNTOUCHED, "protocol not supported"));
        Response response = get(round1(), RELAY);
        assertEquals(406, response.getStatus());
        assertEquals("protocol not supported", response.getStatusInfo().getReasonPhrase());
    }

    @Test
    void anOperationThatIsNotOfferedIs405WithAnAllowHeader() {
        engineAnswer = x -> CompletableFuture.completedFuture(
                Ts43Answer.refused(405, Ts43Answer.Session.UNTOUCHED, "operation not supported"));
        Response response = get(round1(), XML);
        assertEquals(405, response.getStatus());
        assertEquals("GET, POST", response.getHeaderString("Allow"));
    }

    @Test
    void temporaryUnavailabilityIs503WithRetryAfter() {
        engineAnswer = x -> CompletableFuture.completedFuture(
                Ts43Answer.unavailable(17, Ts43Answer.Session.UNTOUCHED, "vector source"));
        Response response = get(round1(), RELAY);
        assertEquals(503, response.getStatus());
        assertEquals("17", response.getHeaderString("Retry-After"));
    }

    @Test
    void anEngineThatFailsOrNeverAnswersIs503AndTheExchangeIsAbandoned() {
        engineAnswer = x -> CompletableFuture.failedFuture(new IllegalStateException("boom"));
        Response failed = get(round1(), RELAY);
        assertEquals(503, failed.getStatus());
        assertNotNull(failed.getHeaderString("Retry-After"));
        assertEquals(1, abandoned.size());

        resource.budgetMs = 50;
        engineAnswer = x -> new CompletableFuture<>();
        assertEquals(503, get(round1(), RELAY).getStatus());
        assertEquals(2, abandoned.size());
    }
}
