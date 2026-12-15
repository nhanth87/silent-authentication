/*
 * CAMARA NV v2 bank backend SDK — Restlink (Ethiopia).
 * Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.nvbackend;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/** Device Swap, Call Forwarding Signal, Number Recycling, KYC Tenure and the login bundle. */
class FraudSignalsTest {

    private HttpServer server;
    private String base;
    /** path → {status, body} */
    private final Map<String, Object[]> answers = new ConcurrentHashMap<>();
    private final List<String> bodies = new CopyOnWriteArrayList<>();
    private final List<String> tokenScopes = new CopyOnWriteArrayList<>();
    private NumberVerificationBackend nv;
    private final AccessToken token = new AccessToken("at", false, 300, null, null);

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String path = ex.getRequestURI().getPath();
            if (path.equals("/token")) {
                tokenScopes.add(java.net.URLDecoder.decode(body, StandardCharsets.UTF_8));
                reply(ex, 200, "{\"access_token\":\"cc\",\"token_type\":\"Bearer\",\"expires_in\":300}");
                return;
            }
            bodies.add(path + " " + body);
            Object[] a = answers.getOrDefault(path, new Object[] {404,
                    "{\"status\":404,\"code\":\"IDENTIFIER_NOT_FOUND\",\"message\":\"x\"}"});
            reply(ex, (Integer) a[0], (String) a[1]);
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
        nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
                "https://sas.example.et/authorize", base + "/token", base + "/bc-authorize",
                base + "/camara", "bank-a", "https://bank.example/cb", null, null, null, null),
                new PendingAuthorizations(), null);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void answer(String path, int status, String body) {
        answers.put("/camara" + path, new Object[] {status, body});
    }

    private static void reply(HttpExchange ex, int status, String json) throws IOException {
        byte[] out = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, out.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(out);
        }
    }

    @Test
    void locationRetrieveReadsOnlyACompleteCircle() throws Exception {
        answer("/location-retrieval/v1/retrieve", 200, "{\"lastLocationTime\":\"2026-12-16T01:00:00Z\","
                + "\"area\":{\"areaType\":\"CIRCLE\",\"center\":{\"latitude\":9.03,\"longitude\":38.74},"
                + "\"radius\":800.0},\"device\":{\"phoneNumber\":\"+251911111111\"}}");
        var loc = nv.locationRetrieve(token, "+251911111111", 60);
        assertEquals(9.03, loc.area().latitude());
        assertEquals(38.74, loc.area().longitude());
        assertEquals(800.0, loc.area().radius());
        assertEquals(Instant.parse("2026-12-16T01:00:00Z"), loc.lastLocationTime());
        assertEquals("/camara/location-retrieval/v1/retrieve {\"device\":{\"phoneNumber\":\"+251911111111\"},"
                + "\"maxAge\":60}", bodies.get(0));
        answer("/location-retrieval/v1/retrieve", 200, "{\"lastLocationTime\":\"2026-12-16T01:00:00Z\"}");
        assertThrows(NvApiException.class, () -> nv.locationRetrieve(token, null, null));
        answer("/location-retrieval/v1/retrieve", 422, "{\"status\":422,\"code\":"
                + "\"LOCATION_RETRIEVAL.UNABLE_TO_LOCATE\",\"message\":\"x\"}");
        assertEquals("LOCATION_RETRIEVAL.UNABLE_TO_LOCATE",
                assertThrows(NvApiException.class, () -> nv.locationRetrieve(token, null, null)).code());
    }

    @Test
    void locationVerifyReturnsExactlyOneOfThreeVerdicts() throws Exception {
        var area = new NumberVerificationBackend.Circle(9.03, 38.74, 5000);
        answer("/location-verification/v3/verify", 200,
                "{\"verificationResult\":\"PARTIAL\",\"lastLocationTime\":\"2026-12-16T01:00:00Z\",\"matchRate\":42}");
        var v = nv.locationVerify(token, "+251911111111", area, null);
        assertEquals("PARTIAL", v.result());
        assertEquals(42, v.matchRate());
        assertTrue(bodies.get(0).contains("\"area\":{\"areaType\":\"CIRCLE\",\"center\":{\"latitude\":9.03,"
                + "\"longitude\":38.74},\"radius\":5000.0}"), bodies.get(0));
        answer("/location-verification/v3/verify", 200,
                "{\"verificationResult\":\"MAYBE\",\"lastLocationTime\":\"2026-12-16T01:00:00Z\"}");
        assertThrows(NvApiException.class, () -> nv.locationVerify(token, null, area, null));
        answer("/location-verification/v3/verify", 422, "{\"status\":422,\"code\":"
                + "\"LOCATION_VERIFICATION.UNABLE_TO_FULFILL_MAX_AGE\",\"message\":\"x\"}");
        assertEquals("LOCATION_VERIFICATION.UNABLE_TO_FULFILL_MAX_AGE",
                assertThrows(NvApiException.class, () -> nv.locationVerify(token, null, area, 30)).code());
    }

    @Test
    void kycAgeIsNeverABooleanAndNotAvailableIsNotOfAge() throws Exception {
        answer("/kyc-age-verification/v0.3/verify", 200,
                "{\"ageCheck\":\"true\",\"verifiedStatus\":true,\"identityMatchScore\":90,\"contentLock\":\"false\"}");
        var identity = new NumberVerificationBackend.KycIdentity(null, null, "Abebe", null, null, null,
                LocalDate.parse("1990-05-01"), null);
        var a = nv.kycAgeVerify(token, "+251911111111", 18, identity, true, false);
        assertTrue(a.ofAge());
        assertEquals(Boolean.TRUE, a.verifiedStatus());
        assertEquals(90, a.identityMatchScore());
        assertEquals("false", a.contentLock());
        assertEquals("/camara/kyc-age-verification/v0.3/verify {\"phoneNumber\":\"+251911111111\","
                + "\"ageThreshold\":18,\"givenName\":\"Abebe\",\"birthdate\":\"1990-05-01\","
                + "\"includeContentLock\":true}", bodies.get(0));
        answer("/kyc-age-verification/v0.3/verify", 200, "{\"ageCheck\":\"not_available\"}");
        assertFalse(nv.kycAgeVerify(token, "+251911111111", 18, null, false, false).ofAge());
        answer("/kyc-age-verification/v0.3/verify", 200, "{\"ageCheck\":true}");
        assertThrows(NvApiException.class, () -> nv.kycAgeVerify(token, "+251911111111", 18, null, false, false));
        answer("/kyc-age-verification/v0.3/verify", 404, "{\"status\":404,\"code\":\"IDENTIFIER_NOT_FOUND\",\"message\":\"x\"}");
        assertEquals("IDENTIFIER_NOT_FOUND", assertThrows(NvApiException.class,
                () -> nv.kycAgeVerify(token, "+251911111111", 18, null, false, false)).code());
    }

    @Test
    void numberVerificationV1CallsTheV1Paths() throws Exception {
        answer("/number-verification/v2/verify", 200, "{\"devicePhoneNumberVerified\":false}");
        answer("/number-verification/v1/verify", 200, "{\"devicePhoneNumberVerified\":true}");
        answer("/number-verification/v1/device-phone-number", 200, "{\"devicePhoneNumber\":\"+251911111111\"}");
        NumberVerificationBackend v1 = nv.withNumberVerification(NumberVerificationBackend.NvApiVersion.V1);
        assertEquals(NumberVerificationBackend.NvApiVersion.V2, nv.numberVerificationVersion());
        assertFalse(nv.verify(token, "+251911111111"));
        assertTrue(v1.verify(token, "+251911111111"));
        assertEquals("+251911111111", v1.devicePhoneNumber(token));
        answer("/number-verification/v1/device-phone-number", 403,
                "{\"status\":403,\"code\":\"INVALID_TOKEN_CONTEXT\",\"message\":\"x\"}");
        assertEquals("INVALID_TOKEN_CONTEXT",
                assertThrows(NvApiException.class, () -> v1.devicePhoneNumber(token)).code());
    }

    @Test
    void deviceSwapCheckSendsTheWindowAndReadsOnlyAnExplicitBoolean() throws Exception {
        answer("/device-swap/v1/check", 200, "{\"swapped\":true}");
        assertTrue(nv.deviceSwapCheck(token, "+251911111111", 72));
        assertEquals("/camara/device-swap/v1/check {\"phoneNumber\":\"+251911111111\",\"maxAge\":72}", bodies.get(0));
        answer("/device-swap/v1/check", 200, "{\"swapped\":false}");
        assertFalse(nv.deviceSwapCheck(token, 24));
        assertEquals("/camara/device-swap/v1/check {\"maxAge\":24}", bodies.get(1));
        answer("/device-swap/v1/check", 200, "{}");
        assertThrows(NvApiException.class, () -> nv.deviceSwapCheck(token, 24));
        answer("/device-swap/v1/check", 404, "{\"status\":404,\"code\":\"IDENTIFIER_NOT_FOUND\",\"message\":\"x\"}");
        assertEquals("IDENTIFIER_NOT_FOUND", assertThrows(NvApiException.class,
                () -> nv.deviceSwapCheck(token, 24)).code());
        assertThrows(IllegalArgumentException.class, () -> nv.deviceSwapCheck(token, 0));
    }

    @Test
    void deviceSwapRetrieveDateReadsBothShapes() throws Exception {
        answer("/device-swap/v1/retrieve-date", 200, "{\"latestDeviceChange\":\"2026-12-01T10:00:00+02:00\"}");
        assertEquals(Instant.parse("2026-12-01T08:00:00Z"), nv.deviceSwapRetrieveDate(token, null).latestDeviceChange());
        answer("/device-swap/v1/retrieve-date", 200, "{\"latestDeviceChange\":null,\"monitoredPeriod\":40}");
        var quiet = nv.deviceSwapRetrieveDate(token, null);
        assertNull(quiet.latestDeviceChange());
        assertEquals(40, quiet.monitoredPeriod());
        answer("/device-swap/v1/retrieve-date", 200, "{\"latestDeviceChange\":\"monday\"}");
        assertThrows(NvApiException.class, () -> nv.deviceSwapRetrieveDate(token, null));
    }

    @Test
    void callForwarding() throws Exception {
        answer("/call-forwarding-signal/v0.5/check-unconditional-forwarding", 200, "{\"active\":true}");
        assertTrue(nv.unconditionalForwardingActive(token, "+251911111111"));
        answer("/call-forwarding-signal/v0.5/retrieve-forwardings", 200,
                "[ \"unconditional\", \"conditional_busy\" ]");
        assertEquals(List.of("unconditional", "conditional_busy"), nv.callForwardings(token, null));
        answer("/call-forwarding-signal/v0.5/retrieve-forwardings", 200, "[\"inactive\"]");
        assertEquals(List.of("inactive"), nv.callForwardings(token, null));
        answer("/call-forwarding-signal/v0.5/retrieve-forwardings", 200, "[]");
        assertThrows(NvApiException.class, () -> nv.callForwardings(token, null));
        answer("/call-forwarding-signal/v0.5/retrieve-forwardings", 200, "{\"active\":false}");
        assertThrows(NvApiException.class, () -> nv.callForwardings(token, null));
    }

    @Test
    void stringArrayAcceptsOnlyAFlatListOfNames() {
        assertEquals(List.of("a_b", "c"), NumberVerificationBackend.stringArray("[\"a_b\",\"c\"]"));
        assertNull(NumberVerificationBackend.stringArray("[\"a\",]"));
        assertNull(NumberVerificationBackend.stringArray("[\"a\" \"b\"]"));
        assertNull(NumberVerificationBackend.stringArray("[1]"));
        assertNull(NumberVerificationBackend.stringArray("{}"));
    }

    @Test
    void numberRecyclingAndTenureSendTheDate() throws Exception {
        answer("/number-recycling/v0.3/check", 200, "{\"phoneNumberRecycled\":true}");
        assertTrue(nv.numberRecycled(token, "+251911111111", LocalDate.parse("2024-01-02")));
        assertEquals("/camara/number-recycling/v0.3/check "
                + "{\"phoneNumber\":\"+251911111111\",\"specifiedDate\":\"2024-01-02\"}", bodies.get(0));
        answer("/kyc-tenure/v0.3/check-tenure", 200, "{\"tenureDateCheck\":true,\"contractType\":\"PAYM\"}");
        assertEquals(new NumberVerificationBackend.Tenure(true, "PAYM"),
                nv.kycTenure(token, null, LocalDate.parse("2025-06-01")));
        answer("/kyc-tenure/v0.3/check-tenure", 400, "{\"status\":400,\"code\":\"OUT_OF_RANGE\",\"message\":\"x\"}");
        assertEquals("OUT_OF_RANGE", assertThrows(NvApiException.class,
                () -> nv.kycTenure(token, null, LocalDate.parse("2000-01-01"))).code());
    }

    @Test
    void riskSignalsUseOneTwoLeggedTokenPerCheckAndKeepUnknownsUnknown() throws Exception {
        answer("/sim-swap/v2/check", 200, "{\"swapped\":false}");
        answer("/device-swap/v1/check", 200, "{\"swapped\":true}");
        // forwarding: no answer configured → 404 → unknown
        var r = nv.riskSignals("+251911111111", 72, 48);
        assertEquals(Boolean.FALSE, r.simSwapped());
        assertEquals(Boolean.TRUE, r.deviceSwapped());
        assertNull(r.unconditionalForwarding());
        assertTrue(r.anyRaised());
        assertFalse(r.allClear());
        assertEquals(3, tokenScopes.size());
        assertTrue(tokenScopes.get(0).contains("grant_type=client_credentials"));
        assertTrue(tokenScopes.get(0).contains("sim-swap:check"));
        assertTrue(tokenScopes.get(1).contains("device-swap:check"));
        assertTrue(tokenScopes.get(2).contains("call-forwarding-signal:unconditional-forwarding:check"));
        assertTrue(bodies.get(1).contains("\"maxAge\":48"));

        answer("/device-swap/v1/check", 200, "{\"swapped\":false}");
        answer("/call-forwarding-signal/v0.5/check-unconditional-forwarding", 200, "{\"active\":false}");
        assertTrue(nv.riskSignals("+251911111111", 72, 48).allClear());
    }
}
