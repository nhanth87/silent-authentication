/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.signals.LocationRequests.Area;
import et.restlink.sas.signals.LocationRequests.Device;
import et.restlink.sas.signals.LocationRequests.Point;
import et.restlink.sas.signals.LocationRequests.RetrieveRequest;
import et.restlink.sas.signals.LocationRequests.VerifyRequest;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.atomic.AtomicReference;

import static et.restlink.sas.signals.SignalTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** Device Location Retrieval / Verification and KYC Age Verification over a stub evidence port. */
class LocationAndKycAgeTest {

    private static final String N = "+251911111111";
    /** The network circle: 800 m around Addis Ababa. */
    private static final double LAT = 9.03;
    private static final double LON = 38.74;

    private final AtomicReference<AreaEvidence> area = new AtomicReference<>();
    private final AtomicReference<KycAgeEvidence> kyc = new AtomicReference<>();
    private final AtomicReference<KycAgeQuery> lastQuery = new AtomicReference<>();
    private final NetworkSignalPort port = new NetworkSignalPort() {
        @Override
        public ChangeEvidence deviceChange(String m) {
            throw new AssertionError();
        }

        @Override
        public ForwardingEvidence callForwarding(String m) {
            throw new AssertionError();
        }

        @Override
        public SubscriptionEvidence subscription(String m) {
            throw new AssertionError();
        }

        @Override
        public AreaEvidence location(String m) {
            return area.get();
        }

        @Override
        public KycAgeEvidence kycAge(String m, KycAgeQuery q) {
            lastQuery.set(q);
            return kyc.get();
        }
    };

    private void locatedMinutesAgo(long minutes) {
        area.set(new AreaEvidence(LAT, LON, 800, Instant.now().minus(minutes, ChronoUnit.MINUTES)));
    }

    private LocationRetrievalResource retrieval() throws Exception {
        return wire(new LocationRetrievalResource(), port, false);
    }

    private LocationVerificationResource verification() throws Exception {
        return wire(new LocationVerificationResource(), port, false);
    }

    private static Device phone() {
        return new Device(N, null, null, null);
    }

    private static Area circle(double lat, double lon, double radius) {
        return new Area("CIRCLE", new Point(lat, lon), radius);
    }

    // ---- retrieval ----

    @Test
    void retrieveAnswersTheCircleAndWhenItWasLocated() throws Exception {
        locatedMinutesAgo(2);
        var n = body(retrieval().retrieve(new RetrieveRequest(phone(), null, null), "c", "Bearer lab"), 200);
        assertEquals("CIRCLE", n.at("/area/areaType").asText());
        assertEquals(LAT, n.at("/area/center/latitude").asDouble(), 1e-9);
        assertEquals(800, n.at("/area/radius").asDouble(), 1e-9);
        assertEquals(N, n.at("/device/phoneNumber").asText());
        assertTrue(Instant.parse(n.get("lastLocationTime").asText()).isBefore(Instant.now()));
    }

    @Test
    void retrieveFailsClosedAndHonoursTheLimits() throws Exception {
        assertError(422, "LOCATION_RETRIEVAL.UNABLE_TO_LOCATE",
                retrieval().retrieve(new RetrieveRequest(phone(), null, null), "c", "Bearer lab"));
        locatedMinutesAgo(5);
        assertError(422, "LOCATION_RETRIEVAL.UNABLE_TO_FULFILL_MAX_AGE",
                retrieval().retrieve(new RetrieveRequest(phone(), 0, null), "c", "Bearer lab"));
        assertError(422, "LOCATION_RETRIEVAL.UNABLE_TO_FULFILL_MAX_AGE",
                retrieval().retrieve(new RetrieveRequest(phone(), 60, null), "c", "Bearer lab"));
        assertEquals(200, retrieval().retrieve(new RetrieveRequest(phone(), 600, null), "c", "Bearer lab").getStatus());
        assertError(422, "LOCATION_RETRIEVAL.UNABLE_TO_FULFILL_MAX_SURFACE",
                retrieval().retrieve(new RetrieveRequest(phone(), null, 1000), "c", "Bearer lab"));
        assertEquals(200, retrieval().retrieve(new RetrieveRequest(phone(), null, 3_000_000), "c", "Bearer lab")
                .getStatus());
    }

    @Test
    void retrieveRejectsMalformedAndUnsupportedInput() throws Exception {
        locatedMinutesAgo(1);
        assertError(400, "INVALID_ARGUMENT",
                retrieval().retrieve(new RetrieveRequest(phone(), "ten", null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT",
                retrieval().retrieve(new RetrieveRequest(phone(), -1, null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT",
                retrieval().retrieve(new RetrieveRequest(phone(), null, 0), "c", "Bearer lab"));
        assertError(422, "UNSUPPORTED_IDENTIFIER", retrieval().retrieve(new RetrieveRequest(
                new Device(null, "203.0.113.5", null, null), null, null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", retrieval().retrieve(new RetrieveRequest(
                new Device(null, null, null, null), null, null), "c", "Bearer lab"));
        assertError(422, "MISSING_IDENTIFIER",
                retrieval().retrieve(new RetrieveRequest(null, null, null), "c", "Bearer lab"));
    }

    @Test
    void retrieveNeedsItsScopeAndSpendsTheToken() throws Exception {
        locatedMinutesAgo(1);
        LocationRetrievalResource r = wire(new LocationRetrievalResource(), port, true);
        assertError(403, "PERMISSION_DENIED", r.retrieve(new RetrieveRequest(phone(), null, null), "c",
                bearer("location-verification:verify", null)));
        String ok = bearer("location-retrieval:read", null);
        assertEquals(200, r.retrieve(new RetrieveRequest(phone(), null, null), "c", ok).getStatus());
        assertError(401, "UNAUTHENTICATED", r.retrieve(new RetrieveRequest(phone(), null, null), "c", ok));
        // a 3-legged token names the subject: a device on top of it is unnecessary
        assertError(422, "UNNECESSARY_IDENTIFIER", r.retrieve(new RetrieveRequest(phone(), null, null), "c",
                bearer("location-retrieval:read", N)));
        assertEquals(200, r.retrieve(new RetrieveRequest(null, null, null), "c",
                bearer("location-retrieval:read", N)).getStatus());
    }

    // ---- verification ----

    private String verify(Area requested, Object maxAge) throws Exception {
        var n = body(verification().verify(new VerifyRequest(phone(), requested, maxAge), "c", "Bearer lab"), 200);
        return n.get("verificationResult").asText() + (n.has("matchRate") ? ":" + n.get("matchRate").asInt() : "");
    }

    @Test
    void verifyTrueFalseAndPartial() throws Exception {
        locatedMinutesAgo(1);
        assertEquals("TRUE", verify(circle(LAT, LON, 5000), null));           // network circle inside the request
        assertEquals("FALSE", verify(circle(LAT + 1, LON, 5000), null));      // ~111 km away
        // same radius, centres 800 m apart (0.0072° of latitude): about 39 % of the network circle
        String partial = verify(circle(LAT + 0.0072, LON, 800), null);
        assertTrue(partial.startsWith("PARTIAL:"), partial);
        int rate = Integer.parseInt(partial.substring(8));
        assertTrue(rate > 30 && rate < 45, partial);
        // a request smaller than the network circle covers part of it
        assertTrue(verify(circle(LAT, LON, 100), null).startsWith("PARTIAL:"));
    }

    @Test
    void verifyFailsClosed() throws Exception {
        assertError(422, "LOCATION_VERIFICATION.UNABLE_TO_LOCATE", verification().verify(
                new VerifyRequest(phone(), circle(LAT, LON, 5000), null), "c", "Bearer lab"));
        locatedMinutesAgo(10);
        assertError(422, "LOCATION_VERIFICATION.UNABLE_TO_FULFILL_MAX_AGE", verification().verify(
                new VerifyRequest(phone(), circle(LAT, LON, 5000), 30), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", verification().verify(
                new VerifyRequest(phone(), null, null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", verification().verify(
                new VerifyRequest(phone(), new Area("POLYGON", null, null), null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", verification().verify(
                new VerifyRequest(phone(), circle(95, LON, 100), null), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", verification().verify(
                new VerifyRequest(phone(), circle(LAT, LON, 0), null), "c", "Bearer lab"));
    }

    @Test
    void circleGeometryAgreesWithTheClosedForm() {
        assertEquals(100.0, CircleGeometry.coveredShare(LAT, LON, 1000, LAT, LON, 500), 1e-6);
        assertEquals(0.0, CircleGeometry.coveredShare(LAT + 1, LON, 1000, LAT, LON, 500), 1e-6);
        assertEquals(6.25, CircleGeometry.coveredShare(LAT, LON, 125, LAT, LON, 500), 1e-6);
        // two equal circles whose centres are one radius apart overlap by 2/3 - sqrt(3)/(2 pi) of one
        double expected = 100 * (2.0 / 3 - Math.sqrt(3) / (2 * Math.PI));
        double d = 1000;                                    // metres
        double dLat = Math.toDegrees(d / 6_371_000.0);
        assertEquals(expected, CircleGeometry.coveredShare(LAT + dLat, LON, 1000, LAT, LON, 1000), 0.01);
    }

    // ---- KYC age ----

    private KycAgeVerificationResource age() throws Exception {
        return wire(new KycAgeVerificationResource(), port, false);
    }

    private static KycAgeVerificationResource.Request request(Object threshold) {
        return new KycAgeVerificationResource.Request(N, threshold, null, null, "Abebe", null, null, null,
                "1990-05-01", null, true, null);
    }

    @Test
    void kycAgeAnswersWhatTheOperatorSays() throws Exception {
        kyc.set(new KycAgeEvidence("true", true, 100, "false", null));
        var n = body(age().verify(request(18), "c", "Bearer lab"), 200);
        assertEquals("true", n.get("ageCheck").asText());
        assertTrue(n.get("verifiedStatus").asBoolean());
        assertEquals(100, n.get("identityMatchScore").asInt());
        assertEquals("false", n.get("contentLock").asText());
        assertFalse(n.has("parentalControl"));
        assertEquals(18, lastQuery.get().ageThreshold());
        assertTrue(lastQuery.get().includeContentLock());

        kyc.set(new KycAgeEvidence("not_available", null, null, null, null));
        assertEquals("not_available", body(age().verify(request(18), "c", "Bearer lab"), 200).get("ageCheck").asText());
    }

    @Test
    void kycAgeFailsClosedAndValidates() throws Exception {
        assertError(404, "IDENTIFIER_NOT_FOUND", age().verify(request(18), "c", "Bearer lab"));
        kyc.set(new KycAgeEvidence("true", true, null, null, null));
        assertError(400, "INVALID_ARGUMENT", age().verify(request("18"), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", age().verify(request(null), "c", "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", age().verify(request(121), "c", "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", age().verify(request(-1), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", age().verify(new KycAgeVerificationResource.Request(N, 18, null, null,
                null, null, null, null, "01/05/1990", null, null, null), "c", "Bearer lab"));
        assertError(422, "MISSING_IDENTIFIER", age().verify(new KycAgeVerificationResource.Request(null, 18, null,
                null, null, null, null, null, null, null, null, null), "c", "Bearer lab"));
    }

    @Test
    void kycAgeNeedsItsScope() throws Exception {
        kyc.set(new KycAgeEvidence("true", true, null, null, null));
        KycAgeVerificationResource r = wire(new KycAgeVerificationResource(), port, true);
        assertError(403, "PERMISSION_DENIED", r.verify(request(18), "c", bearer("kyc-tenure:check-tenure", null)));
        KycAgeVerificationResource.Request noPhone = new KycAgeVerificationResource.Request(null, 18, null, null,
                null, null, null, null, null, null, null, null);
        assertEquals(200, r.verify(noPhone, "c", bearer("kyc-age-verification:verify", N)).getStatus());
    }
}
