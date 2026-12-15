/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import et.restlink.sas.signals.DeviceSwapRequests.Check;
import et.restlink.sas.signals.DeviceSwapRequests.RetrieveDate;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

import static et.restlink.sas.signals.SignalTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** CAMARA Device Swap 1.1.0: the window, the history that is too short, the gates, fail closed. */
class DeviceSwapResourceTest {

    private static final String N = "+251911111111";
    private final AtomicReference<ChangeEvidence> answer = new AtomicReference<>(ChangeEvidence.noEvidence());
    private final NetworkSignalPort port = new NetworkSignalPort() {
        @Override
        public ChangeEvidence deviceChange(String msisdn) {
            assertEquals(N, msisdn);
            return answer.get();
        }

        @Override
        public ForwardingEvidence callForwarding(String msisdn) {
            throw new AssertionError();
        }

        @Override
        public SubscriptionEvidence subscription(String msisdn) {
            throw new AssertionError();
        }
    };

    private DeviceSwapResource lab() throws Exception {
        return wire(new DeviceSwapResource(), port, false);
    }

    private static Instant hoursAgo(long h) {
        return Instant.now().minus(Duration.ofHours(h));
    }

    @Test
    void recentChangeIsASwapInsideTheWindowOnly() throws Exception {
        answer.set(ChangeEvidence.changedAt(hoursAgo(30)));
        assertTrue(body(lab().check(new Check(N, null), "c1", "Bearer lab"), 200).get("swapped").asBoolean());
        assertTrue(body(lab().check(new Check(N, 48), "c2", "Bearer lab"), 200).get("swapped").asBoolean());
        assertFalse(body(lab().check(new Check(N, 24), "c3", "Bearer lab"), 200).get("swapped").asBoolean());
    }

    @Test
    void historyLongerThanTheWindowWithoutAChangeIsNotASwap() throws Exception {
        answer.set(ChangeEvidence.noChangeSince(hoursAgo(300)));
        assertEquals("{\"swapped\":false}", json(lab().check(new Check(N, null), "c", "Bearer lab")));
    }

    @Test
    void historyShorterThanTheWindowHasNoAnswer() throws Exception {
        answer.set(ChangeEvidence.noChangeSince(hoursAgo(5)));
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().check(new Check(N, 240), "c", "Bearer lab"));
        assertFalse(body(lab().check(new Check(N, 4), "c", "Bearer lab"), 200).get("swapped").asBoolean());
    }

    @Test
    void noEvidenceIsNeverNotSwapped() throws Exception {
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().check(new Check(N, null), "c", "Bearer lab"));
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().retrieveDate(new RetrieveDate(N), "c", "Bearer lab"));
    }

    @Test
    void aFailingPortFailsClosed() throws Exception {
        DeviceSwapResource r = wire(new DeviceSwapResource(), new NetworkSignalPort() {
            @Override
            public ChangeEvidence deviceChange(String m) {
                throw new IllegalStateException("down");
            }

            @Override
            public ForwardingEvidence callForwarding(String m) {
                return null;
            }

            @Override
            public SubscriptionEvidence subscription(String m) {
                return null;
            }
        }, false);
        assertError(404, "IDENTIFIER_NOT_FOUND", r.check(new Check(N, null), "c", "Bearer lab"));
    }

    @Test
    void maxAgeIsTypedThenRanged() throws Exception {
        assertError(400, "INVALID_ARGUMENT", lab().check(new Check(N, "12"), "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", lab().check(new Check(N, 1.5), "c", "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", lab().check(new Check(N, 0), "c", "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", lab().check(new Check(N, 2401), "c", "Bearer lab"));
    }

    @Test
    void retrieveDateGivesTheChangeOrTheQuietDays() throws Exception {
        Instant at = Instant.parse("2026-12-01T10:00:00Z");
        answer.set(ChangeEvidence.changedAt(at));
        assertEquals("{\"latestDeviceChange\":\"2026-12-01T10:00:00Z\"}",
                json(lab().retrieveDate(new RetrieveDate(N), "c", "Bearer lab")));
        answer.set(ChangeEvidence.noChangeSince(Instant.now().minus(Duration.ofDays(12).plusHours(3))));
        assertEquals("{\"latestDeviceChange\":null,\"monitoredPeriod\":12}",
                json(lab().retrieveDate(new RetrieveDate(N), "c", "Bearer lab")));
        answer.set(ChangeEvidence.noChangeSince(Instant.now().minus(Duration.ofDays(5000))));
        assertEquals(999, body(lab().retrieveDate(new RetrieveDate(N), "c", "Bearer lab"), 200)
                .get("monitoredPeriod").asInt());
        answer.set(ChangeEvidence.noChangeSince(hoursAgo(3)));
        assertError(404, "IDENTIFIER_NOT_FOUND", lab().retrieveDate(new RetrieveDate(N), "c", "Bearer lab"));
    }

    @Test
    void identifierRules() throws Exception {
        DeviceSwapResource r = wire(new DeviceSwapResource(), port, true);
        answer.set(ChangeEvidence.changedAt(hoursAgo(1)));
        assertError(422, "MISSING_IDENTIFIER", r.check(new Check(null, null), "c1",
                bearer(DeviceSwapResource.SCOPE_CHECK, null)));
        assertError(422, "UNNECESSARY_IDENTIFIER", r.check(new Check(N, null), "c2",
                bearer(DeviceSwapResource.SCOPE_CHECK, N)));
        assertTrue(body(r.check(new Check(null, null), "c3", bearer(DeviceSwapResource.SCOPE_CHECK, N)), 200)
                .get("swapped").asBoolean());
        assertTrue(body(r.check(new Check(N, null), "c4", bearer(DeviceSwapResource.SCOPE_CHECK, null)), 200)
                .get("swapped").asBoolean());
        assertError(400, "INVALID_ARGUMENT", r.check(new Check("0911", null), "c5",
                bearer(DeviceSwapResource.SCOPE_CHECK, null)));
    }

    @Test
    void scopesAreSeparateAndTheFamilyCoversBoth() throws Exception {
        DeviceSwapResource r = wire(new DeviceSwapResource(), port, true);
        answer.set(ChangeEvidence.changedAt(hoursAgo(1)));
        assertError(403, "PERMISSION_DENIED", r.retrieveDate(new RetrieveDate(N), "c1",
                bearer(DeviceSwapResource.SCOPE_CHECK, null)));
        assertError(403, "PERMISSION_DENIED", r.check(new Check(N, null), "c2",
                bearer("sim-swap:check", null)));
        assertEquals(200, r.retrieveDate(new RetrieveDate(N), "c3", bearer("device-swap", null)).getStatus());
        assertEquals(200, r.check(new Check(N, null), "c4", bearer("device-swap", null)).getStatus());
    }

    @Test
    void aTokenServesOneCall() throws Exception {
        DeviceSwapResource r = wire(new DeviceSwapResource(), port, true);
        answer.set(ChangeEvidence.changedAt(hoursAgo(1)));
        String token = bearer(DeviceSwapResource.SCOPE_CHECK, N);
        assertEquals(200, r.check(new Check(null, null), "c", token).getStatus());
        assertError(401, "UNAUTHENTICATED", r.check(new Check(null, null), "c", token));
        assertError(401, "UNAUTHENTICATED", r.check(new Check(null, null), "c", "Bearer nonsense"));
    }

    @Test
    void theCorrelatorIsEchoed() throws Exception {
        answer.set(ChangeEvidence.changedAt(hoursAgo(1)));
        Response r = lab().check(new Check(N, null), "corr-77", "Bearer lab");
        assertEquals("corr-77", r.getHeaderString("x-correlator"));
    }
}
