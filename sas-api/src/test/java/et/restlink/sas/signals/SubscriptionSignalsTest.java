/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */
package et.restlink.sas.signals;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static et.restlink.sas.signals.SignalTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/** CAMARA Number Recycling 0.3.0 and KYC Tenure 0.3.0 over one subscription record. */
class SubscriptionSignalsTest {

    private static final String N = "+251911111111";
    private final AtomicReference<SubscriptionEvidence> record = new AtomicReference<>();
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
            return record.get();
        }
    };

    private static final LocalDate R = LocalDate.parse("2021-01-01");

    private NumberRecyclingResource recycling() throws Exception {
        return wire(new NumberRecyclingResource(), port, false);
    }

    private KycTenureResource tenure() throws Exception {
        return wire(new KycTenureResource(), port, false);
    }

    private static String today(long plusDays) {
        return LocalDate.now(ZoneOffset.UTC).plusDays(plusDays).toString();
    }

    // ---- Number Recycling ----

    @Test
    void recycledOnlyWhenTheNumberChangedHandsAfterTheDate() throws Exception {
        // the spec's scenario 2: holder A until 2024-02-25, holder B since 2024-09-21
        record.set(new SubscriptionEvidence(LocalDate.parse("2024-09-21"), LocalDate.parse("2024-09-21"), "PAYG", R));
        assertEquals("{\"phoneNumberRecycled\":true}", json(recycling().check(
                new NumberRecyclingResource.Request(N, "2023-12-22"), "c", "Bearer lab")));
        // scenario 1 note: the day the current holder signed is not a change
        assertEquals("{\"phoneNumberRecycled\":false}", json(recycling().check(
                new NumberRecyclingResource.Request(N, "2024-09-21"), "c", "Bearer lab")));
        assertFalse(body(recycling().check(new NumberRecyclingResource.Request(N, "2025-01-01"), "c",
                "Bearer lab"), 200).get("phoneNumberRecycled").asBoolean());
    }

    @Test
    void recyclingDateRules() throws Exception {
        record.set(new SubscriptionEvidence(LocalDate.parse("2024-09-21"), LocalDate.parse("2024-09-21"), null, R));
        assertError(400, "INVALID_ARGUMENT", recycling().check(new NumberRecyclingResource.Request(N, null), "c",
                "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", recycling().check(new NumberRecyclingResource.Request(N, "2024-9-1"),
                "c", "Bearer lab"));
        assertError(400, "INVALID_ARGUMENT", recycling().check(new NumberRecyclingResource.Request(N, 20240901),
                "c", "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", recycling().check(new NumberRecyclingResource.Request(N, today(1)), "c",
                "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", recycling().check(new NumberRecyclingResource.Request(N, "2020-12-31"),
                "c", "Bearer lab"));
        assertEquals(200, recycling().check(new NumberRecyclingResource.Request(N, today(0)), "c", "Bearer lab")
                .getStatus());
    }

    @Test
    void noRecordIsNotFound() throws Exception {
        assertError(404, "IDENTIFIER_NOT_FOUND", recycling().check(
                new NumberRecyclingResource.Request(N, "2024-01-01"), "c", "Bearer lab"));
        assertError(404, "IDENTIFIER_NOT_FOUND", tenure().checkTenure(
                new KycTenureResource.Request(N, "2024-01-01"), "c", "Bearer lab"));
    }

    // ---- KYC Tenure: the spec's table and examples (threshold 2021-01-01) ----

    @Test
    void tenureFollowsTheSpecTable() throws Exception {
        record.set(new SubscriptionEvidence(LocalDate.parse("2023-01-01"), LocalDate.parse("2023-01-01"), "PAYM", R));
        assertEquals("{\"tenureDateCheck\":true,\"contractType\":\"PAYM\"}", json(tenure().checkTenure(
                new KycTenureResource.Request(N, "2024-01-01"), "c", "Bearer lab")));
        assertFalse(body(tenure().checkTenure(new KycTenureResource.Request(N, "2022-01-01"), "c", "Bearer lab"),
                200).get("tenureDateCheck").asBoolean());
        assertTrue(body(tenure().checkTenure(new KycTenureResource.Request(N, "2023-01-01"), "c", "Bearer lab"),
                200).get("tenureDateCheck").asBoolean());
        assertError(400, "OUT_OF_RANGE", tenure().checkTenure(new KycTenureResource.Request(N, "2020-06-01"), "c",
                "Bearer lab"));
        assertError(400, "OUT_OF_RANGE", tenure().checkTenure(new KycTenureResource.Request(N, today(1)), "c",
                "Bearer lab"));
    }

    @Test
    void aSubscriptionOlderThanTheThresholdIsAlwaysTrue() throws Exception {
        record.set(new SubscriptionEvidence(LocalDate.parse("2016-01-01"), LocalDate.parse("2016-01-01"), "BUSINESS",
                R));
        assertEquals("{\"tenureDateCheck\":true,\"contractType\":\"Business\"}", json(tenure().checkTenure(
                new KycTenureResource.Request(N, "2021-01-01"), "c", "Bearer lab")));
        assertTrue(body(tenure().checkTenure(new KycTenureResource.Request(N, today(0)), "c", "Bearer lab"), 200)
                .get("tenureDateCheck").asBoolean());
    }

    @Test
    void contractTypeIsLeftOutWhenUnknown() throws Exception {
        record.set(new SubscriptionEvidence(LocalDate.parse("2023-01-01"), LocalDate.parse("2023-01-01"), null, R));
        assertEquals("{\"tenureDateCheck\":true}", json(tenure().checkTenure(
                new KycTenureResource.Request(N, "2024-01-01"), "c", "Bearer lab")));
    }

    @Test
    void scopesAndIdentifiers() throws Exception {
        record.set(new SubscriptionEvidence(LocalDate.parse("2023-01-01"), LocalDate.parse("2023-01-01"), null, R));
        KycTenureResource t = wire(new KycTenureResource(), port, true);
        assertError(403, "PERMISSION_DENIED", t.checkTenure(new KycTenureResource.Request(N, "2024-01-01"), "c1",
                bearer(NumberRecyclingResource.SCOPE_CHECK, null)));
        assertEquals(200, t.checkTenure(new KycTenureResource.Request(null, "2024-01-01"), "c2",
                bearer(KycTenureResource.SCOPE_CHECK_TENURE, N)).getStatus());
        NumberRecyclingResource n = wire(new NumberRecyclingResource(), port, true);
        assertError(422, "MISSING_IDENTIFIER", n.check(new NumberRecyclingResource.Request(null, "2024-01-01"), "c3",
                bearer(NumberRecyclingResource.SCOPE_CHECK, null)));
        assertEquals(200, n.check(new NumberRecyclingResource.Request(N, "2024-01-01"), "c4",
                bearer(NumberRecyclingResource.SCOPE_CHECK, null)).getStatus());
    }
}
