/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import com.microjainslee.api.OutboundCommand;
import com.microjainslee.api.RaCommandPort;

import et.restlink.sas.events.SubscriberQueryEvent;
import et.restlink.sas.events.SubscriberQueryEvent.Operation;
import et.restlink.sas.exposure.ExposureCoordinator;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.ResolverResult;
import et.restlink.sas.ras.binding.SubscriberBinding;
import et.restlink.sas.ras.binding.command.LookupBindingCommand;
import et.restlink.sas.ras.mapverifier.InMemoryMapVerifierBackend;
import et.restlink.sas.ras.mapverifier.command.AbortMapCommand;
import et.restlink.sas.ras.mapverifier.command.MapVerifyCommand;
import et.restlink.sas.ras.resolver.InMemoryResolverBackend;
import et.restlink.sas.ras.resolver.ResolverResourceAdaptor;
import et.restlink.sas.ras.resolver.command.ResolveCommand;
import et.restlink.sas.simchange.RandomTestSimChangeSource;
import et.restlink.sas.subscriber.ExposureApi;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.dto.IpAddr;
import et.restlink.sas.subscriber.dto.MonitoringEventReport;
import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Subscriber Services: evidence or a contract problem, never a negative-but-successful answer. */
class SubscriberSbbTest {

    private static final String OBSERVED = "2026-10-01T06:00:00Z";

    private ExposureCoordinator coordinator;
    private final List<OutboundCommand> sent = new ArrayList<>();
    private SubscriberSbb.SimChangeSource simChange = msisdn -> Optional.empty();

    @BeforeEach
    void setUp() {
        coordinator = new ExposureCoordinator();
        sent.clear();
    }

    /** @param liveMap the MAP verifier is the live ATI backend (evidence label MAP_ATI) */
    private SubscriberSbb sbb(boolean liveMap) {
        return new SubscriberSbb(coordinator, new SubscriberSbb.Sources("LAB_RESOLVER", false,
                liveMap ? "MAP_ATI" : "LAB_HLR", "LAB_HSS",
                msisdn -> simChange.latest(msisdn)), null);
    }

    private static void bind(SubscriberSbb sbb, String field, RaCommandPort port) throws Exception {
        Field f = SubscriberSbb.class.getDeclaredField(field);
        f.setAccessible(true);
        f.set(sbb, port);
    }

    @SuppressWarnings("unchecked")
    private <T> ExposureOutcome<T> run(SubscriberSbb sbb, Operation op, Object req, int budgetMs)
            throws Exception {
        String key = op + "-" + System.nanoTime();
        CompletableFuture<ExposureOutcome<?>> f = coordinator.register(key).future();
        sbb.onEvent(new SubscriberQueryEvent("act-" + key, key, op,
                new ExposureContext("req-00000001", budgetMs), req, "sas-camara"), null);
        return (ExposureOutcome<T>) f.get(5, TimeUnit.SECONDS);
    }

    private static UeIdReq ueId(String ip) {
        return new UeIdReq("sas-camara", new IpAddr(ip, null), 55555, OBSERVED, null);
    }

    private static MonitoringEventSubscription monitoring(String msisdn) {
        return new MonitoringEventSubscription(msisdn, ExposureApi.UE_REACHABILITY,
                List.of(ExposureApi.LOCATION_REPORTING), null, 1, true);
    }

    /** The real resolver RA over the lab backend. */
    private RaCommandPort labResolver() {
        InMemoryResolverBackend backend = new InMemoryResolverBackend();
        long ts = Instant.parse(OBSERVED).toEpochMilli();
        backend.seed("10.20.30.40", 55555, "+251911111111", "655010000000001", 30_000L);
        ResolverResourceAdaptor ra = new ResolverResourceAdaptor();
        ra.setBackend(backend);
        ra.raActive();
        return cmd -> {
            sent.add(cmd);
            ra.resolve((ResolveCommand) cmd);
        };
    }

    private RaCommandPort labMap() {
        InMemoryMapVerifierBackend backend = new InMemoryMapVerifierBackend();
        backend.seed("+251911111111", "655010000000001", true,
                System.currentTimeMillis() - 10L * 86_400_000L, "AA");
        return cmd -> {
            sent.add(cmd);
            if (cmd instanceof MapVerifyCommand m) {
                backend.verify(m.msisdn(), m.imsi(), m.accessTech(), System.currentTimeMillis())
                        .thenAccept(m.reply()::complete);
            }
        };
    }

    // ---- UE ID ---------------------------------------------------------------

    @Test
    void ueIdAnswersTheGpsiOfTheBinding() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "resolverRa", labResolver());
        ExposureOutcome<UeIdInfo> out = run(sbb, Operation.UE_ID, ueId("10.20.30.40"), 1000);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertEquals("msisdn-251911111111", out.value().gpsi());
        assertEquals("LAB_RESOLVER", out.value().evidenceSource());
    }

    @Test
    void ueIdMissesMapToContractCauses() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "resolverRa", labResolver());
        assertEquals("NO_BINDING", run(sbb, Operation.UE_ID, ueId("10.99.99.99"), 1000).cause());
        for (var c : List.of(new Object[] {FallbackReason.AMBIGUOUS_BINDING, "AMBIGUOUS_BINDING"},
                new Object[] {FallbackReason.RESOLVER_TIMEOUT, "NETWORK_TIMEOUT"},
                new Object[] {FallbackReason.RESOLVER_ERROR, "NETWORK_ERROR"})) {
            bind(sbb, "resolverRa", cmd -> ((ResolveCommand) cmd).reply()
                    .complete(ResolverResult.miss((FallbackReason) c[0])));
            assertEquals(c[1], run(sbb, Operation.UE_ID, ueId("10.20.30.40"), 1000).cause());
        }
    }

    @Test
    void silentResolverIsATimeoutWithinTheBudget() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "resolverRa", cmd -> sent.add(cmd));
        long t0 = System.nanoTime();
        assertEquals("NETWORK_TIMEOUT", run(sbb, Operation.UE_ID, ueId("10.20.30.40"), 120).cause());
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < 1000, "bounded by the budget");
    }

    @Test
    void budgetTooSmallSignalsNothing() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "resolverRa", labResolver());
        bind(sbb, "mapVerifierRa", labMap());
        assertEquals("BUDGET_EXHAUSTED", run(sbb, Operation.UE_ID, ueId("10.20.30.40"), 5).cause());
        assertEquals("BUDGET_EXHAUSTED",
                run(sbb, Operation.MONITORING, monitoring("251911111111"), 50).cause());
        assertTrue(sent.isEmpty(), "no command sent");
    }

    @Test
    void noRaBoundIsTransportUnavailable() throws Exception {
        assertEquals("TRANSPORT_UNAVAILABLE",
                run(sbb(false), Operation.UE_ID, ueId("10.20.30.40"), 1000).cause());
    }

    // ---- monitoring ----------------------------------------------------------

    @Test
    void monitoringReportsReachabilityAndLocationMetadataOnly() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", labMap());
        ExposureOutcome<MonitoringEventReports> out =
                run(sbb, Operation.MONITORING, monitoring("251911111111"), 2500);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertEquals("LAB_HLR", out.value().evidenceSource());
        MonitoringEventReport reach = out.value().monitoringEventReports().get(0);
        assertEquals(true, reach.ueReachable());
        assertNull(reach.locationInfo());
        MonitoringEventReport where = out.value().monitoringEventReports().get(1);
        assertEquals("636", where.plmnId().mcc());
        assertEquals(5, where.locationInfo().ageOfLocationInfo());
        assertNull(where.ueReachable());
    }

    @Test
    void unknownSubscriberIsANetworkErrorNotAnUnreachableAnswer() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", labMap());
        assertEquals("NETWORK_ERROR", run(sbb, Operation.MONITORING, monitoring("251900000000"), 2500).cause());
    }

    /**
     * Live MAP: one ATI by MSISDN, no SendIMSI first (ATI needs no IMSI, TS 29.002 clause
     * 17.7.8 SubscriberIdentity); the HLR's unknownSubscriber is SUBSCRIBER_NOT_FOUND.
     */
    @Test
    void liveMapAsksTheHlrByNumberWithoutSendImsiFirst() throws Exception {
        SubscriberSbb sbb = sbb(true);
        List<OutboundCommand> binding = new ArrayList<>();
        bind(sbb, "bindingRa", binding::add);
        bind(sbb, "mapVerifierRa", labMap());
        ExposureOutcome<MonitoringEventReports> out =
                run(sbb, Operation.MONITORING, monitoring("251911111111"), 2500);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertTrue(binding.isEmpty(), "no SendIMSI on the monitoring path");
        MapVerifyCommand ati = (MapVerifyCommand) sent.get(0);
        assertEquals("+251911111111", ati.msisdn());
        assertNull(ati.imsi());
        assertEquals("MAP_ATI", out.value().evidenceSource());
    }

    @Test
    void theHlrsUnknownSubscriberIsSubscriberNotFound() throws Exception {
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "mapVerifierRa", cmd -> ((MapVerifyCommand) cmd).reply().complete(
                et.restlink.sas.ras.mapverifier.AtiResult.refused(
                        et.restlink.sas.ras.mapverifier.MapUserError.UNKNOWN_SUBSCRIBER).toEvidence()));
        assertEquals("SUBSCRIBER_NOT_FOUND",
                run(sbb, Operation.MONITORING, monitoring("251900000000"), 2500).cause());
    }

    @Test
    void theHlrsGsmScfScreeningIsANetworkErrorThatSaysSo() throws Exception {
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "mapVerifierRa", cmd -> ((MapVerifyCommand) cmd).reply().complete(
                et.restlink.sas.ras.mapverifier.AtiResult.refused(
                        et.restlink.sas.ras.mapverifier.MapUserError.ATI_NOT_ALLOWED).toEvidence()));
        ExposureOutcome<MonitoringEventReports> out =
                run(sbb, Operation.MONITORING, monitoring("251911111111"), 2500);
        assertEquals("NETWORK_ERROR", out.cause());
        assertTrue(out.problem().detail().contains("gsmSCF"), out.problem().detail());
    }

    @Test
    void silentVerifierIsATimeoutAndTheDialogIsAborted() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", cmd -> sent.add(cmd));
        assertEquals("NETWORK_TIMEOUT", run(sbb, Operation.MONITORING, monitoring("251911111111"), 300).cause());
        assertTrue(sent.stream().anyMatch(c -> c instanceof AbortMapCommand), "dialog aborted");
    }

    // ---- SIM change / redeem -------------------------------------------------

    @Test
    void simChangeEvidenceOrNoEvidence() throws Exception {
        SubscriberSbb sbb = sbb(false);
        assertEquals("NO_EVIDENCE", run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251911111111"), 1000).cause());
        Instant at = Instant.parse("2026-09-01T10:00:00Z");
        simChange = msisdn -> "+251911111111".equals(msisdn)
                ? Optional.of(new SubscriberSbb.SimChange(at, "LAB_HLR")) : Optional.empty();
        ExposureOutcome<SimChangeInfo> out = run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251911111111"), 1000);
        assertTrue(out.ok());
        assertEquals("2026-09-01T10:00:00Z", out.value().latestSimChange());
        assertEquals("LAB_HLR", out.value().evidenceSource());
    }

    /** "Known number, no SIM ever" is a 200 answer of its own — neither a date nor NO_EVIDENCE. */
    @Test
    void aNumberNoSimWasEverBoundToIsAnExplicitAnswer() throws Exception {
        simChange = msisdn -> "+251911111111".equals(msisdn)
                ? Optional.of(SubscriberSbb.SimChange.neverAssociated("LAB_HLR")) : Optional.empty();
        SubscriberSbb sbb = sbb(false);
        ExposureOutcome<SimChangeInfo> out = run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251911111111"), 1000);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertEquals(Boolean.FALSE, out.value().simAssociated());
        assertNull(out.value().latestSimChange());
        assertEquals("251911111111", out.value().msisdn());
        assertEquals("LAB_HLR", out.value().evidenceSource());
        assertNotNull(out.value().eventTime());
        // a number the source does not know stays NO_EVIDENCE
        assertEquals("NO_EVIDENCE", run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251900000000"), 1000).cause());
    }

    /** A bound SIM keeps the v1.0.0 answer: a date, and no simAssociated field. */
    @Test
    void aBoundSimAnswerCarriesNoSimAssociatedField() throws Exception {
        simChange = msisdn -> Optional.of(new SubscriberSbb.SimChange(Instant.parse("2026-09-01T10:00:00Z"), "LAB_HLR"));
        ExposureOutcome<SimChangeInfo> out = run(sbb(false), Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251911111111"), 1000);
        assertTrue(out.ok());
        assertNull(out.value().simAssociated());
        assertEquals("2026-09-01T10:00:00Z", out.value().latestSimChange());
    }

    /** Test deployments only: the random source answers a date for a number nobody seeded. */
    @Test
    void randomTestSourceAnswersADateForAnUnknownNumber() throws Exception {
        Instant now = Instant.parse("2026-12-07T09:00:00Z");
        double[] draws = {0.9, 0.1};
        int[] next = {0};
        simChange = new RandomTestSimChangeSource(0.5, Duration.ofHours(1), Duration.ofDays(30),
                () -> draws[next[0]++], () -> now);
        SubscriberSbb sbb = sbb(false);
        ExposureOutcome<SimChangeInfo> old = run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251900000000"), 1000);
        assertTrue(old.ok(), String.valueOf(old.problem()));
        assertEquals("251900000000", old.value().msisdn());
        assertEquals("2026-11-07T09:00:00Z", old.value().latestSimChange());
        assertEquals("TEST_RANDOM", old.value().evidenceSource());
        ExposureOutcome<SimChangeInfo> recent = run(sbb, Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251900000000"), 1000);
        assertTrue(recent.ok(), String.valueOf(recent.problem()));
        assertEquals("2026-12-07T08:00:00Z", recent.value().latestSimChange());
    }

    /** The lab source on a live transport holds no backend: still no evidence, never a date. */
    @Test
    void labSourceWithoutABackendIsStillNoEvidenceForAnUnknownNumber() throws Exception {
        simChange = msisdn -> Optional.empty();
        assertEquals("NO_EVIDENCE", run(sbb(false), Operation.SIM_CHANGE,
                new SimChangeReq("sas-camara", "251900000000"), 1000).cause());
    }

    @Test
    void redeemWithoutATokenServiceIsRefused() throws Exception {
        assertEquals("INVALID_TOKEN", run(sbb(false), Operation.REDEEM,
                new OperatorTokenRedeemReq("sas-camara", "eyJlcGsiOnsia3R5IjoiRUMi", "bank"), 1000).cause());
    }
}
