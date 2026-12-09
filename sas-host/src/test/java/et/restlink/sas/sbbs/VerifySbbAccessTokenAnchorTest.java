/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import com.microjainslee.api.RaCommandPort;

import et.restlink.sas.api.ExposureAdapters;
import et.restlink.sas.coordinator.VerifyCoordinator;
import et.restlink.sas.events.VerifyRequestEvent;
import et.restlink.sas.events.VerifyRequestEvent.Anchor;
import et.restlink.sas.fsm.AssurancePolicy;
import et.restlink.sas.fsm.VerificationFsm;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.VerifyResult;
import et.restlink.sas.ras.exposure.command.SubscriberCallCommand;
import et.restlink.sas.subscriber.ExposureApi;
import et.restlink.sas.subscriber.ExposureCause;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.SubscriberService;
import et.restlink.sas.subscriber.dto.LocationInfo;
import et.restlink.sas.subscriber.dto.MonitoringEventReport;
import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.PlmnId;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriberVerificationResult;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The RESOLVING stage when the subscriber comes from the access token (CAMARA NV: the
 * number "associated to the access token"). The SBB is driven against a recording
 * exposure service behind a stand-in {@code exposure-ra} port:
 *
 * <pre>
 *   anchor ACCESS_TOKEN  → no UE ID call; monitoring ∥ SIM change about the anchored number
 *   no anchored number   → FALLBACK, nothing is asked
 *   anchor NONE          → UE ID retrieval of the tuple, as before
 * </pre>
 *
 * <p>The exposure service binds the request tuple to <em>another</em> subscriber, so a
 * resolver call on this path would show up as a wrong number, not as a silent pass.</p>
 */
class VerifySbbAccessTokenAnchorTest {

    private static final String MSISDN = "+251911111111";
    private static final String DIGITS = "251911111111";
    private static final String OTHER = "+251922222222";
    private static final String OTHER_DIGITS = "251922222222";
    private static final String AF = "sas-camara";
    private static final Instant NOW = Instant.now();
    private static final long TS = NOW.toEpochMilli();

    private RecordingSubscribers subscribers;
    private VerifyCoordinator coordinator;
    private VerifySbb sbb;

    /** Answers like the entitlement server and remembers what it was asked. */
    static final class RecordingSubscribers implements SubscriberService {
        final List<String> calls = new CopyOnWriteArrayList<>();
        ExposureOutcome<UeIdInfo> ueId =
                ExposureOutcome.ok(new UeIdInfo("msisdn-" + OTHER_DIGITS, NOW.toString(), "GX"));
        ExposureOutcome<SimChangeInfo> simChange;

        @Override
        public CompletableFuture<ExposureOutcome<UeIdInfo>> retrieveUeId(ExposureContext ctx, UeIdReq req) {
            calls.add("ue-id");
            return CompletableFuture.completedFuture(ueId);
        }

        @Override
        public CompletableFuture<ExposureOutcome<MonitoringEventReports>> monitor(
                ExposureContext ctx, String scsAsId, MonitoringEventSubscription req) {
            calls.add("monitoring:" + req.msisdn());
            return CompletableFuture.completedFuture(ExposureOutcome.ok(new MonitoringEventReports(List.of(
                    new MonitoringEventReport(ExposureApi.UE_REACHABILITY, req.msisdn(), NOW.toString(),
                            true, null, null),
                    new MonitoringEventReport(ExposureApi.LOCATION_REPORTING, req.msisdn(), NOW.toString(),
                            null, new PlmnId("636", "01"), new LocationInfo(5))), "MAP_PSI")));
        }

        @Override
        public CompletableFuture<ExposureOutcome<SimChangeInfo>> retrieveSimChange(
                ExposureContext ctx, SimChangeReq req) {
            calls.add("sim-change:" + req.msisdn());
            return CompletableFuture.completedFuture(simChange != null ? simChange
                    : ExposureOutcome.ok(new SimChangeInfo(req.msisdn(),
                            NOW.minus(Duration.ofDays(10)).toString(), NOW.toString(), "HLR_SIM_DB")));
        }

        @Override
        public CompletableFuture<ExposureOutcome<SubscriberVerificationResult>> redeemOperatorToken(
                ExposureContext ctx, OperatorTokenRedeemReq req) {
            calls.add("redeem");
            return CompletableFuture.completedFuture(
                    ExposureOutcome.problem(ExposureCause.INTERNAL_ERROR, "not part of /verify"));
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        subscribers = new RecordingSubscribers();
        coordinator = new VerifyCoordinator();
        sbb = new VerifySbb(coordinator, new VerificationFsm(AssurancePolicy.defaults()), AF,
                ExposureAdapters.LocationPolicy.of("63601", 1440));
        RaCommandPort port = command -> answer((SubscriberCallCommand<?>) command, subscribers);
        var field = VerifySbb.class.getDeclaredField("exposureRa");
        field.setAccessible(true);
        field.set(sbb, port);
    }

    private static <T> void answer(SubscriberCallCommand<T> command, SubscriberService service) {
        command.call().apply(service).thenAccept(command.reply()::complete);
    }

    private static VerifyRequestEvent tokenAnchored(String reqId, String claimed, AccessTech tech,
                                                    String anchoredMsisdn) {
        return new VerifyRequestEvent(reqId, null, 0, TS, claimed, null, tech, null, "bankA",
                Anchor.ACCESS_TOKEN, anchoredMsisdn);
    }

    // ---- anchor ACCESS_TOKEN ----

    @Test
    void accessTokenAnchor_neverAsksTheResolver_verifiesTheAnchoredNumber_approves() throws Exception {
        VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-1", MSISDN, AccessTech.LTE, MSISDN));

        assertFalse(subscribers.calls.contains("ue-id"),
                "the UE ID exposure call was made on a token-anchored request: " + subscribers.calls);
        assertTrue(subscribers.calls.contains("monitoring:" + DIGITS), subscribers.calls.toString());
        assertTrue(subscribers.calls.contains("sim-change:" + DIGITS), subscribers.calls.toString());
        assertEquals(2, subscribers.calls.size(), subscribers.calls.toString());

        VerifyResult result = outcome.result();
        assertNull(result.fallbackReason(), String.valueOf(result.fallbackReason()));
        assertTrue(result.match());
        assertEquals(MSISDN, result.msisdn());
        assertEquals("ACCESS_TOKEN", outcome.resolverStatus());
        assertEquals("MAP_PSI+HLR_SIM_DB", outcome.evidenceSource());
    }

    @Test
    void accessTokenAnchor_numberDiscovery_answersTheAnchoredNumber() throws Exception {
        VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-2", null, AccessTech.LTE, MSISDN));

        assertFalse(subscribers.calls.contains("ue-id"), subscribers.calls.toString());
        assertNull(outcome.result().fallbackReason());
        assertEquals(MSISDN, outcome.result().msisdn(), "never the subscriber the tuple resolves to");
    }

    @Test
    void accessTokenAnchor_isCheckedBeforeTheWifiBranch() throws Exception {
        // A SIM-based access token (amr hwk) has no cellular tuple and no operator token
        // on the resource call; the token itself is the proof.
        VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-3", MSISDN, AccessTech.WIFI, MSISDN));

        assertNull(outcome.result().fallbackReason(), String.valueOf(outcome.result().fallbackReason()));
        assertTrue(outcome.result().match());
        assertEquals("ACCESS_TOKEN", outcome.resolverStatus());
        assertFalse(subscribers.calls.contains("ue-id"), subscribers.calls.toString());
    }

    @Test
    void accessTokenAnchor_claimOfAnotherNumber_fallsBackMismatch() throws Exception {
        VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-4", OTHER, AccessTech.LTE, MSISDN));

        assertEquals(FallbackReason.MSISDN_MISMATCH, outcome.result().fallbackReason());
        assertFalse(outcome.result().match());
        assertFalse(subscribers.calls.contains("ue-id"), subscribers.calls.toString());
        assertFalse(subscribers.calls.contains("monitoring:" + OTHER_DIGITS),
                "the claimed number is never the one the evidence is asked about");
    }

    @Test
    void accessTokenAnchor_withoutAnAnchoredNumber_fallsBack_andAsksNothing() throws Exception {
        for (String missing : new String[] {null, "", "   "}) {
            subscribers.calls.clear();
            VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-5", MSISDN, AccessTech.LTE, missing));

            assertEquals(FallbackReason.RESOLVER_ERROR, outcome.result().fallbackReason());
            assertFalse(outcome.result().match());
            assertNull(outcome.result().msisdn());
            assertEquals("ACCESS_TOKEN_UNBOUND", outcome.resolverStatus());
            assertNull(outcome.evidenceSource());
            assertTrue(subscribers.calls.isEmpty(), "no evidence is asked without a subscriber: "
                    + subscribers.calls);
        }
    }

    @Test
    void accessTokenAnchor_simChangeWithoutEvidence_stillFallsBack() throws Exception {
        subscribers.simChange = ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no SIM-change source");

        VerifySbb.DriveOutcome outcome = sbb.drive(tokenAnchored("r-6", MSISDN, AccessTech.LTE, MSISDN));

        assertEquals(FallbackReason.SIM_SWAP_SUSPECT, outcome.result().fallbackReason(),
                "a token is no proof the SIM was not swapped");
        assertFalse(outcome.result().match());
        assertEquals(List.of(), subscribers.calls.stream().filter("ue-id"::equals).toList());
        assertTrue(subscribers.calls.contains("sim-change:" + DIGITS), subscribers.calls.toString());
    }

    @Test
    void accessTokenAnchor_throughOnEvent_completesTheRequest_withNoTuple() throws Exception {
        // The trace line and the flow CDR run with srcIp == null on this path.
        CompletableFuture<VerifyResult> pending = coordinator.register("r-7");

        sbb.onEvent(tokenAnchored("r-7", MSISDN, AccessTech.LTE, MSISDN), null);

        VerifyResult result = pending.getNow(null);
        assertNotNull(result, "the request was not completed");
        assertTrue(result.match(), String.valueOf(result.fallbackReason()));
        assertEquals(MSISDN, result.msisdn());
        assertFalse(subscribers.calls.contains("ue-id"), subscribers.calls.toString());
    }

    // ---- the other anchors are unchanged ----

    @Test
    void noAnchor_cellular_stillResolvesTheTuple() throws Exception {
        VerifySbb.DriveOutcome outcome = sbb.drive(new VerifyRequestEvent("r-8", "10.20.30.40", 55555, TS,
                OTHER, null, AccessTech.LTE, null, "bankA", Anchor.NONE, null));

        assertEquals("ue-id", subscribers.calls.get(0));
        assertEquals("BOUND", outcome.resolverStatus());
        assertTrue(outcome.result().match(), String.valueOf(outcome.result().fallbackReason()));
        assertEquals(OTHER, outcome.result().msisdn());
        assertTrue(subscribers.calls.contains("monitoring:" + OTHER_DIGITS), subscribers.calls.toString());
    }

    @Test
    void operatorTokenAnchor_wifi_unchanged_andWifiWithoutOneHasNoProof() throws Exception {
        VerifySbb.DriveOutcome anchored = sbb.drive(new VerifyRequestEvent("r-9", null, 0, TS,
                MSISDN, null, AccessTech.WIFI, null, "bankA", true));
        assertEquals("OPERATOR_TOKEN", anchored.resolverStatus());
        assertTrue(anchored.result().match(), String.valueOf(anchored.result().fallbackReason()));
        assertFalse(subscribers.calls.contains("ue-id"), subscribers.calls.toString());

        subscribers.calls.clear();
        VerifySbb.DriveOutcome bare = sbb.drive(new VerifyRequestEvent("r-10", null, 0, TS,
                MSISDN, null, AccessTech.WIFI, null, "bankA", false));
        assertEquals(FallbackReason.WIFI_NOT_READY, bare.result().fallbackReason());
        assertEquals("WIFI_UNANCHORED", bare.resolverStatus());
        assertTrue(subscribers.calls.isEmpty(), subscribers.calls.toString());
    }
}
