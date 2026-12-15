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
import et.restlink.sas.history.IdentityHistory;
import et.restlink.sas.ras.binding.SubscriberBinding;
import et.restlink.sas.ras.binding.command.LookupBindingCommand;
import et.restlink.sas.ras.mapverifier.AtiResult;
import et.restlink.sas.ras.mapverifier.ForwardingResult;
import et.restlink.sas.ras.mapverifier.ForwardingType;
import et.restlink.sas.ras.mapverifier.MapUserError;
import et.restlink.sas.ras.mapverifier.command.MapForwardingCommand;
import et.restlink.sas.ras.mapverifier.command.MapInterrogateCommand;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.dto.CallForwarding;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.CallForwardingReq;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.DeviceChangeReq;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import et.restlink.sas.subscriber.dto.SubscriptionReq;
import et.restlink.sas.subscription.SubscriptionSource;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract 1.2.0 on the entitlement server: SIM change from the network-observed IMSI history
 * (MAP SendIMSI, TS 29.002 clause 9.2.1), device change from the IMEI history (MAP ATI,
 * clause 8.11.1; TAC+SNR comparison), call forwarding (MAP ATSI, clause 8.11.3) and the
 * subscription-history source. Fail closed throughout: no evidence is a 404, never a
 * negative answer.
 */
class SubscriberSbbCoreNetworkTest {

    private static final String NUMBER = "251911111111";
    private static final String E164 = "+" + NUMBER;

    /** A history in memory, same episode rule as the JDBC one. */
    static final class MemoryHistory implements IdentityHistory {
        final Map<String, List<Episode>> rows = new ConcurrentHashMap<>();

        @Override
        public synchronized void observe(String msisdn, String identity, Instant at) {
            List<Episode> list = rows.computeIfAbsent(msisdn, k -> new ArrayList<>());
            Episode last = list.isEmpty() ? null : list.get(list.size() - 1);
            if (last != null && last.identity().equals(identity)) {
                list.set(list.size() - 1, new Episode(identity, last.firstSeen(), at));
            } else {
                list.add(new Episode(identity, at, at));
            }
        }

        @Override
        public synchronized Optional<Summary> summary(String msisdn) {
            List<Episode> list = rows.get(msisdn);
            if (list == null || list.isEmpty()) {
                return Optional.empty();
            }
            Episode current = list.get(list.size() - 1);
            boolean changed = list.stream().anyMatch(e -> !e.identity().equals(current.identity()));
            return Optional.of(new Summary(current, changed));
        }
    }

    private ExposureCoordinator coordinator;
    private final List<OutboundCommand> sent = new ArrayList<>();
    private MemoryHistory imsiHistory;
    private MemoryHistory imeiHistory;
    private SubscriberSbb.SimChangeSource lab = msisdn -> Optional.empty();
    private SubscriptionSource subscription = SubscriptionSource.NONE;

    /** What the fake HLR answers: the IMSI of the number, the IMEI, the forwarding state. */
    private String hlrImsi = "655010000000001";
    private String hlrImei = "3520990017614801";

    @BeforeEach
    void setUp() {
        coordinator = new ExposureCoordinator();
        sent.clear();
        imsiHistory = new MemoryHistory();
        imeiHistory = new MemoryHistory();
    }

    private SubscriberSbb sbb(boolean imsiHistoryInOrder) {
        return new SubscriberSbb(coordinator, new SubscriberSbb.Sources("LAB_RESOLVER", false, "MAP_ATI",
                "LAB_HSS", msisdn -> lab.latest(msisdn), imsiHistoryInOrder ? imsiHistory : null, imeiHistory,
                "IMEI_HISTORY", "MAP_ATSI", subscription), null);
    }

    /** SendIMSI as MapSendImsiBinding does it: the observer records first, then the caller is answered. */
    private RaCommandPort sendImsi() {
        return cmd -> {
            sent.add(cmd);
            if (cmd instanceof LookupBindingCommand l) {
                if (hlrImsi == null) {
                    l.reply().complete(SubscriberBinding.unresolved(null, "map-smi-failed"));
                    return;
                }
                imsiHistory.observe(l.claimedMsisdn(), hlrImsi, Instant.now());
                l.reply().complete(SubscriberBinding.resolved(hlrImsi, l.claimedMsisdn(), "map-smi"));
            }
        };
    }

    /** ATI / ATSI as the live backend does it: an IMEI goes to the observer as TAC+SNR first. */
    private RaCommandPort hlr(AtiResult refusal, ForwardingResult forwarding) {
        return cmd -> {
            sent.add(cmd);
            if (cmd instanceof MapInterrogateCommand i) {
                if (refusal != null) {
                    i.reply().complete(refusal);
                    return;
                }
                if (hlrImei != null) {
                    imeiHistory.observe(i.msisdn(), hlrImei.substring(0, 14), Instant.now());
                }
                i.reply().complete(AtiResult.answered(true, true, null, hlrImei != null));
            } else if (cmd instanceof MapForwardingCommand f) {
                f.reply().complete(forwarding);
            }
        };
    }

    private static void bind(SubscriberSbb sbb, String field, RaCommandPort port) throws Exception {
        Field f = SubscriberSbb.class.getDeclaredField(field);
        f.setAccessible(true);
        f.set(sbb, port);
    }

    @SuppressWarnings("unchecked")
    private <T> ExposureOutcome<T> run(SubscriberSbb sbb, Operation op, Object req) throws Exception {
        String key = op + "-" + System.nanoTime();
        CompletableFuture<ExposureOutcome<?>> f = coordinator.register(key).future();
        sbb.onEvent(new SubscriberQueryEvent("act-" + key, key, op,
                new ExposureContext("req-00000001", 2500), req, "sas-camara"), null);
        return (ExposureOutcome<T>) f.get(5, TimeUnit.SECONDS);
    }

    private ExposureOutcome<SimChangeInfo> simChange(SubscriberSbb sbb) throws Exception {
        return run(sbb, Operation.SIM_CHANGE, new SimChangeReq("sas-camara", NUMBER));
    }

    private ExposureOutcome<DeviceChangeInfo> deviceChange(SubscriberSbb sbb) throws Exception {
        return run(sbb, Operation.DEVICE_CHANGE, new DeviceChangeReq("sas-camara", NUMBER));
    }

    // ---- C2: SIM change from the IMSI history -------------------------------------------

    @Test
    void theFirstSimChangeQueryAnswersMonitoredSinceAndAFreshSendImsiRan() throws Exception {
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "bindingRa", sendImsi());
        Instant before = Instant.now();
        ExposureOutcome<SimChangeInfo> out = simChange(sbb);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertNull(out.value().latestSimChange(), "nothing changed while observed");
        assertFalse(Instant.parse(out.value().monitoredSince()).isBefore(before.minusMillis(1)));
        assertEquals("IMSI_HISTORY", out.value().evidenceSource());
        LookupBindingCommand asked = (LookupBindingCommand) sent.get(0);
        assertEquals(E164, asked.claimedMsisdn());
        assertNull(asked.imsi(), "number-driven: the HLR says which IMSI");
    }

    @Test
    void aNewImsiForTheNumberIsALatestSimChangeDatedByItsFirstSighting() throws Exception {
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "bindingRa", sendImsi());
        String since = simChange(sbb).value().monitoredSince();
        hlrImsi = "655010000000002";   // SIM swap in the HLR
        Instant swapSeen = Instant.now();
        ExposureOutcome<SimChangeInfo> out = simChange(sbb);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertNull(out.value().monitoredSince());
        Instant latest = Instant.parse(out.value().latestSimChange());
        assertFalse(latest.isBefore(swapSeen.minusMillis(1)), "the new IMSI's first sighting, not " + since);
        // asked again: the same date, the change does not move
        assertEquals(out.value().latestSimChange(), simChange(sbb).value().latestSimChange());
    }

    @Test
    void aFailedSendImsiIsNoEvidence() throws Exception {
        SubscriberSbb sbb = sbb(true);
        hlrImsi = null;
        bind(sbb, "bindingRa", sendImsi());
        assertEquals("NO_EVIDENCE", simChange(sbb).cause());
    }

    @Test
    void anAnswerFromTheExportIsNotANetworkObservation() throws Exception {
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "bindingRa", cmd -> ((LookupBindingCommand) cmd).reply()
                .complete(SubscriberBinding.resolved("655010000000001", E164, "subscriber-db")));
        assertEquals("NO_EVIDENCE", simChange(sbb).cause(), "nothing recorded from the network");
        assertTrue(imsiHistory.rows.isEmpty());
    }

    @Test
    void operatorSimRecordsKeepPriorityOverTheImsiHistory() throws Exception {
        lab = msisdn -> Optional.of(new SubscriberSbb.SimChange(Instant.parse("2026-09-01T10:00:00Z"), "LAB_HLR"));
        SubscriberSbb sbb = sbb(true);
        bind(sbb, "bindingRa", sendImsi());
        ExposureOutcome<SimChangeInfo> out = simChange(sbb);
        assertEquals("2026-09-01T10:00:00Z", out.value().latestSimChange());
        assertEquals("LAB_HLR", out.value().evidenceSource());
        assertTrue(sent.isEmpty(), "no SendIMSI when the operator records answered");
    }

    @Test
    void withoutImsiHistoryInTheOrderNothingIsSignalled() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "bindingRa", sendImsi());
        assertEquals("NO_EVIDENCE", simChange(sbb).cause());
        assertTrue(sent.isEmpty());
    }

    // ---- C3: device change from the IMEI history ---------------------------------------

    @Test
    void theFirstDeviceQueryAnswersMonitoredSince() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, null));
        ExposureOutcome<DeviceChangeInfo> out = deviceChange(sbb);
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertNull(out.value().latestDeviceChange());
        assertEquals("IMEI_HISTORY", out.value().evidenceSource());
        assertEquals(E164, ((MapInterrogateCommand) sent.get(0)).msisdn());
        assertFalse(SubscriberQueryEvent.class.getName().isEmpty());
    }

    @Test
    void aNewDeviceIsALatestDeviceChangeButANewSoftwareVersionIsNot() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, null));
        String since = deviceChange(sbb).value().monitoredSince();
        hlrImei = "3520990017614802";   // same TAC+SNR, new SVN: a software update
        ExposureOutcome<DeviceChangeInfo> sv = deviceChange(sbb);
        assertEquals(since, sv.value().monitoredSince(), "an SV-only change is not a device change");
        assertNull(sv.value().latestDeviceChange());
        hlrImei = "8613720400000101";   // another handset
        Instant swapSeen = Instant.now();
        ExposureOutcome<DeviceChangeInfo> swapped = deviceChange(sbb);
        assertNull(swapped.value().monitoredSince());
        assertFalse(Instant.parse(swapped.value().latestDeviceChange()).isBefore(swapSeen.minusMillis(1)));
    }

    @Test
    void anAnswerWithoutImeiIsNoEvidence() throws Exception {
        hlrImei = null;
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, null));
        assertEquals("NO_EVIDENCE", deviceChange(sbb).cause());
    }

    @Test
    void theHlrsRefusalsFailClosed() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(AtiResult.refused(MapUserError.UNKNOWN_SUBSCRIBER), null));
        assertEquals("NO_EVIDENCE", deviceChange(sbb).cause());
        sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(AtiResult.refused(MapUserError.ATI_NOT_ALLOWED), null));
        ExposureOutcome<DeviceChangeInfo> screened = deviceChange(sbb);
        assertEquals("NETWORK_ERROR", screened.cause());
        assertTrue(screened.problem().detail().contains("gsmSCF"));
        sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(AtiResult.timeout(), null));
        assertEquals("NETWORK_TIMEOUT", deviceChange(sbb).cause());
    }

    @Test
    void noRaIsTransportUnavailable() throws Exception {
        assertEquals("TRANSPORT_UNAVAILABLE", deviceChange(sbb(false)).cause());
    }

    // ---- C4: call forwarding -------------------------------------------------------------

    @Test
    void callForwardingListsTheReportedServicesInOrder() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, ForwardingResult.answered(Map.of(
                ForwardingType.BUSY, false, ForwardingType.UNCONDITIONAL, true))));
        ExposureOutcome<CallForwardingInfo> out = run(sbb, Operation.CALL_FORWARDING,
                new CallForwardingReq("sas-camara", NUMBER));
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertEquals(List.of(new CallForwarding("UNCONDITIONAL", true), new CallForwarding("BUSY", false)),
                out.value().forwardings());
        assertEquals("MAP_ATSI", out.value().evidenceSource());
        assertEquals(NUMBER, out.value().msisdn());
    }

    @Test
    void nothingReportedIsNoEvidenceAndARefusalIsAnError() throws Exception {
        SubscriberSbb sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, ForwardingResult.answered(Map.of())));
        assertEquals("NO_EVIDENCE", run(sbb, Operation.CALL_FORWARDING,
                new CallForwardingReq("sas-camara", NUMBER)).cause());
        sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, ForwardingResult.refused(MapUserError.ATSI_NOT_ALLOWED)));
        assertEquals("NETWORK_ERROR", run(sbb, Operation.CALL_FORWARDING,
                new CallForwardingReq("sas-camara", NUMBER)).cause());
        sbb = sbb(false);
        bind(sbb, "mapVerifierRa", hlr(null, ForwardingResult.refused(MapUserError.UNKNOWN_SUBSCRIBER)));
        assertEquals("NO_EVIDENCE", run(sbb, Operation.CALL_FORWARDING,
                new CallForwardingReq("sas-camara", NUMBER)).cause());
    }

    // ---- C5: subscription history ------------------------------------------------------

    @Test
    void subscriptionComesFromTheSourceOrIsNoEvidence() throws Exception {
        assertEquals("NO_EVIDENCE", run(sbb(false), Operation.SUBSCRIPTION,
                new SubscriptionReq("sas-camara", NUMBER)).cause(), "source none");
        subscription = new SubscriptionSource() {
            @Override
            public Optional<Record> lookup(String msisdnE164) {
                return E164.equals(msisdnE164) ? Optional.of(new Record(LocalDate.parse("2024-01-15"),
                        LocalDate.parse("2025-03-01"), "PAYM", LocalDate.parse("2023-01-01"))) : Optional.empty();
            }

            @Override
            public String evidenceSource() {
                return "LAB_SUBSCRIBER";
            }
        };
        ExposureOutcome<SubscriptionInfo> out = run(sbb(false), Operation.SUBSCRIPTION,
                new SubscriptionReq("sas-camara", NUMBER));
        assertTrue(out.ok(), String.valueOf(out.problem()));
        assertEquals(new SubscriptionInfo(NUMBER, "2024-01-15", "2025-03-01", "PAYM", "2023-01-01",
                out.value().eventTime(), "LAB_SUBSCRIBER"), out.value());
        assertEquals("NO_EVIDENCE", run(sbb(false), Operation.SUBSCRIPTION,
                new SubscriptionReq("sas-camara", "251900000000")).cause());
    }
}
