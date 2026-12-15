/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.sbbs;

import com.microjainslee.api.ActivityContextInterface;
import com.microjainslee.api.RaCommandPort;
import com.microjainslee.api.Sbb;
import com.microjainslee.api.SleeEvent;
import com.microjainslee.api.SleeEventHandler;
import com.microjainslee.api.annotations.InjectRa;

import et.restlink.sas.entitlement.OperatorTokenRedemption;
import et.restlink.sas.events.SubscriberQueryEvent;
import et.restlink.sas.exposure.ExposureCoordinator;
import et.restlink.sas.fsm.SasTimeouts;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.model.AccessTech;
import et.restlink.sas.model.FallbackReason;
import et.restlink.sas.model.LocationEvidence;
import et.restlink.sas.model.ResolverResult;
import et.restlink.sas.model.VerificationEvidence;
import et.restlink.sas.ras.binding.SubscriberBinding;
import et.restlink.sas.ras.binding.command.AbortBindingCommand;
import et.restlink.sas.ras.binding.command.LookupBindingCommand;
import et.restlink.sas.history.IdentityHistory;
import et.restlink.sas.ras.mapverifier.AtiResult;
import et.restlink.sas.ras.mapverifier.ForwardingResult;
import et.restlink.sas.ras.mapverifier.ForwardingType;
import et.restlink.sas.ras.mapverifier.MapOutcome;
import et.restlink.sas.ras.mapverifier.MapUserError;
import et.restlink.sas.ras.mapverifier.command.AbortMapCommand;
import et.restlink.sas.ras.mapverifier.command.MapForwardingCommand;
import et.restlink.sas.ras.mapverifier.command.MapInterrogateCommand;
import et.restlink.sas.ras.mapverifier.command.MapVerifyCommand;
import et.restlink.sas.ras.resolver.command.ResolveCommand;
import et.restlink.sas.ras.s6averifier.command.AbortS6aCommand;
import et.restlink.sas.ras.s6averifier.command.S6aVerifyCommand;
import et.restlink.sas.subscriber.ExposureApi;
import et.restlink.sas.subscriber.ExposureCause;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.dto.CallForwarding;
import et.restlink.sas.subscriber.dto.CallForwardingInfo;
import et.restlink.sas.subscriber.dto.CallForwardingReq;
import et.restlink.sas.subscriber.dto.DeviceChangeInfo;
import et.restlink.sas.subscriber.dto.DeviceChangeReq;
import et.restlink.sas.subscriber.dto.LocationInfo;
import et.restlink.sas.subscriber.dto.MonitoringEventReport;
import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.PlmnId;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriberVerificationResult;
import et.restlink.sas.subscriber.dto.SubscriptionInfo;
import et.restlink.sas.subscriber.dto.SubscriptionReq;
import et.restlink.sas.subscription.SubscriptionSource;
import et.restlink.sas.kyc.KycAgeEvaluator;
import et.restlink.sas.kyc.KycSource;
import et.restlink.sas.location.CellSiteSource;
import et.restlink.sas.subscriber.dto.KycAgeInfo;
import et.restlink.sas.subscriber.dto.KycAgeReq;
import et.restlink.sas.subscriber.dto.LocationAreaInfo;
import et.restlink.sas.subscriber.dto.LocationReq;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Subscriber Services of the entitlement server (layered ADR R1): answers the four
 * exposure operations from the operator adapter RAs, and decides the data source itself.
 *
 * <pre>
 *   UE ID          resolver-ra (Gx/Sd · RADIUS · CGNAT; lab: in-memory)        300 ms
 *   monitoring     map-verifier-ra ATI to the own HLR (gsmSCF, by MSISDN)
 *                  or s6a-verifier-ra ULR + Sh UDR                             2 s
 *   SIM change     configured source order: operator SIM records (lab table), then
 *                  imsi-history = subscriber-binding-ra SendIMSI + the IMSI history  2 s
 *   device change  map-verifier-ra ATI (imei) + the IMEI history (TAC+SNR)      2 s
 *   forwarding     map-verifier-ra ATSI, one per forwarding SS-Code             2 s
 *   subscription   subscription-history source (lab table | none) — no signalling
 *   redeem         OperatorTokenRedemption (own key, own ledger) — no signalling
 * </pre>
 *
 * <p>Every stage waits at most {@code min(stage budget, caller budget)} and aborts its
 * dialog on expiry; a caller budget that cannot cover a stage is answered
 * {@code BUDGET_EXHAUSTED} without signalling. Fail-closed: anything but evidence is a
 * problem answer, never a negative-but-successful one.</p>
 */
public final class SubscriberSbb implements Sbb, SleeEventHandler {

    private static final Logger LOG = LogManager.getLogger(SubscriberSbb.class);

    /** Below these the stage cannot run meaningfully: answer BUDGET_EXHAUSTED instead. */
    static final long MIN_RESOLVER_MS = 20L;
    static final long MIN_NETWORK_MS = 100L;
    /** Slack for an RA to deliver its own timeout answer before the SBB aborts. */
    private static final long RA_SLACK_MS = 50L;

    /** Where SIM-change evidence comes from; empty = no evidence (fail closed). */
    @FunctionalInterface
    public interface SimChangeSource {
        Optional<SimChange> latest(String msisdnE164);
    }

    /**
     * What a source knows about the SIM behind a number: the instant the serving SIM was
     * bound ({@code at} — the latest swap, or the activation of a SIM never swapped), or,
     * with {@code at == null}, that the number is known and no SIM was ever bound to it.
     * "The source knows nothing" is not a value of this record: it is an empty
     * {@link SimChangeSource#latest} answer.
     */
    public record SimChange(Instant at, String evidenceSource) {

        public static SimChange neverAssociated(String evidenceSource) {
            return new SimChange(null, evidenceSource);
        }

        public boolean simBound() {
            return at != null;
        }
    }

    /**
     * How this ECS reaches the subscriber, fixed at bootstrap.
     *
     * @param resolverSource   evidenceSource label of the resolver (GX, RADIUS, CGNAT_LOG, LAB_RESOLVER)
     * @param monitoringViaS6a answer monitoring from S6a instead of MAP
     * @param mapSource        evidenceSource label of the MAP verifier (MAP_ATI live, LAB_HLR lab)
     * @param s6aSource        evidenceSource label of the S6a verifier
     * @param simChange        the operator SIM records of the SIM-change order (synchronous)
     * @param imsiHistory      the IMSI history when {@code imsi-history} is in the SIM-change
     *                         order (it runs last), else null
     * @param imeiHistory      the IMEI history behind device change, or null (no evidence)
     * @param deviceSource     evidenceSource label of a device-change answer
     * @param forwardingSource evidenceSource label of a call-forwarding answer
     * @param subscription     the subscription-history source
     * @param cellSites        the cell-site table behind location retrieval (exposure 1.3.0)
     * @param kyc              the contract-holder source behind KYC age verification (exposure 1.3.0)
     */
    public record Sources(String resolverSource, boolean monitoringViaS6a, String mapSource, String s6aSource,
                          SimChangeSource simChange, IdentityHistory imsiHistory, IdentityHistory imeiHistory,
                          String deviceSource, String forwardingSource, SubscriptionSource subscription,
                          CellSiteSource cellSites, KycSource kyc) {

        /** Without a cell-site table and without a KYC source: both answer {@code NO_EVIDENCE}. */
        public Sources(String resolverSource, boolean monitoringViaS6a, String mapSource, String s6aSource,
                       SimChangeSource simChange, IdentityHistory imsiHistory, IdentityHistory imeiHistory,
                       String deviceSource, String forwardingSource, SubscriptionSource subscription) {
            this(resolverSource, monitoringViaS6a, mapSource, s6aSource, simChange, imsiHistory, imeiHistory,
                    deviceSource, forwardingSource, subscription, CellSiteSource.NONE, KycSource.NONE);
        }

        /** Monitoring, UE ID and operator SIM records only: no history, no subscription source. */
        public Sources(String resolverSource, boolean monitoringViaS6a, String mapSource, String s6aSource,
                       SimChangeSource simChange) {
            this(resolverSource, monitoringViaS6a, mapSource, s6aSource, simChange, null, null,
                    IMEI_HISTORY, "MAP_ATSI", SubscriptionSource.NONE);
        }
    }

    /** evidenceSource of an answer from the IMSI history. */
    public static final String IMSI_HISTORY = "IMSI_HISTORY";

    /** evidenceSource of an answer from the IMEI history. */
    public static final String IMEI_HISTORY = "IMEI_HISTORY";

    private final ExposureCoordinator coordinator;
    private final Sources sources;
    private final OperatorTokenRedemption redemption;

    @InjectRa(name = "resolver-ra")
    private volatile RaCommandPort resolverRa;

    @InjectRa(name = "map-verifier-ra")
    private volatile RaCommandPort mapVerifierRa;

    @InjectRa(name = "s6a-verifier-ra")
    private volatile RaCommandPort s6aVerifierRa;

    @InjectRa(name = "subscriber-binding-ra")
    private volatile RaCommandPort bindingRa;

    public SubscriberSbb(ExposureCoordinator coordinator, Sources sources,
                         OperatorTokenRedemption redemption) {
        this.coordinator = coordinator;
        this.sources = sources;
        this.redemption = redemption;
    }

    @Override
    public void onEvent(SleeEvent event, ActivityContextInterface aci) {
        if (!(event instanceof SubscriberQueryEvent evt)) {
            return;
        }
        ExposureOutcome<?> outcome;
        try {
            outcome = switch (evt.operation()) {
                case UE_ID -> ueId(evt, evt.request(UeIdReq.class));
                case MONITORING -> monitoring(evt, evt.request(MonitoringEventSubscription.class));
                case SIM_CHANGE -> simChange(evt, evt.request(SimChangeReq.class));
                case DEVICE_CHANGE -> deviceChange(evt, evt.request(DeviceChangeReq.class));
                case CALL_FORWARDING -> callForwarding(evt, evt.request(CallForwardingReq.class));
                case SUBSCRIPTION -> subscription(evt.request(SubscriptionReq.class));
                case LOCATION -> location(evt, evt.request(LocationReq.class));
                case KYC_AGE -> kycAge(evt.request(KycAgeReq.class));
                case REDEEM -> redeem(evt.context(), evt.request(OperatorTokenRedeemReq.class));
            };
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            outcome = ExposureOutcome.problem(ExposureCause.INTERNAL_ERROR, "interrupted");
        } catch (RuntimeException e) {
            LOG.warn("[subscriber] {} failed — fail closed", evt, e);
            outcome = ExposureOutcome.problem(ExposureCause.INTERNAL_ERROR, "subscriber service failed");
        }
        coordinator.complete(evt.answerKey(), outcome);
        LOG.info("[subscriber] {} -> {}", evt, outcome.ok() ? "200" : outcome.cause());
    }

    // ---- UE ID ---------------------------------------------------------------

    private ExposureOutcome<UeIdInfo> ueId(SubscriberQueryEvent evt, UeIdReq req)
            throws InterruptedException {
        long wait = Math.min(evt.context().budgetMs(), SasTimeouts.RESOLVER_MS + RA_SLACK_MS);
        if (wait < MIN_RESOLVER_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget below the resolver stage");
        }
        RaCommandPort port = resolverRa;
        if (port == null) {
            return ExposureOutcome.problem(ExposureCause.TRANSPORT_UNAVAILABLE, "no resolver bound");
        }
        String ip = req.ueIpAddr().ipv4Addr() != null ? req.ueIpAddr().ipv4Addr() : req.ueIpAddr().ipv6Addr();
        long ts = OffsetDateTime.parse(req.observedAt()).toInstant().toEpochMilli();
        CompletableFuture<ResolverResult> reply = new CompletableFuture<>();
        port.sendCommand(new ResolveCommand(evt.activityId(), ip, req.portNumber(), ts, reply));
        ResolverResult r;
        try {
            r = reply.get(wait, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "resolver did not answer");
        } catch (ExecutionException e) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "resolver failed");
        }
        if (r == null) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "resolver failed");
        }
        if (!r.found()) {
            return switch (r.miss() == null ? FallbackReason.RESOLVER_ERROR : r.miss()) {
                case NO_BINDING -> ExposureOutcome.problem(ExposureCause.NO_BINDING,
                        "no subscriber holds this IP:port at that time");
                case AMBIGUOUS_BINDING -> ExposureOutcome.problem(ExposureCause.AMBIGUOUS_BINDING,
                        "more than one subscriber matches (CGNAT)");
                case RESOLVER_TIMEOUT -> ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT,
                        "resolver did not answer");
                default -> ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "resolver failed");
            };
        }
        Optional<String> gpsi = PhoneNumberNormalizer.toGpsi(r.msisdn());
        if (gpsi.isEmpty()) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "binding source returned a non-number");
        }
        Instant observed = Instant.ofEpochMilli(ts - Math.max(0L, r.bearerAgeMs()));
        return ExposureOutcome.ok(new UeIdInfo(gpsi.get(), observed.toString(), sources.resolverSource()));
    }

    // ---- monitoring ----------------------------------------------------------

    private ExposureOutcome<MonitoringEventReports> monitoring(SubscriberQueryEvent evt,
                                                               MonitoringEventSubscription req)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + evt.context().budgetMs();
        if (evt.context().budgetMs() < MIN_NETWORK_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget below one network stage");
        }
        String e164 = "+" + req.msisdn();
        // The MAP verifier asks the own HLR with ATI by MSISDN (TS 29.002 clause 17.7.8
        // SubscriberIdentity): no SendIMSI first, no IMSI needed.
        String imsi = null;
        boolean viaS6a = sources.monitoringViaS6a();
        long wait = Math.min(deadline - System.currentTimeMillis(),
                (viaS6a ? SasTimeouts.DIAMETER_MS : SasTimeouts.MAP_MS) + RA_SLACK_MS);
        if (wait < MIN_NETWORK_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget spent before the verifier stage");
        }
        RaCommandPort port = viaS6a ? s6aVerifierRa : mapVerifierRa;
        if (port == null) {
            return ExposureOutcome.problem(ExposureCause.TRANSPORT_UNAVAILABLE, "no verifier bound");
        }
        CompletableFuture<VerificationEvidence> reply = new CompletableFuture<>();
        if (viaS6a) {
            port.sendCommand(new S6aVerifyCommand(evt.activityId(), e164, imsi, AccessTech.LTE, reply));
        } else {
            port.sendCommand(new MapVerifyCommand(evt.activityId(), e164, imsi, AccessTech.GS_2G3G, reply));
        }
        VerificationEvidence ev;
        try {
            ev = reply.get(wait, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            port.sendCommand(viaS6a
                    ? new AbortS6aCommand(evt.activityId(), "session:" + evt.activityId())
                    : new AbortMapCommand(evt.activityId(), "dialog:" + evt.activityId()));
            return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "verifier did not answer; dialog aborted");
        } catch (ExecutionException e) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "verifier failed");
        }
        if (ev == null) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "verifier failed");
        }
        String now = Instant.now().toString();
        if (ev.failed() && ev.failure() != FallbackReason.PURGED) {
            if (ev.failure() == FallbackReason.VERIFY_TIMEOUT) {
                return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "verifier timed out");
            }
            MapUserError refused = MapUserError.fromProtocol(ev.protocol()).orElse(null);
            if (refused == MapUserError.UNKNOWN_SUBSCRIBER) {
                return ExposureOutcome.problem(ExposureCause.SUBSCRIBER_NOT_FOUND,
                        "the own HLR/HSS does not know the subscriber");
            }
            if (refused != null && refused.screening()) {
                return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, SCREENED);
            }
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR,
                    "the core answered with an error, reject or abort");
        }
        boolean purged = ev.failed();
        List<MonitoringEventReport> reports = new ArrayList<>();
        for (String type : requestedTypes(req)) {
            if (ExposureApi.UE_REACHABILITY.equals(type)) {
                // A purged subscriber is known but not reachable.
                reports.add(new MonitoringEventReport(type, req.msisdn(), now,
                        !purged && ev.reachable(), null, null));
            } else {
                LocationEvidence where = purged ? null : ev.location();
                PlmnId plmn = where != null && where.hasPlmn() ? new PlmnId(where.mcc(), where.mnc()) : null;
                LocationInfo age = where != null && where.ageMinutes() != null
                        ? new LocationInfo(where.ageMinutes()) : null;
                reports.add(new MonitoringEventReport(type, req.msisdn(), now, null, plmn, age));
            }
        }
        return ExposureOutcome.ok(new MonitoringEventReports(reports,
                viaS6a ? sources.s6aSource() : sources.mapSource()));
    }

    /** MSISDN → IMSI through SendIMSI (own HLR, SSN 3), for a live MAP verifier. */
    private ExposureOutcome<String> imsiOf(SubscriberQueryEvent evt, String e164, long deadline)
            throws InterruptedException {
        RaCommandPort port = bindingRa;
        if (port == null) {
            return ExposureOutcome.problem(ExposureCause.TRANSPORT_UNAVAILABLE, "no binding source bound");
        }
        long wait = Math.min(deadline - System.currentTimeMillis(), SasTimeouts.MAP_MS + RA_SLACK_MS);
        if (wait < MIN_NETWORK_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget below the binding stage");
        }
        CompletableFuture<SubscriberBinding> reply = new CompletableFuture<>();
        port.sendCommand(new LookupBindingCommand(evt.activityId(), null, e164, reply));
        try {
            SubscriberBinding b = reply.get(wait, TimeUnit.MILLISECONDS);
            if (b != null && b.resolved() && b.imsi() != null) {
                return ExposureOutcome.ok(b.imsi());
            }
            if (b != null && "timeout".equals(b.source())) {
                return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "binding source did not answer");
            }
            return ExposureOutcome.problem(ExposureCause.SUBSCRIBER_NOT_FOUND,
                    "the own HLR/HSS does not know the subscriber");
        } catch (TimeoutException e) {
            port.sendCommand(new AbortBindingCommand(evt.activityId(), "exposure:" + evt.activityId()));
            return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "binding source did not answer");
        } catch (ExecutionException e) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "binding source failed");
        }
    }

    private static List<String> requestedTypes(MonitoringEventSubscription req) {
        List<String> types = new ArrayList<>();
        types.add(req.monitoringType());
        if (req.addnMonTypes() != null) {
            types.addAll(req.addnMonTypes());
        }
        return types;
    }

    // ---- SIM change ----------------------------------------------------------

    /**
     * The SIM-change source order: the operator SIM records first (synchronous, lab table
     * today); then, when configured, {@code imsi-history} — a fresh SendIMSI whose answer the
     * binding source has recorded in the IMSI history before this reads it.
     */
    private ExposureOutcome<SimChangeInfo> simChange(SubscriberQueryEvent evt, SimChangeReq req)
            throws InterruptedException {
        String e164 = "+" + req.msisdn();
        Optional<SimChange> found = sources.simChange() == null ? Optional.empty()
                : sources.simChange().latest(e164);
        if (found.isPresent()) {
            SimChange change = found.get();
            String now = Instant.now().toString();
            // Contract v1.1.0: a number no SIM was ever bound to is a 200 answer of its own
            // (simAssociated: false, no date) — the source stated it; it is not NO_EVIDENCE.
            return ExposureOutcome.ok(change.simBound()
                    ? new SimChangeInfo(req.msisdn(), change.at().toString(), now, change.evidenceSource())
                    : SimChangeInfo.noSim(req.msisdn(), now, change.evidenceSource()));
        }
        if (sources.imsiHistory() != null) {
            return imsiHistory(evt, req, e164);
        }
        return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE,
                "no source could say when the SIM last changed");
    }

    /**
     * MAP SendIMSI to the own HLR (TS 29.002 clause 9.2.1), then the history: another IMSI
     * seen before ⇒ {@code latestSimChange} = first sighting of the current one; only the
     * current one ever seen ⇒ {@code monitoredSince}. Anything that is not a fresh network
     * observation of this very IMSI is no evidence.
     */
    private ExposureOutcome<SimChangeInfo> imsiHistory(SubscriberQueryEvent evt, SimChangeReq req, String e164)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + evt.context().budgetMs();
        if (evt.context().budgetMs() < MIN_NETWORK_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget below one network stage");
        }
        RaCommandPort port = bindingRa;
        if (port == null) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no SendIMSI source is wired");
        }
        Instant asked = Instant.ofEpochMilli(System.currentTimeMillis());
        long wait = Math.min(deadline - System.currentTimeMillis(), SasTimeouts.MAP_MS + RA_SLACK_MS);
        CompletableFuture<SubscriberBinding> reply = new CompletableFuture<>();
        port.sendCommand(new LookupBindingCommand(evt.activityId(), null, e164, reply));
        SubscriberBinding b;
        try {
            b = reply.get(wait, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            port.sendCommand(new AbortBindingCommand(evt.activityId(), "exposure:" + evt.activityId()));
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "SendIMSI did not answer");
        } catch (ExecutionException e) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "SendIMSI failed");
        }
        if (b == null || !b.resolved() || b.imsi() == null) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the own HLR gave no IMSI for the number");
        }
        Optional<IdentityHistory.Summary> summary = read(sources.imsiHistory(), e164);
        if (summary.isEmpty() || !summary.get().current().identity().equals(b.imsi())
                || summary.get().current().lastSeen().isBefore(asked)) {
            // e.g. a read-only export answered instead of the HLR: not a network observation.
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no fresh SendIMSI observation");
        }
        IdentityHistory.Summary h = summary.get();
        String now = Instant.now().toString();
        String firstSeen = h.current().firstSeen().toString();
        return ExposureOutcome.ok(h.changedBefore()
                ? new SimChangeInfo(req.msisdn(), firstSeen, now, IMSI_HISTORY)
                : SimChangeInfo.monitored(req.msisdn(), firstSeen, now, IMSI_HISTORY));
    }

    private static Optional<IdentityHistory.Summary> read(IdentityHistory history, String e164) {
        try {
            return history.summary(e164);
        } catch (RuntimeException e) {
            LOG.warn("[subscriber] identity history unreadable — no evidence: {}", e.toString());
            return Optional.empty();
        }
    }

    // ---- device change (ATI imei + IMEI history) ----------------------------------

    private static final String SCREENED = "the own HLR refused the interrogation from this gsmSCF: the "
            + "gsmSCF-Address must be on the HLR's allow-list (TS 29.002 clause 8.11.1.3)";

    /**
     * A fresh ATI asking for the IMEI; the backend has recorded its TAC+SNR in the IMEI
     * history before this reads it. A software-version change keeps the same 14 digits and
     * so the same episode (TS 29.272 clause 7.3.4). The IMEI is never part of the answer.
     */
    private ExposureOutcome<DeviceChangeInfo> deviceChange(SubscriberQueryEvent evt, DeviceChangeReq req)
            throws InterruptedException {
        IdentityHistory history = sources.imeiHistory();
        if (history == null) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no device history is kept");
        }
        String e164 = "+" + req.msisdn();
        Instant asked = Instant.ofEpochMilli(System.currentTimeMillis());
        CompletableFuture<AtiResult> reply = new CompletableFuture<>();
        ExposureOutcome<AtiResult> got = askMap(evt, new MapInterrogateCommand(evt.activityId(), e164, reply), reply);
        if (!got.ok()) {
            return ExposureOutcome.problem(got.problem());
        }
        AtiResult r = got.value();
        if (!r.answered()) {
            return mapFailure(r.outcome(), r.error());
        }
        if (!r.imeiReported()) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the own HLR answered without an IMEI");
        }
        Optional<IdentityHistory.Summary> summary = read(history, e164);
        if (summary.isEmpty() || summary.get().current().lastSeen().isBefore(asked)) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the device history was not updated");
        }
        IdentityHistory.Summary h = summary.get();
        String now = Instant.now().toString();
        String firstSeen = h.current().firstSeen().toString();
        return ExposureOutcome.ok(h.changedBefore()
                ? DeviceChangeInfo.changed(req.msisdn(), firstSeen, now, sources.deviceSource())
                : DeviceChangeInfo.monitored(req.msisdn(), firstSeen, now, sources.deviceSource()));
    }

    // ---- call forwarding (ATSI) -------------------------------------------------------

    private ExposureOutcome<CallForwardingInfo> callForwarding(SubscriberQueryEvent evt, CallForwardingReq req)
            throws InterruptedException {
        String e164 = "+" + req.msisdn();
        CompletableFuture<ForwardingResult> reply = new CompletableFuture<>();
        ExposureOutcome<ForwardingResult> got = askMap(evt, new MapForwardingCommand(evt.activityId(), e164, reply),
                reply);
        if (!got.ok()) {
            return ExposureOutcome.problem(got.problem());
        }
        ForwardingResult r = got.value();
        if (r.outcome() != MapOutcome.ANSWERED) {
            return mapFailure(r.outcome(), r.error());
        }
        List<CallForwarding> forwardings = new ArrayList<>();
        for (Map.Entry<ForwardingType, Boolean> e : r.reported().entrySet()) {
            forwardings.add(new CallForwarding(e.getKey().name(), e.getValue()));
        }
        if (forwardings.isEmpty()) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the own HLR reported no forwarding service");
        }
        return ExposureOutcome.ok(new CallForwardingInfo(req.msisdn(), forwardings, Instant.now().toString(),
                sources.forwardingSource()));
    }

    /** One MAP verifier command within min(MAP budget, caller budget); timeout aborts the dialog. */
    private <T> ExposureOutcome<T> askMap(SubscriberQueryEvent evt, com.microjainslee.api.OutboundCommand cmd,
                                          CompletableFuture<T> reply) throws InterruptedException {
        long wait = Math.min(evt.context().budgetMs(), SasTimeouts.MAP_MS + RA_SLACK_MS);
        if (wait < MIN_NETWORK_MS) {
            return ExposureOutcome.problem(ExposureCause.BUDGET_EXHAUSTED, "budget below one network stage");
        }
        RaCommandPort port = mapVerifierRa;
        if (port == null) {
            return ExposureOutcome.problem(ExposureCause.TRANSPORT_UNAVAILABLE, "no MAP verifier bound");
        }
        port.sendCommand(cmd);
        try {
            T value = reply.get(wait, TimeUnit.MILLISECONDS);
            return value == null ? ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "MAP verifier failed")
                    : ExposureOutcome.ok(value);
        } catch (TimeoutException e) {
            port.sendCommand(new AbortMapCommand(evt.activityId(), "dialog:" + evt.activityId()));
            return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "the HLR did not answer; dialog aborted");
        } catch (ExecutionException e) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "MAP verifier failed");
        }
    }

    /**
     * A non-answer of ATI/ATSI: the HLR not knowing the number is no evidence (404), its
     * gsmSCF screening and every other error a network error, a timeout a network timeout.
     */
    private static <T> ExposureOutcome<T> mapFailure(MapOutcome outcome, MapUserError error) {
        if (outcome == MapOutcome.TIMEOUT) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_TIMEOUT, "the HLR did not answer; dialog aborted");
        }
        if (outcome == MapOutcome.REFUSED && error == MapUserError.UNKNOWN_SUBSCRIBER) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the own HLR does not know the number");
        }
        if (outcome == MapOutcome.REFUSED && error != null && error.screening()) {
            return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, SCREENED);
        }
        return ExposureOutcome.problem(ExposureCause.NETWORK_ERROR, "the core answered with an error, reject or abort");
    }

    // ---- subscription history ----------------------------------------------------------

    private ExposureOutcome<SubscriptionInfo> subscription(SubscriptionReq req) {
        SubscriptionSource source = sources.subscription() == null ? SubscriptionSource.NONE : sources.subscription();
        Optional<SubscriptionSource.Record> found = source.lookup("+" + req.msisdn());
        if (found.isEmpty()) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no subscription source holds the number");
        }
        SubscriptionSource.Record r = found.get();
        return ExposureOutcome.ok(new SubscriptionInfo(req.msisdn(), r.subscriberSince().toString(),
                r.numberAssignedSince().toString(), r.contractType(), r.evaluableFrom().toString(),
                Instant.now().toString(), source.evidenceSource()));
    }

    // ---- location (ATI cell → area) ---------------------------------------------------

    /**
     * The area the own HLR locates the subscriber in: one ATI asking for the location, then the
     * cell-site table turns the CGI into a circle. No cell in the answer, or a cell the table
     * does not know, is {@code NO_EVIDENCE}. The cell identity never leaves this method.
     */
    private ExposureOutcome<LocationAreaInfo> location(SubscriberQueryEvent evt, LocationReq req)
            throws InterruptedException {
        CellSiteSource sites = sources.cellSites() == null ? CellSiteSource.NONE : sources.cellSites();
        String e164 = "+" + req.msisdn();
        CompletableFuture<AtiResult> reply = new CompletableFuture<>();
        ExposureOutcome<AtiResult> got = askMap(evt, new MapInterrogateCommand(evt.activityId(), e164, reply), reply);
        if (!got.ok()) {
            return ExposureOutcome.problem(got.problem());
        }
        AtiResult r = got.value();
        if (!r.answered()) {
            return mapFailure(r.outcome(), r.error());
        }
        if (!r.reachable() || r.cell() == null) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "the own HLR reports no serving cell");
        }
        Optional<CellSiteSource.Site> site = sites.lookup(r.cell());
        if (site.isEmpty()) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no cell-site record for the serving cell");
        }
        Instant now = Instant.now();
        Integer age = r.location() == null ? null : r.location().ageMinutes();
        Instant located = age == null ? now : now.minus(java.time.Duration.ofMinutes(age));
        CellSiteSource.Site s = site.get();
        return ExposureOutcome.ok(new LocationAreaInfo(req.msisdn(), s.latitude(), s.longitude(), s.radius(),
                located.toString(), now.toString(), sites.evidenceSource()));
    }

    // ---- KYC age verification -----------------------------------------------------------

    private ExposureOutcome<KycAgeInfo> kycAge(KycAgeReq req) {
        KycSource source = sources.kyc() == null ? KycSource.NONE : sources.kyc();
        Optional<KycSource.Holder> holder = source.lookup("+" + req.msisdn());
        if (holder.isEmpty()) {
            return ExposureOutcome.problem(ExposureCause.NO_EVIDENCE, "no KYC source holds the number");
        }
        Instant now = Instant.now();
        return ExposureOutcome.ok(KycAgeEvaluator.evaluate(holder.get(), req,
                java.time.LocalDate.ofInstant(now, java.time.ZoneOffset.UTC), now.toString(),
                source.evidenceSource()));
    }

    // ---- operator token ------------------------------------------------------

    private ExposureOutcome<SubscriberVerificationResult> redeem(ExposureContext ctx,
                                                                 OperatorTokenRedeemReq req) {
        if (redemption == null) {
            return ExposureOutcome.problem(ExposureCause.INVALID_TOKEN, "operator token refused");
        }
        return redemption.redeem(req.operatorToken(), ctx.requestId())
                .map(r -> ExposureOutcome.ok(new SubscriberVerificationResult(r.msisdn(),
                        ExposureApi.AUTH_METHOD_EAP_AKA, Instant.ofEpochSecond(r.issuedAtEpochSec()).toString(),
                        true, r.jti())))
                .orElseGet(() -> ExposureOutcome.problem(ExposureCause.INVALID_TOKEN,
                        "operator token refused"));
    }
}
