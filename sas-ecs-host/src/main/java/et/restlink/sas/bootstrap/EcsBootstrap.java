/*
 * Silent Auth SAS — Restlink (Ethiopia).
 * micro-jainslee application. Java 25. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

package et.restlink.sas.bootstrap;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;

import com.microjainslee.api.ActivityContextInterface;
import com.microjainslee.core.MicroSleeContainer;
import com.microjainslee.core.SimpleSbbLocalObject;

import et.restlink.sas.api.SasEntitlementEngine;
import et.restlink.sas.entitlement.OperatorTokenRedemption;
import et.restlink.sas.events.SubscriberQueryEvent;
import et.restlink.sas.exposure.ExposureConfig;
import et.restlink.sas.exposure.ExposureCoordinator;
import et.restlink.sas.exposure.ResolverAccess;
import et.restlink.sas.id.PhoneNumberNormalizer;
import et.restlink.sas.ras.mapverifier.InMemoryMapVerifierBackend;
import et.restlink.sas.ras.mapverifier.MapVerifierBackend;
import et.restlink.sas.ras.mapverifier.MapVerifierRaEndpoint;
import et.restlink.sas.ras.mapverifier.MapVerifierResourceAdaptor;
import et.restlink.sas.ras.resolver.CgnatLogResolverBackend;
import et.restlink.sas.ras.resolver.InMemoryResolverBackend;
import et.restlink.sas.ras.resolver.PcrfSdResolverBackend;
import et.restlink.sas.ras.resolver.RadiusAccountingListenerBackend;
import et.restlink.sas.ras.resolver.ResolverBackend;
import et.restlink.sas.ras.resolver.ResolverRaEndpoint;
import et.restlink.sas.ras.resolver.ResolverResourceAdaptor;
import et.restlink.sas.ras.s6averifier.CorsacS6aVerifierBackend;
import et.restlink.sas.ras.s6averifier.InMemoryS6aVerifierBackend;
import et.restlink.sas.ras.s6averifier.S6aVerifierBackend;
import et.restlink.sas.ras.s6averifier.S6aVerifierRaEndpoint;
import et.restlink.sas.ras.s6averifier.S6aVerifierResourceAdaptor;
import et.restlink.sas.sbbs.SubscriberSbb;
import et.restlink.sas.subscriber.ExposureCause;
import et.restlink.sas.subscriber.ExposureContext;
import et.restlink.sas.subscriber.ExposureJson;
import et.restlink.sas.subscriber.ExposureJson;
import et.restlink.sas.subscriber.ExposureOutcome;
import et.restlink.sas.subscriber.SubscriberService;
import et.restlink.sas.subscriber.dto.MonitoringEventReports;
import et.restlink.sas.subscriber.dto.MonitoringEventSubscription;
import et.restlink.sas.subscriber.dto.OperatorTokenRedeemReq;
import et.restlink.sas.subscriber.dto.SimChangeInfo;
import et.restlink.sas.subscriber.dto.SimChangeReq;
import et.restlink.sas.subscriber.dto.SubscriberVerificationResult;
import et.restlink.sas.subscriber.dto.UeIdInfo;
import et.restlink.sas.subscriber.dto.UeIdReq;
import java.time.Instant;
import et.restlink.sas.config.SasTransportConfig;
import et.restlink.sas.coordinator.EntitlementCoordinator;
import et.restlink.sas.coordinator.EntitlementSessions;
import et.restlink.sas.entitlement.EntitlementConfig;
import et.restlink.sas.entitlement.EntitlementTokenService;
import et.restlink.sas.entitlement.ts43.Ts43Answer;
import et.restlink.sas.entitlement.ts43.Ts43Config;
import et.restlink.sas.entitlement.ts43.Ts43Engine;
import et.restlink.sas.entitlement.ts43.Ts43Exchange;
import et.restlink.sas.events.Ts43RequestEvent;
import et.restlink.sas.model.Ts43Result;
import et.restlink.sas.ras.authvector.AuthVectorBackend;
import et.restlink.sas.ras.authvector.AuthVectorRaEndpoint;
import et.restlink.sas.ras.authvector.AuthVectorResourceAdaptor;
import et.restlink.sas.ras.authvector.InMemoryAuthVectorBackend;
import et.restlink.sas.ras.binding.SubscriberBindingRaEndpoint;
import et.restlink.sas.ras.binding.SubscriberBindingResourceAdaptor;
import et.restlink.sas.ras.binding.backend.MapSendImsiBinding;
import et.restlink.sas.subscription.SubscriptionSource;
import et.restlink.sas.subscription.SubscriptionConfig;
import et.restlink.sas.history.IdentityHistory;
import et.restlink.sas.history.IdentityHistories;
import et.restlink.sas.ras.mapverifier.ForwardingType;
import et.restlink.sas.ras.binding.backend.SubscriberDbBinding;
import et.restlink.sas.ras.mapverifier.Jss7MapVerifierBackend;
import et.restlink.sas.ras.swxverifier.CorsacSwxVerifierBackend;
import et.restlink.sas.sbbs.EntitlementSbb;
import et.restlink.sas.sbbs.EntitlementWire;
import et.restlink.sas.simchange.RandomTestSimChangeSource;
import et.restlink.sas.simchange.SimChangeConfig;

import io.quarkus.runtime.StartupEvent;
import io.quarkus.runtime.configuration.ConfigUtils;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

/**
 * The entitlement server's (sas-ecs) only seam into micro-jainslee (gate H24): start
 * the container, register the auth-vector and subscriber-binding RAs and the
 * {@link EntitlementSbb}, map {@link Ts43Exchange} (the GSMA TS.43 wire) and
 * {@link Ts43RequestEvent} (the former shape), and bridge the {@code /ts43} REST surface
 * into the event router.
 *
 * <p>This binary owns its own signalling stacks — its own MAP association to the HLR
 * (own GT/SSN from {@code sas.transport.jss7.*}) and its own Diameter SWx peer (own
 * Origin-Host) — independent of the CAMARA server's. The only thing the two binaries
 * share is the operator-token trust (sas-token), published at {@code /jwks.json}.</p>
 */
@ApplicationScoped
public class EcsBootstrap implements SasEntitlementEngine, Ts43Engine, SubscriberService, ResolverAccess {

    private static final Logger LOG = LogManager.getLogger(EcsBootstrap.class);

    @Inject
    MicroSleeContainer container;

    @Inject
    SasTransportConfig transportConfig;

    @Inject
    EntitlementCoordinator entitlementCoordinator;

    @Inject
    EntitlementSessions entitlementSessions;

    @Inject
    EntitlementTokenService entitlementTokens;

    @Inject
    EntitlementConfig entitlementConfig;

    @Inject
    ExposureConfig exposureConfig;

    @Inject
    ExposureCoordinator exposureCoordinator;

    @Inject
    OperatorTokenRedemption redemption;

    @Inject
    SimChangeConfig simChangeConfig;

    /** Network-observed MSISDN→IMSI and MSISDN→IMEI history (contract 1.2.0). */
    @Inject
    IdentityHistories histories;

    @Inject
    SubscriptionConfig subscriptionConfig;

    @Inject
    Ts43Config ts43Config;

    @Inject
    et.restlink.sas.location.LocationConfig locationConfig;

    @Inject
    et.restlink.sas.kyc.KycConfig kycConfig;

    /** Lab cell-site table and serving cells (location retrieval); lab profile only, refused under prod. */
    @Inject
    @ConfigProperty(name = et.restlink.sas.location.LabLocationTable.PROPERTY)
    Optional<String> labLocationJson = Optional.empty();

    /** Lab contract-holder table (KYC age verification); lab profile only, refused under prod. */
    @Inject
    @ConfigProperty(name = et.restlink.sas.kyc.LabKycTable.PROPERTY)
    Optional<String> labKycJson = Optional.empty();

    private volatile et.restlink.sas.location.LabLocationTable labLocation =
            et.restlink.sas.location.LabLocationTable.empty();

    /** Lab subscriber table for the in-memory backends; see {@link #parseLabSubscribers}. */
    static final String LAB_SUBSCRIBERS = "sas.ecs.lab.subscribers-json";

    /** Read-only IMSI → MSISDN export for the {@code db} binding source (optional). */
    @Inject
    @ConfigProperty(name = "sas.binding.subscriber-db-path")
    Optional<String> subscriberDbPath;

    /**
     * Test fixture, lab profile only: invented subscribers for the in-memory backends. Never
     * read by a live transport; the prod preflight refuses the property (PRO-39).
     */
    @Inject
    @ConfigProperty(name = LAB_SUBSCRIBERS)
    Optional<String> labSubscribersJson = Optional.empty();

    private volatile List<LabSubscriber> labSubscribers = List.of();
    private volatile Set<String> labNoSim = Set.of();

    private volatile AuthVectorRaEndpoint authVectorEndpoint;
    private volatile SubscriberBindingRaEndpoint subscriberBindingEndpoint;
    private volatile MapSendImsiBinding mapSendImsiBinding;
    private volatile Jss7MapVerifierBackend jss7MapBackend;
    private volatile CorsacSwxVerifierBackend corsacSwxBackend;
    private volatile ResolverRaEndpoint resolverEndpoint;
    private volatile MapVerifierRaEndpoint mapVerifierEndpoint;
    private volatile S6aVerifierRaEndpoint s6aVerifierEndpoint;
    private volatile RadiusAccountingListenerBackend radiusListenerBackend;
    private volatile CgnatLogResolverBackend cgnatLogBackend;
    private volatile PcrfSdResolverBackend sdResolverBackend;
    private volatile CorsacS6aVerifierBackend corsacS6aBackend;
    private volatile InMemoryMapVerifierBackend inMemoryMapBackend;
    private volatile InMemoryS6aVerifierBackend inMemoryS6aBackend;
    private volatile String resolverSource = "LAB_RESOLVER";
    private volatile ResolverBackend resolverBackendRef;
    private volatile boolean started;

    void onStart(@Observes StartupEvent ev) {
        if (started) {
            return;
        }
        started = true;
        LOG.info("Restlink entitlement server (sas-ecs) bootstrap starting (fail-closed)");
        // First of all, and on what this process resolved — a -D flag included: under prod
        // no lab fixture may be on.
        refuseLabFixturesUnderProd(ConfigUtils.getProfiles(), simChangeConfig.source(),
                labSubscribersJson == null ? null : labSubscribersJson.orElse(null),
                ts43Config.legacyShapeEnabled());
        // Before any transport starts: a SIM-change setting outside the contract refuses the boot.
        simChangeConfig.validate();
        subscriptionConfig.validate();
        locationConfig.validate();
        kycConfig.validate();
        refuseLocationKycFixturesUnderProd(ConfigUtils.getProfiles(), locationConfig.source(),
                labLocationJson == null ? null : labLocationJson.orElse(null), kycConfig.source(),
                labKycJson == null ? null : labKycJson.orElse(null));
        labLocation = et.restlink.sas.location.LabLocationTable.parse(
                labLocationJson == null ? null : labLocationJson.orElse(null));
        // Same rule for the lab subscriber table: outside the format, no boot.
        useLabSubscribers(parseLabSubscribers(labSubscribersJson == null ? null : labSubscribersJson.orElse(null)));
        if (!labSubscribers.isEmpty()) {
            LOG.warn("[ECS] LAB subscriber table in use ({}: {} rows) — invented subscribers for the "
                    + "in-memory backends only, never read by a live transport; must never be set in "
                    + "production (preflight PRO-39)", LAB_SUBSCRIBERS, labSubscribers.size());
        }
        if (container.getState() != MicroSleeContainer.State.STARTED) {
            container.start();
        }
        wireAuthVectorRa();
        wireSubscriberBindingRa();
        EntitlementWire.Deps wire = new EntitlementWire.Deps(ts43Config.settings(), ts43Config.authTokens(),
                ts43Config.limiter(), ts43Config.serverCallers(), redemption);
        container.registerSbbType(EntitlementSbb.class, () -> new EntitlementSbb(
                entitlementCoordinator, entitlementSessions, entitlementTokens, entitlementConfig, wire));
        container.mapEventToSbb(Ts43RequestEvent.class, "EntitlementSbb");
        container.mapEventToSbb(Ts43Exchange.class, "EntitlementSbb");
        if (ts43Config.legacyShapeEnabled()) {
            LOG.warn("[ECS] the former /ts43/challenge + /ts43/respond shape is ON ({}=true) — lab only, "
                    + "refused in production (preflight PRO-40)", Ts43Config.LEGACY_SHAPE);
        }
        if (ts43Config.serverCallers().isEmpty()) {
            LOG.info("[ECS] no application server is registered ({}): GetPhoneNumber with a temporary "
                    + "token answers 403; the gateway's redeem call is the route to the number",
                    Ts43Config.SERVER_CALLERS);
        }
        if (exposureConfig.enabled()) {
            wireSubscriberExposure();
        } else {
            LOG.info("[ECS] subscriber exposure off (sas.exposure.enabled=false)");
        }
        LOG.info("=== sas-ecs ready — TS.43 entitlement resource at {}, EntitlementSbb bound, token format={} ===",
                ts43Config.path(), entitlementConfig.operatorJweFormat() ? "operator-jwe" : "hmac (legacy)");
    }

    /**
     * Under the {@code prod} profile, refuse a configuration that carries a lab fixture:
     * the random SIM-change source (fabricated evidence), a lab subscriber table
     * (invented subscribers) or the former {@code /ts43} shape. The static preflight
     * refuses the same three (PRO-38, PRO-39, PRO-40), but it reads the profile files and
     * the environment — a {@code -D} flag reaches the JVM without passing it.
     *
     * @param profiles           the active profiles
     * @param simChangeSource    the resolved {@value SimChangeConfig#SOURCE}
     * @param labSubscribersJson the resolved {@value #LAB_SUBSCRIBERS}, or null
     * @param legacyShape        the resolved {@value Ts43Config#LEGACY_SHAPE}
     * @throws IllegalStateException naming the offending property, never its content
     */
    static void refuseLabFixturesUnderProd(List<String> profiles, String simChangeSource,
                                           String labSubscribersJson, boolean legacyShape) {
        if (profiles == null || profiles.stream().noneMatch(p -> "prod".equalsIgnoreCase(p))) {
            return;
        }
        if (simChangeSource != null
                && SimChangeConfig.SOURCE_TEST_RANDOM.equals(SimChangeConfig.normalize(simChangeSource))) {
            throw new IllegalStateException(SimChangeConfig.SOURCE + "=" + SimChangeConfig.SOURCE_TEST_RANDOM
                    + " is fabricated SIM-change evidence — refused under the prod profile");
        }
        if (!blank(labSubscribersJson)) {
            throw new IllegalStateException(LAB_SUBSCRIBERS
                    + " is a lab fixture of invented subscribers — refused under the prod profile");
        }
        if (legacyShape) {
            throw new IllegalStateException(Ts43Config.LEGACY_SHAPE
                    + "=true serves the former /ts43/challenge + /ts43/respond shape — refused under the prod profile");
        }
    }

    /**
     * Under prod no cell-site or KYC fixture may be on: they are invented coordinates and
     * invented people. Names the property, never its content.
     */
    static void refuseLocationKycFixturesUnderProd(List<String> profiles, String locationSource,
                                                   String labLocationJson, String kycSource, String labKycJson) {
        if (profiles == null || profiles.stream().noneMatch(p -> "prod".equalsIgnoreCase(p))) {
            return;
        }
        if (et.restlink.sas.location.LocationConfig.SOURCE_LAB.equals(
                et.restlink.sas.location.LocationConfig.normalize(locationSource)) || !blank(labLocationJson)) {
            throw new IllegalStateException(et.restlink.sas.location.LocationConfig.SOURCE
                    + "=lab / " + et.restlink.sas.location.LabLocationTable.PROPERTY
                    + " are invented coordinates — refused under the prod profile");
        }
        if (et.restlink.sas.kyc.KycConfig.SOURCE_LAB.equals(et.restlink.sas.kyc.KycConfig.normalize(kycSource))
                || !blank(labKycJson)) {
            throw new IllegalStateException(et.restlink.sas.kyc.KycConfig.SOURCE + "=lab / "
                    + et.restlink.sas.kyc.LabKycTable.PROPERTY
                    + " are invented people — refused under the prod profile");
        }
    }

    /** {@code sas.ecs.location.source}: {@code lab} reads the lab cell-site table, {@code none} has nothing. */
    private et.restlink.sas.location.CellSiteSource cellSiteSource() {
        if (!et.restlink.sas.location.LocationConfig.SOURCE_LAB.equals(locationConfig.source())) {
            return et.restlink.sas.location.CellSiteSource.NONE;
        }
        LOG.warn("[ECS] cell sites are the LAB TABLE ({}) — never in production",
                et.restlink.sas.location.LabLocationTable.PROPERTY);
        return labLocation.source();
    }

    /** {@code sas.ecs.kyc.source}: {@code lab} reads the lab KYC table, {@code none} has nothing. */
    private et.restlink.sas.kyc.KycSource kycSource() {
        if (!et.restlink.sas.kyc.KycConfig.SOURCE_LAB.equals(kycConfig.source())) {
            return et.restlink.sas.kyc.KycSource.NONE;
        }
        et.restlink.sas.kyc.LabKycTable table = et.restlink.sas.kyc.LabKycTable.parse(
                labKycJson == null ? null : labKycJson.orElse(null));
        LOG.warn("[ECS] KYC holders are the LAB TABLE ({} rows) — never in production", table.size());
        return table.source();
    }

    /** Auth vectors: MAP SAI (own HLR) or Diameter SWx MAR (own HSS); lab: in-memory. */
    private void wireAuthVectorRa() {
        AuthVectorBackend backend;
        if (transportConfig.useMapAuthVector()) {
            backend = mapStack();
            LOG.info("[ECS] auth-vector transport = MAP SAI (TS 29.002)");
        } else if (transportConfig.useCorsacAuthVector()) {
            corsacSwxBackend = new CorsacSwxVerifierBackend(transportConfig);
            try {
                corsacSwxBackend.start();
                LOG.info("[ECS] auth-vector transport = Diameter SWx (TS 29.273)");
            } catch (Exception e) {
                LOG.error("[ECS] SWx start failed — no auth vectors (fail-closed)", e);
                corsacSwxBackend = null;
            }
            backend = corsacSwxBackend != null ? corsacSwxBackend : new InMemoryAuthVectorBackend();
        } else {
            backend = new InMemoryAuthVectorBackend();
            LOG.warn("[ECS] LAB auth-vector backend (in-memory) — preflight refuses this in prod");
        }
        AuthVectorResourceAdaptor ra = new AuthVectorResourceAdaptor();
        ra.setBackend(backend);
        authVectorEndpoint = new AuthVectorRaEndpoint(ra);
        container.registerRa(authVectorEndpoint, authVectorEndpoint);
    }

    /** IMSI → MSISDN confirmation: MAP SendIMSI (own HLR) and/or the read-only export. */
    private void wireSubscriberBindingRa() {
        SubscriberBindingResourceAdaptor ra = new SubscriberBindingResourceAdaptor();
        String order = bindingSourceOrder();
        if (order.contains("map-smi") && hasJss7Config()) {
            Jss7MapVerifierBackend stack = mapStack();
            MapSendImsiBinding smi = new MapSendImsiBinding(stack.mapProvider(),
                    transportConfig.jss7HlrGt(), transportConfig.jss7LocalGt());
            smi.setImsiObserver(observer(histories.imsi()));
            smi.start();
            mapSendImsiBinding = smi;
            ra.addBackend("map-smi", smi);
            LOG.info("[ECS] binding source map-smi = MAP SendIMSI (TS 29.002)");
        }
        if (order.contains("db") && subscriberDbPath != null
                && subscriberDbPath.filter(v -> !v.isBlank()).isPresent()) {
            SubscriberDbBinding db = new SubscriberDbBinding(Path.of(subscriberDbPath.get().trim()));
            ra.addBackend("db", db);
            LOG.info("[ECS] binding source db = read-only export ({} entries)", db.size());
        }
        SubscriberBindingRaEndpoint endpoint = new SubscriberBindingRaEndpoint(ra);
        List<String> accepted = endpoint.configureSources(order);
        container.registerRa(endpoint, endpoint);
        subscriberBindingEndpoint = endpoint;
        LOG.info("[ECS] subscriber binding RA wired sources={}", accepted);
    }

    // ---- subscriber exposure (layered ADR §4; M2) ------------------------------

    /**
     * The RAs the Subscriber Services answer from — resolver, MAP verifier, S6a verifier —
     * plus {@link SubscriberSbb}. The MAP verifier rides the same jSS7 stack as SAI and
     * SendIMSI (one stack per host).
     */
    private void wireSubscriberExposure() {
        wireResolverRa();
        boolean liveMap = wireMapVerifierRa();
        boolean liveS6a = wireS6aVerifierRa();
        SubscriberSbb.SimChangeSource simChange = simChangeSource(simChangeConfig.source(),
                this::labSimChange, simChangeConfig.swappedRatio(), simChangeConfig.recentHours(),
                simChangeConfig.oldDays());
        if (simChange instanceof RandomTestSimChangeSource) {
            LOG.warn("[ECS] SIM-change evidence is RANDOM TEST DATA ({}={}, swapped-ratio={}, recent={}h, "
                    + "old={}d) — fabricated evidence, must never run in production (preflight PRO-38)",
                    SimChangeConfig.SOURCE, SimChangeConfig.SOURCE_TEST_RANDOM,
                    simChangeConfig.swappedRatio(), simChangeConfig.recentHours(), simChangeConfig.oldDays());
        }
        SubscriberSbb.Sources sources = new SubscriberSbb.Sources(resolverSource,
                exposureConfig.monitoringViaS6a(), liveMap ? "MAP_ATI" : "LAB_HLR",
                liveS6a ? "S6A_ULR" : "LAB_HSS", simChange,
                usesImsiHistory(simChangeConfig.source()) ? histories.imsi() : null,
                histories.imei(), SubscriberSbb.IMEI_HISTORY,
                liveMap ? "MAP_ATSI" : "LAB_HLR", subscriptionSource(), cellSiteSource(), kycSource());
        container.registerSbbType(SubscriberSbb.class,
                () -> new SubscriberSbb(exposureCoordinator, sources, redemption));
        container.mapEventToSbb(SubscriberQueryEvent.class, "SubscriberSbb");
        LOG.info("[ECS] subscriber exposure on — resolver={} monitoring={} redeem-at-ecs={} durable-ledger={}",
                resolverSource, exposureConfig.monitoringViaS6a() ? sources.s6aSource() : sources.mapSource(),
                entitlementConfig.redeemAtEcs(), redemption.durableLedger());
    }

    private void wireResolverRa() {
        ResolverBackend backend;
        if (transportConfig.useCgnatResolver() && !blank(transportConfig.cgnatLogPath())) {
            CgnatLogResolverBackend cgnat = new CgnatLogResolverBackend(
                    Path.of(transportConfig.cgnatLogPath()),
                    transportConfig.cgnatRefreshMs(), transportConfig.cgnatStaleMs());
            cgnat.reload();
            cgnat.start();
            cgnatLogBackend = cgnat;
            backend = cgnat;
            resolverSource = "CGNAT_LOG";
        } else if (transportConfig.useRadiusResolver()) {
            RadiusAccountingListenerBackend radius = new RadiusAccountingListenerBackend(
                    transportConfig.radiusPort(), transportConfig.radiusSecret(),
                    transportConfig.radiusStaleAfterMs());
            radius.start();
            radiusListenerBackend = radius;
            backend = radius;
            resolverSource = "RADIUS";
        } else if (transportConfig.useSdResolver()) {
            PcrfSdResolverBackend sd = null;
            try {
                sd = new PcrfSdResolverBackend(transportConfig.diameterPeerHost(),
                        transportConfig.sdPeerPort(), transportConfig.sdSctp(),
                        (int) transportConfig.sdTimeoutMs(), transportConfig.sdStaleAfterMs());
                sd.start();
            } catch (Exception e) {
                LOG.error("[ECS] PCRF Sd resolver start failed — UE ID answers NETWORK_ERROR", e);
                sd = null;
            }
            sdResolverBackend = sd;
            backend = sd != null ? sd : failingResolver();
            resolverSource = "GX";
        } else {
            InMemoryResolverBackend lab = new InMemoryResolverBackend();
            lab.seed("10.20.30.40", 55555, "+251911111111", "655010000000001", 30_000L);
            backend = lab;
            resolverSource = "LAB_RESOLVER";
            LOG.warn("[ECS] LAB resolver (in-memory) — preflight refuses this in prod");
        }
        ResolverResourceAdaptor ra = new ResolverResourceAdaptor();
        ra.setBackend(backend);
        resolverBackendRef = backend;
        resolverEndpoint = new ResolverRaEndpoint(ra);
        container.registerRa(resolverEndpoint, resolverEndpoint);
    }

    /** A resolver whose transport did not start: every lookup is a resolver error. */
    private static ResolverBackend failingResolver() {
        return (ip, port, ts) -> java.util.concurrent.CompletableFuture.completedFuture(
                et.restlink.sas.model.ResolverResult.miss(et.restlink.sas.model.FallbackReason.RESOLVER_ERROR));
    }

    /** @return true when the verifier is the live jSS7 stack (needs the IMSI). */
    private boolean wireMapVerifierRa() {
        MapVerifierBackend backend;
        boolean live = transportConfig.useJss7Map() && hasJss7Config();
        if (live) {
            Jss7MapVerifierBackend stack = mapStack();
            stack.setImeiObserver(observer(histories.imei()));
            backend = stack;
        } else {
            InMemoryMapVerifierBackend lab = new InMemoryMapVerifierBackend();
            lab.seed("+251911111111", "655010000000001", true, daysAgo(10), "AA");
            seedLabSubscribers(lab::seed);
            for (LabSubscriber row : labSubscribers) {
                if (row.imei() != null) {
                    lab.seedImei(row.msisdn(), row.imei());
                }
                if (row.hasSim()) {
                    Map<ForwardingType, Boolean> fwd = new java.util.EnumMap<>(ForwardingType.class);
                    for (ForwardingType t : ForwardingType.values()) {
                        fwd.put(t, row.forwarding().contains(t));
                    }
                    lab.seedForwarding(row.msisdn(), fwd);
                }
            }
            labLocation.serving().forEach(lab::seedCell);
            lab.setImeiObserver(observer(histories.imei()));
            inMemoryMapBackend = lab;
            backend = lab;
        }
        MapVerifierResourceAdaptor ra = new MapVerifierResourceAdaptor();
        ra.setBackend(backend);
        mapVerifierEndpoint = new MapVerifierRaEndpoint(ra);
        container.registerRa(mapVerifierEndpoint, mapVerifierEndpoint);
        return live;
    }

    /** @return true when the verifier is the live corsac S6a client. */
    private boolean wireS6aVerifierRa() {
        S6aVerifierBackend backend = null;
        if (transportConfig.useCorsacS6a()) {
            try {
                CorsacS6aVerifierBackend corsac = new CorsacS6aVerifierBackend(transportConfig);
                corsac.start();
                corsacS6aBackend = corsac;
                backend = corsac;
            } catch (Exception e) {
                LOG.error("[ECS] S6a start failed — monitoring via S6a answers NETWORK_ERROR", e);
            }
        }
        boolean live = backend != null;
        if (!live) {
            InMemoryS6aVerifierBackend lab = new InMemoryS6aVerifierBackend();
            lab.seed("+251911111111", "655010000000001", true, daysAgo(10), "AA");
            seedLabSubscribers(lab::seed);
            inMemoryS6aBackend = lab;
            backend = lab;
        }
        S6aVerifierResourceAdaptor ra = new S6aVerifierResourceAdaptor();
        ra.setBackend(backend);
        s6aVerifierEndpoint = new S6aVerifierRaEndpoint(ra);
        container.registerRa(s6aVerifierEndpoint, s6aVerifierEndpoint);
        return live;
    }

    /**
     * SIM-change evidence. Today only the lab backends hold a binding age; live transports
     * answer "no evidence" (fail closed, never "not swapped") until a SIM DB / Sh UDR source
     * is wired — the same position sas-camara held.
     */
    private Optional<SubscriberSbb.SimChange> labSimChange(String msisdnE164) {
        // Follow the transport monitoring uses. A live transport with a lab backend next to
        // it must not borrow the lab's invented binding age: that would be fabricated
        // evidence in a real configuration.
        // The lab table's SIM-less rows follow the same rule: they answer only where the
        // in-memory backend is the one in use.
        if (exposureConfig.monitoringViaS6a()) {
            InMemoryS6aVerifierBackend s6a = inMemoryS6aBackend;
            if (s6a == null) {
                return Optional.empty();
            }
            if (labNoSim.contains(msisdnE164)) {
                return Optional.of(SubscriberSbb.SimChange.neverAssociated("LAB_HSS"));
            }
            return s6a.lastImsiChangeEpochMs(msisdnE164)
                    .map(at -> new SubscriberSbb.SimChange(Instant.ofEpochMilli(at), "LAB_HSS"));
        }
        InMemoryMapVerifierBackend map = inMemoryMapBackend;
        if (map != null) {
            if (labNoSim.contains(msisdnE164)) {
                return Optional.of(SubscriberSbb.SimChange.neverAssociated("LAB_HLR"));
            }
            Optional<Long> at = map.lastImsiChangeEpochMs(msisdnE164);
            if (at.isPresent()) {
                return Optional.of(new SubscriberSbb.SimChange(Instant.ofEpochMilli(at.get()), "LAB_HLR"));
            }
        }
        return Optional.empty();
    }

    /**
     * The SIM-change evidence source for {@code sas.ecs.sim-change.source}: the lab function
     * for {@code lab} (unchanged — no evidence on a live transport), random test data for
     * {@code test-random}. Any other value, or a setting out of range, is refused: there is
     * no fallback to either mode.
     *
     * @throws IllegalStateException naming the offending property
     */
    static SubscriberSbb.SimChangeSource simChangeSource(String source, SubscriberSbb.SimChangeSource lab,
                                                         double swappedRatio, int recentHours, int oldDays) {
        SimChangeConfig.check(source, swappedRatio, recentHours, oldDays);
        // The synchronous head of the order; imsi-history (always last) is asked by the SBB
        // through the binding RA when the head says nothing.
        return switch (SimChangeConfig.order(source).get(0)) {
            case SimChangeConfig.SOURCE_LAB -> lab;
            case SimChangeConfig.SOURCE_TEST_RANDOM -> new RandomTestSimChangeSource(swappedRatio,
                    Duration.ofHours(recentHours), Duration.ofDays(oldDays));
            case SimChangeConfig.SOURCE_IMSI_HISTORY -> msisdn -> Optional.empty();
            default -> throw new IllegalStateException(
                    SimChangeConfig.SOURCE + "='" + source + "' is not a SIM-change source");
        };
    }

    /** Records network observations; a store failure never fails the signalling exchange. */
    private static et.restlink.sas.ras.mapverifier.IdentityObserver observer(IdentityHistory history) {
        return (msisdn, identity) -> {
            try {
                history.observe(msisdn, identity, java.time.Instant.now());
            } catch (RuntimeException e) {
                LOG.warn("[ECS] identity history not recorded: {}", e.toString());
            }
        };
    }

    /** {@code sas.ecs.subscription.source}: {@code lab} reads the lab table, {@code none} has nothing. */
    private SubscriptionSource subscriptionSource() {
        if (!SubscriptionConfig.SOURCE_LAB.equals(subscriptionConfig.source())) {
            return SubscriptionSource.NONE;
        }
        Map<String, LabSubscription> byNumber = new java.util.HashMap<>();
        for (LabSubscriber row : labSubscribers) {
            if (row.subscription() != null) {
                byNumber.put(row.msisdn(), row.subscription());
            }
        }
        LOG.warn("[ECS] subscription history is the LAB TABLE ({} rows) — never in production (PRO-39)",
                byNumber.size());
        return new SubscriptionSource() {
            @Override
            public Optional<Record> lookup(String msisdnE164) {
                LabSubscription l = byNumber.get(msisdnE164);
                if (l == null) {
                    return Optional.empty();
                }
                java.time.LocalDate today = java.time.LocalDate.now(java.time.ZoneOffset.UTC);
                return Optional.of(new Record(today.minusDays(l.subscriberSinceDaysAgo()),
                        today.minusDays(l.numberAssignedDaysAgo()), l.contractType(),
                        today.minusDays(l.evaluableFromDaysAgo())));
            }

            @Override
            public String evidenceSource() {
                return "LAB_SUBSCRIPTIONS";
            }
        };
    }

    /** True when {@code imsi-history} is part of the SIM-change source order. */
    static boolean usesImsiHistory(String source) {
        return SimChangeConfig.order(source).contains(SimChangeConfig.SOURCE_IMSI_HISTORY);
    }

    // ---- lab subscriber table -------------------------------------------------

    /**
     * One row of the lab subscriber table: a subscriber of the in-memory HLR/HSS, invented
     * for a test run. With a SIM, the row says when it was activated and, if it was swapped
     * since, when; without one ({@code hasSim=false}) the number is known and no SIM was
     * ever bound to it.
     */
    record LabSubscriber(String msisdn, String imsi, boolean hasSim, Long simChangeHoursAgo,
                         Long activationHoursAgo, String imei, Set<ForwardingType> forwarding,
                         LabSubscription subscription) {

        LabSubscriber(String msisdn, String imsi, boolean hasSim, Long simChangeHoursAgo, Long activationHoursAgo) {
            this(msisdn, imsi, hasSim, simChangeHoursAgo, activationHoursAgo, null, Set.of(), null);
        }

        /** When the serving SIM was bound: the last swap, else the activation. */
        long simBoundAtEpochMs(long nowEpochMs) {
            long hoursAgo = simChangeHoursAgo != null ? simChangeHoursAgo : activationHoursAgo;
            return nowEpochMs - Duration.ofHours(hoursAgo).toMillis();
        }
    }

    /** The {@code seed} method of either in-memory verifier backend. */
    @FunctionalInterface
    interface LabSeeder {
        void seed(String msisdn, String imsi, boolean attached, long lastImsiChangeEpochMs, String region);
    }

    /**
     * Optional subscription history of a lab row (tenure / number recycling): days ago the current
     * holder became a subscriber, the number was assigned to that holder, and the operator's
     * evaluable window starts; contract type PAYG, PAYM or BUSINESS.
     */
    record LabSubscription(long subscriberSinceDaysAgo, long numberAssignedDaysAgo, String contractType,
                           long evaluableFromDaysAgo) {
    }

    private static final Set<String> LAB_ROW_FIELDS =
            Set.of("msisdn", "imsi", "hasSim", "simChange", "activation", "imei", "forwarding", "subscription");
    private static final Set<String> LAB_SUBSCRIPTION_FIELDS = Set.of("subscriberSinceDaysAgo",
            "numberAssignedDaysAgo", "contractType", "evaluableFromDaysAgo");

    /**
     * Parses {@value #LAB_SUBSCRIBERS}: a JSON array of
     * {@code {"msisdn","imsi","hasSim","simChange":{"hoursAgo"}|null,"activation":{"hoursAgo"}}}.
     * Absent or blank is an empty table. A table outside the format refuses the boot — a
     * half-read test fixture would make a test pass or fail for the wrong reason.
     *
     * @throws IllegalStateException naming the property and the row index, never a number or an IMSI
     */
    static List<LabSubscriber> parseLabSubscribers(String json) {
        if (blank(json)) {
            return List.of();
        }
        JsonNode root;
        try {
            root = ExposureJson.mapper().readTree(json);
        } catch (JsonProcessingException e) {
            throw badLabTable("is not JSON");
        }
        if (root == null || !root.isArray()) {
            throw badLabTable("must be a JSON array");
        }
        List<LabSubscriber> rows = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < root.size(); i++) {
            JsonNode row = root.get(i);
            String at = "row " + i + ": ";
            if (!row.isObject()) {
                throw badLabTable(at + "must be an object");
            }
            for (var names = row.fieldNames(); names.hasNext(); ) {
                if (!LAB_ROW_FIELDS.contains(names.next())) {
                    throw badLabTable(at + "unknown field (known: " + new TreeSet<>(LAB_ROW_FIELDS) + ")");
                }
            }
            String msisdn = row.path("msisdn").isTextual()
                    ? PhoneNumberNormalizer.toE164(row.get("msisdn").asText()).orElse(null) : null;
            if (msisdn == null) {
                throw badLabTable(at + "msisdn must be an E.164 number");
            }
            if (!seen.add(msisdn)) {
                throw badLabTable(at + "the same msisdn appears twice");
            }
            if (!row.path("hasSim").isBoolean()) {
                throw badLabTable(at + "hasSim must be true or false");
            }
            if (!row.get("hasSim").asBoolean()) {
                if (row.has("imsi") || row.hasNonNull("simChange") || row.has("activation") || row.has("imei")
                        || row.has("forwarding")) {
                    throw badLabTable(at + "a row with hasSim=false has no imsi, simChange, activation, imei"
                            + " or forwarding");
                }
                rows.add(new LabSubscriber(msisdn, null, false, null, null, null, Set.of(),
                        labSubscription(row.get("subscription"), at)));
                continue;
            }
            String imsi = row.path("imsi").isTextual() ? row.get("imsi").asText() : "";
            // IMSI: at most 15 digits (3GPP TS 23.003 §2.2); MCC+MNC alone is 5 or 6.
            if (!imsi.matches("[0-9]{6,15}")) {
                throw badLabTable(at + "imsi must be 6 to 15 digits");
            }
            Long activation = labHoursAgo(row.get("activation"), at + "activation");
            if (activation == null) {
                throw badLabTable(at + "a row with hasSim=true needs activation.hoursAgo");
            }
            Long simChange = labHoursAgo(row.get("simChange"), at + "simChange");
            if (simChange != null && simChange > activation) {
                throw badLabTable(at + "simChange cannot be older than activation");
            }
            String imei = null;
            if (row.has("imei")) {
                // IMEI 15 digits or IMEISV 16 (3GPP TS 23.003 clause 6.2); compared on TAC+SNR.
                imei = row.path("imei").isTextual() ? row.get("imei").asText() : "";
                if (!imei.matches("[0-9]{15,16}")) {
                    throw badLabTable(at + "imei must be 15 (IMEI) or 16 (IMEISV) digits");
                }
            }
            Set<ForwardingType> forwarding = new java.util.TreeSet<>();
            if (row.has("forwarding")) {
                JsonNode list = row.get("forwarding");
                if (!list.isArray()) {
                    throw badLabTable(at + "forwarding must be an array of " + Arrays.toString(ForwardingType.values()));
                }
                for (JsonNode t : list) {
                    try {
                        if (!t.isTextual() || !forwarding.add(ForwardingType.valueOf(t.asText()))) {
                            throw new IllegalArgumentException();
                        }
                    } catch (IllegalArgumentException e) {
                        throw badLabTable(at + "forwarding holds each of " + Arrays.toString(ForwardingType.values())
                                + " at most once");
                    }
                }
            }
            rows.add(new LabSubscriber(msisdn, imsi, true, simChange, activation, imei, Set.copyOf(forwarding),
                    labSubscription(row.get("subscription"), at)));
        }
        return List.copyOf(rows);
    }

    /** The optional {@code subscription} object of a lab row; absent is {@code null}. */
    private static LabSubscription labSubscription(JsonNode node, String at) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (!node.isObject()) {
            throw badLabTable(at + "subscription must be an object");
        }
        for (var names = node.fieldNames(); names.hasNext(); ) {
            if (!LAB_SUBSCRIPTION_FIELDS.contains(names.next())) {
                throw badLabTable(at + "subscription: unknown field (known: " + new TreeSet<>(LAB_SUBSCRIPTION_FIELDS) + ")");
            }
        }
        long since = labDays(node.get("subscriberSinceDaysAgo"), at + "subscription.subscriberSinceDaysAgo");
        long assigned = labDays(node.get("numberAssignedDaysAgo"), at + "subscription.numberAssignedDaysAgo");
        long window = labDays(node.get("evaluableFromDaysAgo"), at + "subscription.evaluableFromDaysAgo");
        if (assigned > since) {
            throw badLabTable(at + "subscription: the number cannot be assigned before the holder became a subscriber");
        }
        String contract = null;
        if (node.has("contractType")) {
            contract = node.path("contractType").isTextual() ? node.get("contractType").asText() : "";
            if (!Set.of("PAYG", "PAYM", "BUSINESS").contains(contract)) {
                throw badLabTable(at + "subscription.contractType must be PAYG, PAYM or BUSINESS");
            }
        }
        return new LabSubscription(since, assigned, contract, window);
    }

    private static long labDays(JsonNode node, String what) {
        if (node == null || !node.isIntegralNumber() || !node.canConvertToLong() || node.asLong() < 0
                || node.asLong() > 36_500) {
            throw badLabTable(what + " must be whole days, 0 to 36500");
        }
        return node.asLong();
    }

    /** {@code {"hoursAgo": n}} with a whole n >= 0; JSON null or absent is {@code null}. */
    private static Long labHoursAgo(JsonNode node, String what) {
        if (node == null || node.isNull()) {
            return null;
        }
        JsonNode hours = node.path("hoursAgo");
        if (!node.isObject() || node.size() != 1 || !hours.isIntegralNumber() || !hours.canConvertToLong()
                || hours.asLong() < 0 || hours.asLong() > Duration.ofDays(36_500).toHours()) {
            throw badLabTable(what + " must be {\"hoursAgo\": <whole hours, 0 or more>} or null");
        }
        return hours.asLong();
    }

    private static IllegalStateException badLabTable(String why) {
        return new IllegalStateException(LAB_SUBSCRIBERS + " " + why);
    }

    /** Takes the table into use; the in-memory backends are seeded from it when they are wired. */
    void useLabSubscribers(List<LabSubscriber> table) {
        labSubscribers = List.copyOf(table);
        labNoSim = table.stream().filter(s -> !s.hasSim()).map(LabSubscriber::msisdn)
                .collect(Collectors.toUnmodifiableSet());
    }

    /** Seeds the rows that have a SIM into one in-memory backend; SIM-less rows hold no HLR/HSS record. */
    void seedLabSubscribers(LabSeeder backend) {
        long now = System.currentTimeMillis();
        for (LabSubscriber s : labSubscribers) {
            if (s.hasSim()) {
                backend.seed(s.msisdn(), s.imsi(), true, s.simBoundAtEpochMs(now), "AA");
            }
        }
    }

    private static long daysAgo(long days) {
        return System.currentTimeMillis() - days * 24L * 3600L * 1000L;
    }

    private static boolean blank(String v) {
        return v == null || v.isBlank();
    }

    /** The wired resolver, for the device-declared session tuple (D5); null when exposure is off. */
    @Override
    public ResolverBackend resolverBackend() {
        return resolverBackendRef;
    }

    // ---- SubscriberService: the bridge from the exposure REST surface into the SLEE ----

    @Override
    public CompletableFuture<ExposureOutcome<UeIdInfo>> retrieveUeId(ExposureContext ctx, UeIdReq req) {
        return submit(SubscriberQueryEvent.Operation.UE_ID, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<MonitoringEventReports>> monitor(
            ExposureContext ctx, String scsAsId, MonitoringEventSubscription req) {
        return submit(SubscriberQueryEvent.Operation.MONITORING, ctx, req, scsAsId);
    }

    @Override
    public CompletableFuture<ExposureOutcome<SimChangeInfo>> retrieveSimChange(
            ExposureContext ctx, SimChangeReq req) {
        return submit(SubscriberQueryEvent.Operation.SIM_CHANGE, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<et.restlink.sas.subscriber.dto.DeviceChangeInfo>> retrieveDeviceChange(
            ExposureContext ctx, et.restlink.sas.subscriber.dto.DeviceChangeReq req) {
        return submit(SubscriberQueryEvent.Operation.DEVICE_CHANGE, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<et.restlink.sas.subscriber.dto.LocationAreaInfo>> retrieveLocation(
            ExposureContext ctx, et.restlink.sas.subscriber.dto.LocationReq req) {
        return submit(SubscriberQueryEvent.Operation.LOCATION, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<et.restlink.sas.subscriber.dto.KycAgeInfo>> verifyKycAge(
            ExposureContext ctx, et.restlink.sas.subscriber.dto.KycAgeReq req) {
        return submit(SubscriberQueryEvent.Operation.KYC_AGE, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<et.restlink.sas.subscriber.dto.CallForwardingInfo>> retrieveCallForwarding(
            ExposureContext ctx, et.restlink.sas.subscriber.dto.CallForwardingReq req) {
        return submit(SubscriberQueryEvent.Operation.CALL_FORWARDING, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<et.restlink.sas.subscriber.dto.SubscriptionInfo>> retrieveSubscription(
            ExposureContext ctx, et.restlink.sas.subscriber.dto.SubscriptionReq req) {
        return submit(SubscriberQueryEvent.Operation.SUBSCRIPTION, ctx, req, null);
    }

    @Override
    public CompletableFuture<ExposureOutcome<SubscriberVerificationResult>> redeemOperatorToken(
            ExposureContext ctx, OperatorTokenRedeemReq req) {
        return submit(SubscriberQueryEvent.Operation.REDEEM, ctx, req, null);
    }

    /**
     * Dedup by (operation, request id, body), then route one event to a fresh activity.
     * The activity is released when the answer is in, whoever was waiting for it.
     */
    @SuppressWarnings("unchecked")
    private <T> CompletableFuture<ExposureOutcome<T>> submit(SubscriberQueryEvent.Operation op,
                                                             ExposureContext ctx, Object req,
                                                             String scsAsId) {
        if (!exposureConfig.enabled() || !started) {
            return CompletableFuture.completedFuture(ExposureOutcome.problem(
                    ExposureCause.TRANSPORT_UNAVAILABLE, "subscriber exposure is off"));
        }
        String key = ExposureCoordinator.answerKey(op.name(), ctx.requestId(),
                ExposureJson.write(req) + '|' + scsAsId);
        ExposureOutcome<?> cached = exposureCoordinator.cached(key, System.currentTimeMillis());
        if (cached != null) {
            return CompletableFuture.completedFuture((ExposureOutcome<T>) cached);
        }
        ExposureCoordinator.Registration reg = exposureCoordinator.register(key);
        if (reg.owner()) {
            String activity = "exp-" + java.util.UUID.randomUUID();
            ActivityContextInterface aci = container.createActivityContext(activity);
            SimpleSbbLocalObject lo = container.acquireEntity(activity, SubscriberSbb.class);
            container.attach(activity, lo);
            // Never release on the completing thread: that is the container's event thread,
            // still inside SubscriberSbb.onEvent, and releasing the entity from there blocks
            // the dispatcher (every later event would hang). Release after the handler returns.
            reg.future().whenCompleteAsync((o, e) -> releaseQuietly(activity));
            container.routeEvent(new SubscriberQueryEvent(activity, key, op, ctx, req, scsAsId), aci);
        }
        return reg.future().thenApply(o -> (ExposureOutcome<T>) o);
    }

    private void releaseQuietly(String activity) {
        try {
            container.releaseEntity(activity);
        } catch (RuntimeException re) {
            LOG.debug("release({}) — {}", activity, re.toString());
        }
    }

    /** One MAP stack per process: SAI and SendIMSI share the association to the HLR. */
    private Jss7MapVerifierBackend mapStack() {
        if (jss7MapBackend == null) {
            String gsmScf = transportConfig.mapGsmScfAddress();
            jss7MapBackend = new Jss7MapVerifierBackend(Path.of(transportConfig.jss7ConfigPath()),
                    transportConfig.jss7HlrGt(), transportConfig.jss7LocalGt(), gsmScf.isEmpty() ? null : gsmScf);
            jss7MapBackend.start();
        }
        return jss7MapBackend;
    }

    private boolean hasJss7Config() {
        String p = transportConfig.jss7ConfigPath();
        return p != null && !p.isBlank();
    }

    private String bindingSourceOrder() {
        String order = transportConfig.bindingSourceOrder();
        return (order == null || order.isBlank()) ? "db" : order;
    }

    /**
     * Bridge from {@code /ts43} into the SLEE router. Both TS.43 hops share one
     * activity key (the {@code reqId}), so the RESPOND hop lands on the entity that
     * holds the EAP state; a replayed hop returns the recorded answer.
     */
    @Override
    public CompletableFuture<Ts43Result> submitTs43(Ts43RequestEvent evt) {
        String reqId = evt.reqId();
        Ts43RequestEvent.Phase phase = evt.phase();
        Ts43Result cached = entitlementCoordinator.cached(reqId, phase, System.currentTimeMillis());
        if (cached != null) {
            return CompletableFuture.completedFuture(cached);
        }
        if (entitlementCoordinator.isInFlight(reqId, phase)) {
            return entitlementCoordinator.register(reqId, phase);
        }
        CompletableFuture<Ts43Result> future = entitlementCoordinator.register(reqId, phase);
        ActivityContextInterface aci = container.createActivityContext(reqId);
        SimpleSbbLocalObject lo = container.acquireEntity(reqId, EntitlementSbb.class);
        container.attach(reqId, lo);
        container.routeEvent(evt, aci);
        return future;
    }

    // ---- Ts43Engine: the bridge from the TS.43 entitlement resource into the SLEE ----

    /**
     * One HTTP request, one event, one fresh activity. The EAP state of an exchange
     * lives in {@link EntitlementSessions} under the session the cookie names, not in
     * the activity, so every round is processed — none is answered from a recorded
     * answer. The activity is released when the answer is in, whoever waited for it.
     */
    @Override
    public CompletableFuture<Ts43Answer> submit(Ts43Exchange exchange) {
        if (!started) {
            return CompletableFuture.completedFuture(Ts43Answer.unavailable(5,
                    Ts43Answer.Session.UNTOUCHED, "the entitlement server is starting"));
        }
        String activity = exchange.id();
        CompletableFuture<Ts43Answer> future = entitlementCoordinator.registerWire(activity);
        ActivityContextInterface aci = container.createActivityContext(activity);
        SimpleSbbLocalObject lo = container.acquireEntity(activity, EntitlementSbb.class);
        container.attach(activity, lo);
        // Never release on the completing thread — it is the container's event thread,
        // still inside EntitlementSbb.onEvent (see submit(...) of the exposure bridge).
        future.whenCompleteAsync((answer, error) -> releaseQuietly(activity));
        container.routeEvent(exchange, aci);
        return future;
    }

    /** The HTTP caller gave up: drop the awaited answer and the session it concerned. */
    @Override
    public void abandon(Ts43Exchange exchange) {
        entitlementCoordinator.forgetWire(exchange.id(), exchange.sessionId());
        releaseQuietly(exchange.id());
    }

    /** Release the activity; {@link EntitlementSessions#discard} wipes the EAP state. */
    @Override
    public void releaseTs43(String reqId) {
        try {
            container.releaseEntity(reqId);
        } catch (RuntimeException re) {
            LOG.debug("releaseTs43({}) — {}", reqId, re.toString());
        }
        entitlementCoordinator.forgetActivity(reqId);
    }

    @PreDestroy
    void shutdown() {
        for (var endpoint : new com.microjainslee.api.RaEndpointPort[] {
                s6aVerifierEndpoint, mapVerifierEndpoint, resolverEndpoint}) {
            if (endpoint != null) {
                endpoint.deactivate();
            }
        }
        if (corsacS6aBackend != null) {
            corsacS6aBackend.stop();
        }
        if (radiusListenerBackend != null) {
            radiusListenerBackend.stop();
        }
        if (cgnatLogBackend != null) {
            cgnatLogBackend.stop();
        }
        if (sdResolverBackend != null) {
            sdResolverBackend.stop();
        }
        if (subscriberBindingEndpoint != null) {
            subscriberBindingEndpoint.deactivate();
        }
        if (authVectorEndpoint != null) {
            authVectorEndpoint.deactivate();
        }
        if (mapSendImsiBinding != null) {
            mapSendImsiBinding.stop();
        }
        if (jss7MapBackend != null) {
            jss7MapBackend.stop();
        }
        if (corsacSwxBackend != null) {
            corsacSwxBackend.stop();
        }
        if (container.getState() == MicroSleeContainer.State.STARTED) {
            container.stop();
        }
        LOG.info("sas-ecs stopped");
    }
}
